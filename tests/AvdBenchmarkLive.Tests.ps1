#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:RepoRoot 'scripts' 'AvdBenchmark.psm1') -Force
    Import-Module (Join-Path $script:RepoRoot 'scripts' 'AvdBenchmarkLive.psm1') -Force
    Import-Module (Join-Path $script:RepoRoot 'scripts' 'AvdBenchmarkV2.psm1') -Force
    $script:RunnerPath = Join-Path $script:RepoRoot 'Invoke-AvdBenchmark.ps1'

    $script:SampleDiskSpdXml1 = @'
<?xml version="1.0" encoding="utf-8"?>
<Results>
  <TimeSpan>
    <TestTimeSeconds>15.0</TestTimeSeconds>
    <Thread>
      <Target>
        <ReadCount>42000</ReadCount>
        <WriteCount>18000</WriteCount>
        <AverageReadLatencyMilliseconds>1.42</AverageReadLatencyMilliseconds>
        <AverageWriteLatencyMilliseconds>2.15</AverageWriteLatencyMilliseconds>
      </Target>
    </Thread>
    <Latency>
      <Bucket><Percentile>50</Percentile><ReadMilliseconds>1.20</ReadMilliseconds><WriteMilliseconds>1.80</WriteMilliseconds></Bucket>
      <Bucket><Percentile>90</Percentile><ReadMilliseconds>2.40</ReadMilliseconds><WriteMilliseconds>3.10</WriteMilliseconds></Bucket>
      <Bucket><Percentile>95</Percentile><ReadMilliseconds>3.10</ReadMilliseconds><WriteMilliseconds>4.20</WriteMilliseconds></Bucket>
      <Bucket><Percentile>99</Percentile><ReadMilliseconds>5.40</ReadMilliseconds><WriteMilliseconds>6.90</WriteMilliseconds></Bucket>
    </Latency>
  </TimeSpan>
</Results>
'@

    $script:SampleDiskSpdXml2 = @'
<?xml version="1.0" encoding="utf-8"?>
<Results>
  <TimeSpan>
    <TestTimeSeconds>15.0</TestTimeSeconds>
    <Thread>
      <Target>
        <ReadCount>45000</ReadCount>
        <WriteCount>19500</WriteCount>
        <AverageReadLatencyMilliseconds>1.28</AverageReadLatencyMilliseconds>
        <AverageWriteLatencyMilliseconds>1.98</AverageWriteLatencyMilliseconds>
      </Target>
    </Thread>
    <Latency>
      <Bucket><Percentile>50</Percentile><ReadMilliseconds>1.10</ReadMilliseconds><WriteMilliseconds>1.60</WriteMilliseconds></Bucket>
      <Bucket><Percentile>90</Percentile><ReadMilliseconds>2.20</ReadMilliseconds><WriteMilliseconds>2.90</WriteMilliseconds></Bucket>
      <Bucket><Percentile>95</Percentile><ReadMilliseconds>2.80</ReadMilliseconds><WriteMilliseconds>3.90</WriteMilliseconds></Bucket>
      <Bucket><Percentile>99</Percentile><ReadMilliseconds>4.90</ReadMilliseconds><WriteMilliseconds>6.10</WriteMilliseconds></Bucket>
    </Latency>
  </TimeSpan>
</Results>
'@
}

Describe 'Fail-Closed Guard Against Fixture Metrics in Live Modes' {
    It 'Refuses to emit fixture metrics in ExistingHostPool for <Profile>' -ForEach @(
        @{ Profile = 'storage-fslogix-io' }
        @{ Profile = 'host-logon-storm' }
        @{ Profile = 'multisession-density' }
        @{ Profile = 'control-plane-autoscale' }
        @{ Profile = 'bcdr-profile-recovery' }
    ) {
        { Invoke-AvdBenchmarkProfile -ProfileId $Profile -Mode 'ExistingHostPool' } |
            Should -Throw '*refuses to emit offline fixture metrics*'
    }

    It 'Refuses to emit fixture metrics in SandboxBatch for <Profile>' -ForEach @(
        @{ Profile = 'storage-fslogix-io' }
        @{ Profile = 'host-logon-storm' }
        @{ Profile = 'multisession-density' }
        @{ Profile = 'rpa-ui-responsiveness' }
        @{ Profile = 'control-plane-autoscale' }
        @{ Profile = 'bcdr-profile-recovery' }
    ) {
        {
            Invoke-AvdBenchmarkProfile `
                -ProfileId $Profile `
                -Mode 'SandboxBatch' `
                -SandboxBatchApproval 'go batch bm-live-guard $15.00'
        } | Should -Throw '*refuses to emit offline fixture metrics*'
    }

    It 'Refuses -EmitV2Bundle in live modes because New-AvdV2OfflineRunBundle emits fixture data' {
        $xmlFile = Join-Path $TestDrive 'diskspd-run1.xml'
        Set-Content -LiteralPath $xmlFile -Value $script:SampleDiskSpdXml1 -Encoding ascii
        {
            & $script:RunnerPath `
                -ProfileId 'storage-fslogix-io' `
                -Mode 'ExistingHostPool' `
                -MeasuredDataPath $xmlFile `
                -EmitV2Bundle `
                -OutputPath $TestDrive
        } | Should -Throw '*OfflineFixture only*'
    }
}

Describe 'ConvertFrom-DiskSpdXml & Live Storage Ingestion' {
    It 'Parses multi-iteration DiskSpd XML into real C25 distributions' {
        $parsed = ConvertFrom-DiskSpdXml -XmlContent @($script:SampleDiskSpdXml1, $script:SampleDiskSpdXml2)
        $parsed.sampleCount | Should -Be 2
        $parsed.metrics.readIops.p50 | Should -Be 2900
        $parsed.metrics.writeIops.p50 | Should -Be 1250
        $parsed.metrics.readLatencyMs.p50 | Should -Be 1.15
        $parsed.metrics.readLatencyMs.p95 | Should -Be 2.95
        $parsed.metrics.writeLatencyMs.p99 | Should -Be 6.5
    }

    It 'Fails closed on empty, malformed, or zero-IO DiskSpd XML' {
        { ConvertFrom-DiskSpdXml -XmlContent @() } | Should -Throw '*No DiskSpd XML*'
        { ConvertFrom-DiskSpdXml -XmlContent @('<broken>') } | Should -Throw '*Malformed*'
        $zeroXml = '<Results><TimeSpan><TestTimeSeconds>10</TestTimeSeconds><Thread><Target><ReadCount>0</ReadCount><WriteCount>0</WriteCount></Target></Thread></TimeSpan></Results>'
        { ConvertFrom-DiskSpdXml -XmlContent @($zeroXml) } | Should -Throw '*zero completed*'
    }

    It 'Produces a valid source=lab C25 result from DiskSpd XML plus FederalAVD handoff' {
        $xmlFile = Join-Path $TestDrive 'diskspd-live.xml'
        Set-Content -LiteralPath $xmlFile -Value $script:SampleDiskSpdXml1 -Encoding ascii
        $handoffFile = Join-Path $TestDrive 'fedavd-handoff.json'
        @{
            schema                    = 'avd-federalavd-handoff/v1'
            cloud                     = 'usgov'
            hostPoolManagement        = 'standard'
            poolType                  = 'pooled'
            identitySolution          = 'ActiveDirectoryDomainServices'
            fslogixContainerType      = 'ProfileContainer'
            fslogixStorageService     = 'AzureNetAppFiles'
            fslogixNetAppServiceLevel = 'Premium'
            securityType              = 'TrustedLaunch'
            diskEncryption            = 'cmk'
            avdPublicNetworkAccess    = 'Disabled'
            monitoringTopology        = 'multi-subscription'
            amplsPrivateMonitoring    = $true
            stigBaseline              = 'dod-stig'
            osOptimizer               = 'federalavd-optimize'
            vmSku                     = 'Standard_D8ads_v5'
            osDiskType                = 'Premium_LRS'
            airGapped                 = $false
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $handoffFile -Encoding ascii

        $res = Invoke-AvdBenchmarkProfile `
            -ProfileId 'storage-fslogix-io' `
            -Mode 'ExistingHostPool' `
            -MeasuredDataPath $xmlFile `
            -FederalAvdHandoffPath $handoffFile

        $res.source | Should -Be 'lab'
        $res.environment.vmSku | Should -Be 'Standard_D8ads_v5'
        $res.environment.profileStorageSku | Should -Be 'ANF_Premium'
        $res.metrics.readIops.p50 | Should -Be 2800
        $res.metrics.writeIops.p50 | Should -Be 1200
        (Test-AvdBenchmarkResult -InputObject $res).IsValid | Should -BeTrue
    }
}

Describe 'Import-AvdMeasuredData (avd-benchmark-measured/v1 JSON)' {
    It 'Accepts clean measured JSON and fails closed on fixture tag, profile mismatch, or PII leaks' {
        $goodFile = Join-Path $TestDrive 'measured-good.json'
        @{
            schema              = 'avd-benchmark-measured/v1'
            profileId           = 'storage-fslogix-io'
            sampleHostsCount    = 4
            sampleSessionsCount = 20
            windowHours         = 1
            gate                = 'pass'
            metrics             = @{
                readIops      = @{ n = 3; p50 = 3100; p95 = 3500 }
                readLatencyMs = @{ n = 3; p50 = 1.2; p95 = 2.8 }
            }
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $goodFile -Encoding ascii

        $res = Invoke-AvdBenchmarkProfile `
            -ProfileId 'storage-fslogix-io' `
            -Mode 'ExistingHostPool' `
            -MeasuredDataPath $goodFile

        $res.source | Should -Be 'lab'
        $res.environment.sampleHostsBand | Should -Be '3-9'
        $res.environment.sampleSessionsBand | Should -Be '10-25'
        $res.environment.windowHours | Should -Be 1
        (Test-AvdBenchmarkResult -InputObject $res).IsValid | Should -BeTrue

        $fixtureFile = Join-Path $TestDrive 'measured-fixture.json'
        @{
            schema    = 'avd-benchmark-measured/v1'
            profileId = 'storage-fslogix-io'
            source    = 'fixture'
            metrics   = @{ readIops = @{ n = 3; p50 = 1000 } }
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $fixtureFile -Encoding ascii
        { Import-AvdMeasuredData -ProfileId 'storage-fslogix-io' -Path $fixtureFile } | Should -Throw '*fixture*'

        $mismatchFile = Join-Path $TestDrive 'measured-mismatch.json'
        @{
            schema    = 'avd-benchmark-measured/v1'
            profileId = 'host-logon-storm'
            metrics   = @{ timeToConnectMs = @{ n = 3; p50 = 12000 } }
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $mismatchFile -Encoding ascii
        { Import-AvdMeasuredData -ProfileId 'storage-fslogix-io' -Path $mismatchFile } | Should -Throw '*does not match*'

        $piiFile = Join-Path $TestDrive 'measured-pii.json'
        $rawPii = '{"schema":"avd-benchmark-measured/v1","profileId":"storage-fslogix-io","note":"acct.file.core.usgovcloudapi.net","metrics":{"readIops":{"n":3,"p50":1000}}}'
        Set-Content -LiteralPath $piiFile -Value $rawPii -Encoding ascii
        { Import-AvdMeasuredData -ProfileId 'storage-fslogix-io' -Path $piiFile } | Should -Throw '*sovereign-endpoint*'
    }
}

Describe 'ConvertFrom-AvdRpaStepsJsonl & Live Sandbox RPA Ingestion' {
    It 'Parses real AvdBenchmark.RpaWorker JSONL output including timeouts and not-ready skips' {
        $jsonlFile = Join-Path $TestDrive 'rpa-steps.jsonl'
        @(
            '{"step":"desktop-guard","status":"not-ready"}',
            '{"iteration":0,"status":"ok","appLaunchMs":410,"windowReadyMs":170,"actionLatencyMs":38,"saveCloseMs":110}',
            '{"iteration":1,"status":"ok","appLaunchMs":430,"windowReadyMs":190,"actionLatencyMs":46,"saveCloseMs":120}',
            '{"iteration":2,"status":"ok","appLaunchMs":450,"windowReadyMs":210,"actionLatencyMs":52,"saveCloseMs":130}',
            '{"step":"window-ready","status":"timeout"}'
        ) | Set-Content -LiteralPath $jsonlFile -Encoding ascii

        $res = Invoke-AvdBenchmarkProfile `
            -ProfileId 'rpa-ui-responsiveness' `
            -Mode 'SandboxBatch' `
            -SandboxBatchApproval 'go batch bm-rpa-live $18.00' `
            -MeasuredDataPath $jsonlFile

        $res.source | Should -Be 'sandbox'
        $res.metrics.appLaunchMs.n | Should -Be 3
        $res.metrics.appLaunchMs.p50 | Should -Be 430
        $res.metrics.stepSuccessRatePct | Should -Be 75.0
        $res.metrics.stepTimeoutRatePct | Should -Be 25.0
        $res.verdict.experienceGate | Should -Be 'warn'
        (Test-AvdBenchmarkResult -InputObject $res).IsValid | Should -BeTrue
    }
}

Describe 'Log Analytics KQL Builder & Fail-Closed Runner' {
    It 'Builds privacy-safe non-allLogs KQL queries and rejects KQL injection in HostPoolName' {
        foreach ($kind in @('daily-cap-check', 'host-logon-storm', 'multisession-density', 'control-plane-autoscale')) {
            $kql = Get-AvdLogAnalyticsKql -QueryKind $kind -WindowHours 4 -HostPoolName 'hp-lab-01'
            $kql | Should -Not -Match '\ballLogs\b'
            $kql | Should -Not -Match 'UserName|ClientSideIPAddress'
        }
        { Get-AvdLogAnalyticsKql -QueryKind 'host-logon-storm' -HostPoolName "hp'; drop" } | Should -Throw '*Invalid HostPoolName*'
    }

    It 'Fails closed on DailyCap truncation and on zero returned rows' {
        $wsId = '11111111-2222-3333-4444-555555555555'
        $capTruncated = {
            param($w, $q, $h, $c)
            if ($q -match '_LogOperation') { return '[{"Count":2}]' }
            return '[]'
        }
        { Invoke-AvdLogAnalyticsBenchmark -ProfileId 'host-logon-storm' -WorkspaceId $wsId -QueryExecutor $capTruncated } |
            Should -Throw '*DailyCap truncation*'

        $emptyRows = {
            param($w, $q, $h, $c)
            if ($q -match '_LogOperation') { return '[{"Count":0}]' }
            return '[]'
        }
        { Invoke-AvdLogAnalyticsBenchmark -ProfileId 'host-logon-storm' -WorkspaceId $wsId -QueryExecutor $emptyRows } |
            Should -Throw '*Refusing to synthesize*'
    }

    It 'Produces valid source=lab C25 results from mocked Log Analytics rows' {
        $wsId = '11111111-2222-3333-4444-555555555555'
        $logonExec = {
            param($w, $q, $h, $c)
            if ($q -match '_LogOperation') { return '[{"Count":0}]' }
            return '[
                {"timeToConnectMs":11800,"profileLoadMs":3400,"vhdxAttachMs":980},
                {"timeToConnectMs":13200,"profileLoadMs":4100,"vhdxAttachMs":1120},
                {"timeToConnectMs":15400,"profileLoadMs":4800,"vhdxAttachMs":1340}
            ]'
        }
        $logon = Invoke-AvdBenchmarkProfile `
            -ProfileId 'host-logon-storm' `
            -Mode 'ExistingHostPool' `
            -WorkspaceId $wsId `
            -WindowHours 3 `
            -QueryExecutor $logonExec
        $logon.source | Should -Be 'lab'
        $logon.environment.windowHours | Should -Be 3
        $logon.metrics.timeToConnectMs.p50 | Should -Be 13200
        (Test-AvdBenchmarkResult -InputObject $logon).IsValid | Should -BeTrue

        $densityExec = {
            param($w, $q, $h, $c)
            if ($q -match '_LogOperation') { return '{"tables":[{"columns":[{"name":"CounterName"},{"name":"CounterValue"}],"rows":[["Count",0]]}]}' }
            return '[
                {"CounterName":"% Processor Time","CounterValue":42.5},
                {"CounterName":"% Processor Time","CounterValue":58.0},
                {"CounterName":"Processor Queue Length","CounterValue":0.4},
                {"CounterName":"Available MBytes","CounterValue":9600},
                {"CounterName":"Max Input Delay","CounterValue":28}
            ]'
        }
        $density = Invoke-AvdBenchmarkProfile `
            -ProfileId 'multisession-density' `
            -Mode 'ExistingHostPool' `
            -WorkspaceId $wsId `
            -QueryExecutor $densityExec
        $density.source | Should -Be 'lab'
        $density.metrics.inputDelayMs.p95 | Should -Be 28
        $density.verdict.experienceGate | Should -Be 'pass'
        (Test-AvdBenchmarkResult -InputObject $density).IsValid | Should -BeTrue
    }
}

Describe 'FederalAVD Offline Bundle Includes Storage Probe' {
    It 'Includes scripts/probes/Invoke-AvdStorageProbe.ps1 and verifies manifest integrity' {
        Import-Module (Join-Path $script:RepoRoot 'scripts' 'AvdBenchmarkV2.psm1') -Force
        $bundleDir = Join-Path $TestDrive 'fedavd-bundle-live'
        $out = & (Join-Path $script:RepoRoot 'packaging' 'federalavd' 'New-AvdBenchmarkOfflineBundle.ps1') -OutputPath $bundleDir
        $manifest = Get-Content -LiteralPath $out.ManifestPath -Raw | ConvertFrom-Json
        $paths = @($manifest.files | ForEach-Object { $_.path })
        $paths | Should -Contain 'scripts/probes/Invoke-AvdStorageProbe.ps1'
        (Test-AvdV2ManifestProvenance -RootPath $bundleDir -ManifestPath $out.ManifestPath).IsValid | Should -BeTrue
    }
}

Describe 'Microsoft Linux Broker for AVD Access Telemetry Adapter' {
    It 'Converts dbo.GetCheckoutStats summary shape for control-plane-autoscale and host-logon-storm' {
        $telemetry = @{
            schema = 'avd-linux-broker-telemetry/v1'
            stats  = @{
                Total           = 100
                Assigned        = 80
                Reused          = 18
                NoneAvailable   = 1
                ProvisionFailed = 1
                Errors          = 0
                P50Ms           = 4200
                P95Ms           = 12800
                HostStarts      = 12
                StartP50Seconds = 95
                StartP95Seconds = 165
                WaitsServed     = 10
                WaitP50Seconds  = 110
                WaitP95Seconds  = 170
            }
        }
        $autoscale = ConvertFrom-LinuxBrokerTelemetry -ProfileId 'control-plane-autoscale' -Telemetry $telemetry
        $autoscale.metrics.coldBootToAvailableSec.n | Should -Be 12
        $autoscale.metrics.coldBootToAvailableSec.p95 | Should -Be 165
        $autoscale.metrics.startOnConnectWaitSec.p95 | Should -Be 170
        $autoscale.metrics.timeToConnectMs.n | Should -Be 98
        $autoscale.metrics.connectionFailureRatePct | Should -Be 2.0
        $autoscale.gate | Should -Be 'pass'

        $logon = ConvertFrom-LinuxBrokerTelemetry -ProfileId 'host-logon-storm' -Telemetry $telemetry
        $logon.metrics.timeToConnectMs.p50 | Should -Be 4200
        $logon.metrics.connectionFailureRatePct | Should -Be 2.0
        $logon.metrics.Contains('coldBootToAvailableSec') | Should -BeFalse
        $logon.gate | Should -Be 'pass'
    }

    It 'Drops PII fields in checkoutEvents/hostStartEvents arrays and excludes Starting retries from denominator' {
        $telemetry = @{
            schema          = 'avd-linux-broker-telemetry/v1'
            hostStartEvents = @(
                @{ EventID = 1; Hostname = 'lx-secret-01.internal'; RequestedAt = '2026-12-21T00:00:00Z'; ReadyAt = '2026-12-21T00:01:30Z'; Seconds = 90 },
                @{ EventID = 2; Hostname = 'lx-secret-02.internal'; RequestedAt = '2026-12-21T00:05:00Z'; ReadyAt = '2026-12-21T00:07:00Z'; Seconds = 120 }
            )
            checkoutEvents  = @(
                @{ EventID = 10; Username = 'alice@contoso.com'; AvdHost = 'avd-01.internal'; Hostname = 'lx-secret-01.internal'; OccurredAt = '2026-12-21T00:02:00Z'; Outcome = 'Starting'; DurationMs = 500 },
                @{ EventID = 11; Username = 'alice@contoso.com'; AvdHost = 'avd-01.internal'; Hostname = 'lx-secret-01.internal'; OccurredAt = '2026-12-21T00:03:00Z'; Outcome = 'Assigned'; DurationMs = 4000 },
                @{ EventID = 12; Username = 'bob@contoso.com'; AvdHost = 'avd-02.internal'; Hostname = 'lx-secret-02.internal'; OccurredAt = '2026-12-21T00:04:00Z'; Outcome = 'Reused'; DurationMs = 2000 },
                @{ EventID = 13; Username = 'carol@contoso.com'; AvdHost = 'avd-02.internal'; Hostname = ''; OccurredAt = '2026-12-21T00:05:00Z'; Outcome = 'NoneAvailable'; DurationMs = 1500 },
                @{ EventID = 14; Username = 'dan@contoso.com'; AvdHost = 'avd-02.internal'; Hostname = ''; OccurredAt = '2026-12-21T00:06:00Z'; Outcome = 'Error'; DurationMs = 900 }
            )
        }
        $out = ConvertFrom-LinuxBrokerTelemetry -ProfileId 'control-plane-autoscale' -Telemetry $telemetry
        $json = $out | ConvertTo-Json -Depth 8 -Compress
        $json | Should -Not -Match 'alice|bob|carol|dan|lx-secret|avd-01|avd-02|EventID|OccurredAt|RequestedAt|ReadyAt'
        $out.metrics.coldBootToAvailableSec.n | Should -Be 2
        $out.metrics.coldBootToAvailableSec.p50 | Should -Be 105
        $out.metrics.timeToConnectMs.n | Should -Be 2
        # 2 failures (NoneAvailable + Error) / 4 non-Starting outcomes = 50.0%
        $out.metrics.connectionFailureRatePct | Should -Be 50.0
        $out.gate | Should -Be 'warn'
    }

    It 'Fails closed on empty metrics, negative timings, unknown outcomes, fixture source, invalid profile, and PII leaks' {
        { ConvertFrom-LinuxBrokerTelemetry -ProfileId 'control-plane-autoscale' -Telemetry @{ schema = 'avd-linux-broker-telemetry/v1'; stats = @{} } } | Should -Throw '*coldBootToAvailableSec*'
        { ConvertFrom-LinuxBrokerTelemetry -ProfileId 'control-plane-autoscale' -Telemetry @{ schema = 'avd-linux-broker-telemetry/v1'; hostStartEvents = @(@{ Seconds = -5 }) } } | Should -Throw '*Negative*'
        { ConvertFrom-LinuxBrokerTelemetry -ProfileId 'host-logon-storm' -Telemetry @{ schema = 'avd-linux-broker-telemetry/v1'; checkoutEvents = @(@{ Outcome = 'BogusState'; DurationMs = 100 }) } } | Should -Throw '*Unknown checkoutEvents Outcome*'
        { ConvertFrom-LinuxBrokerTelemetry -ProfileId 'control-plane-autoscale' -Telemetry @{ schema = 'avd-linux-broker-telemetry/v1'; source = 'fixture'; stats = @{ HostStarts = 1; StartP50Seconds = 10; StartP95Seconds = 10 } } } | Should -Throw '*fixture*'

        $badProfileFile = Join-Path $TestDrive 'lb-bad-profile.json'
        '{"schema":"avd-linux-broker-telemetry/v1","stats":{"HostStarts":2,"StartP50Seconds":80,"StartP95Seconds":110}}' | Set-Content -LiteralPath $badProfileFile
        { Import-AvdMeasuredData -ProfileId 'storage-fslogix-io' -Path $badProfileFile } | Should -Throw '*control-plane-autoscale*'

        $leakFile = Join-Path $TestDrive 'lb-leak.json'
        '{"schema":"avd-linux-broker-telemetry/v1","checkoutEvents":[{"Username":"user@contoso.com","Outcome":"Assigned","DurationMs":1000}]}' | Set-Content -LiteralPath $leakFile
        { Import-AvdMeasuredData -ProfileId 'host-logon-storm' -Path $leakFile } | Should -Throw '*leak check*'
    }

    It 'Runs Invoke-AvdBenchmark.ps1 end-to-end with avd-linux-broker-telemetry/v1 and emits valid C25 JSON' {
        $inFile = Join-Path $TestDrive 'lb-stats.json'
        $outDir = Join-Path $TestDrive 'lb-out'
        @{
            schema              = 'avd-linux-broker-telemetry/v1'
            sampleHostsCount    = 4
            sampleSessionsCount = 24
            windowHours         = 2
            stats               = @{
                Total           = 40
                Assigned        = 35
                Reused          = 5
                NoneAvailable   = 0
                ProvisionFailed = 0
                Errors          = 0
                P50Ms           = 3500
                P95Ms           = 9000
                HostStarts      = 6
                StartP50Seconds = 85
                StartP95Seconds = 140
                WaitsServed     = 4
                WaitP50Seconds  = 95
                WaitP95Seconds  = 150
            }
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $inFile

        $res = & (Join-Path $script:RepoRoot 'Invoke-AvdBenchmark.ps1') `
            -Mode 'ExistingHostPool' `
            -ProfileId 'control-plane-autoscale' `
            -MeasuredDataPath $inFile `
            -OutputPath $outDir `
            -PassThru
        $res.source | Should -Be 'lab'
        $res.metrics.coldBootToAvailableSec.p95 | Should -Be 140
        $res.metrics.startOnConnectWaitSec.p95 | Should -Be 150
        $res.metrics.connectionFailureRatePct | Should -Be 0
        $res.verdict.experienceGate | Should -Be 'pass'
        (Test-AvdBenchmarkResult -InputObject $res).IsValid | Should -BeTrue
    }
}

Describe 'Wave 2A Log Analytics Verify-Only, Lab PATCH Guard, OverQuota, Retention & 8 Disclosures' {
    It 'Enforces verify-only on BYO/shared workspaces and restricts PATCH 0.05 GB/day (api-version=2023-09-01) to avd-bm-batch-* lab workspaces' {
        $byoArmId = '/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-byo/providers/Microsoft.OperationalInsights/workspaces/ws-operator-shared'
        $armCalls = [System.Collections.Generic.List[object]]::new()
        $armExec = {
            param($Method, $Uri, $Body)
            $armCalls.Add(@{ Method = $Method; Uri = $Uri; Body = $Body })
            return @{ dailyQuotaGb = 5.0 }
        }
        $rowExec = {
            param($w, $q, $h, $c)
            if ($q -match '_LogOperation') { return '[{"Count":0}]' }
            return '[{"timeToConnectMs":12000},{"timeToConnectMs":14000}]'
        }

        $verifyRes = Invoke-AvdLogAnalyticsBenchmark `
            -ProfileId 'host-logon-storm' `
            -WorkspaceId $byoArmId `
            -WorkspaceMode 'AttachedVerifyOnly' `
            -QueryExecutor $rowExec `
            -ArmRestInvoker $armExec

        $armCalls.Count | Should -Be 1
        $armCalls[0].Method | Should -Be 'GET'
        $armCalls[0].Uri | Should -Match 'api-version=2023-09-01'
        $verifyRes.quotaAction | Should -Be 'verify-only-no-mutation'
        $verifyRes.verifiedDailyQuotaGb | Should -Be 5.0
        $verifyRes.tablePlan | Should -Be 'Analytics'
        $verifyRes.retentionDays | Should -Be 30

        # Non-prefixed workspace must fail closed on LabDisposable
        {
            Invoke-AvdLogAnalyticsBenchmark `
                -ProfileId 'host-logon-storm' `
                -WorkspaceId $byoArmId `
                -WorkspaceMode 'LabDisposable' `
                -SandboxBatchApproval 'go batch bm-la-01 $5.00' `
                -QueryExecutor $rowExec `
                -ArmRestInvoker $armExec
        } | Should -Throw '*avd-bm-batch-*'

        # LabDisposable without go batch approval must fail closed
        $labArmId = '/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-lab/providers/Microsoft.OperationalInsights/workspaces/avd-bm-batch-la01'
        {
            Invoke-AvdLogAnalyticsBenchmark `
                -ProfileId 'host-logon-storm' `
                -WorkspaceId $labArmId `
                -WorkspaceMode 'LabDisposable' `
                -SandboxBatchApproval 'go' `
                -QueryExecutor $rowExec `
                -ArmRestInvoker $armExec
        } | Should -Throw '*go batch*'

        # Valid avd-bm-batch-* lab workspace invokes ARM REST PATCH api-version=2023-09-01 with dailyQuotaGb=0.05
        $armCalls.Clear()
        $labRes = Invoke-AvdLogAnalyticsBenchmark `
            -ProfileId 'host-logon-storm' `
            -WorkspaceId $labArmId `
            -WorkspaceMode 'LabDisposable' `
            -SandboxBatchApproval 'go batch bm-la-01 $5.00' `
            -QueryExecutor $rowExec `
            -ArmRestInvoker $armExec

        $armCalls.Count | Should -Be 1
        $armCalls[0].Method | Should -Be 'PATCH'
        $armCalls[0].Uri | Should -Match 'api-version=2023-09-01'
        $armCalls[0].Body.properties.workspaceCapping.dailyQuotaGb | Should -Be 0.05
        $labRes.quotaAction | Should -Be 'patch-0.05gb-day-api-2023-09-01'
    }

    It 'Invalidates runs on _LogOperation OverQuota, rejects non-Analytics plans and >31d retention, and returns all 8 disclosures' {
        $wsId = '11111111-2222-3333-4444-555555555555'
        $kqlCap = Get-AvdLogAnalyticsKql -QueryKind 'daily-cap-check' -WindowHours 2
        $kqlCap | Should -Match 'OverQuota'

        $overQuotaExec = {
            param($w, $q, $h, $c)
            if ($q -match '_LogOperation') { return '[{"Count":0,"Operation":"OverQuota","Detail":"OverQuota"}]' }
            return '[{"timeToConnectMs":12000}]'
        }
        { Invoke-AvdLogAnalyticsBenchmark -ProfileId 'host-logon-storm' -WorkspaceId $wsId -QueryExecutor $overQuotaExec } |
            Should -Throw '*OverQuota*'

        $cleanExec = {
            param($w, $q, $h, $c)
            if ($q -match '_LogOperation') { return '[{"Count":0}]' }
            return '[{"timeToConnectMs":11000},{"timeToConnectMs":13000}]'
        }

        foreach ($badPlan in @('Basic', 'Auxiliary', 'Sentinel', 'SearchJob', 'ArchiveDataRestore')) {
            {
                Invoke-AvdLogAnalyticsBenchmark -ProfileId 'host-logon-storm' -WorkspaceId $wsId -TablePlan $badPlan -QueryExecutor $cleanExec
            } | Should -Throw '*Analytics*'
        }

        {
            Invoke-AvdLogAnalyticsBenchmark -ProfileId 'host-logon-storm' -WorkspaceId $wsId -RetentionDays 32 -QueryExecutor $cleanExec
        } | Should -Throw '*1..31 days*'

        $ok = Invoke-AvdLogAnalyticsBenchmark -ProfileId 'host-logon-storm' -WorkspaceId $wsId -RetentionDays 31 -QueryExecutor $cleanExec
        foreach ($dKey in @(
            'burstOvershoot',
            'dcrDropProcessingFees',
            'purgeNonBilling',
            'egress',
            'amplsPrivateEndpoint',
            'resetHour',
            'postDeleteRetention',
            'queryConcurrency'
        )) {
            $ok.disclosures.Contains($dKey) | Should -BeTrue -Because "Missing disclosure '$dKey'"
            $ok.disclosures[$dKey] | Should -Not -BeNullOrEmpty
        }
    }
}
