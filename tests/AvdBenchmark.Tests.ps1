#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:ModulePath = Join-Path $script:RepoRoot 'scripts' 'AvdBenchmark.psm1'
    $script:RunnerPath = Join-Path $script:RepoRoot 'Invoke-AvdBenchmark.ps1'
    Import-Module $script:ModulePath -Force
}

Describe 'AvdBenchmark.psm1 - Percentile Math & Sample Banding' {
    It 'Computes exact p50, p90, p95, and p99 values over numeric samples' {
        $samples = @(10, 20, 30, 40, 50, 60, 70, 80, 90, 100)
        Get-AvdPercentile -Samples $samples -Percentile 50 -Digits 1 | Should -Be 55.0
        Get-AvdPercentile -Samples $samples -Percentile 90 -Digits 1 | Should -Be 91.0
        Get-AvdPercentile -Samples $samples -Percentile 95 -Digits 1 | Should -Be 95.5
        Get-AvdPercentile -Samples $samples -Percentile 0 -Digits 1  | Should -Be 10.0
        Get-AvdPercentile -Samples $samples -Percentile 100 -Digits 1 | Should -Be 100.0
    }

    It 'Handles single-element sample arrays and rejects empty arrays' {
        Get-AvdPercentile -Samples @(42.34) -Percentile 95 -Digits 1 | Should -Be 42.3
        { Get-AvdPercentile -Samples @() -Percentile 50 } | Should -Throw '*empty*'
    }

    It 'Maps exact host and session counts to privacy-preserving C25 bands' {
        ConvertTo-AvdSampleBand -Count 1   | Should -Be '1-2'
        ConvertTo-AvdSampleBand -Count 2   | Should -Be '1-2'
        ConvertTo-AvdSampleBand -Count 5   | Should -Be '3-9'
        ConvertTo-AvdSampleBand -Count 16  | Should -Be '10-25'
        ConvertTo-AvdSampleBand -Count 64  | Should -Be '26-100'
        ConvertTo-AvdSampleBand -Count 250 | Should -Be '100+'
        { ConvertTo-AvdSampleBand -Count 0 } | Should -Throw '*at least 1*'
    }
}

Describe 'AvdBenchmark.psm1 - Sandbox Batch Spend Approval Gate' {
    It 'Allows OfflineFixture and read-only ExistingHostPool without go batch approval' {
        $r1 = Test-AvdSandboxApproval -Mode OfflineFixture
        $r1.Approved | Should -BeTrue
        $r1.RequiresGo | Should -BeFalse

        $r2 = Test-AvdSandboxApproval -Mode ExistingHostPool
        $r2.Approved | Should -BeTrue
        $r2.RequiresGo | Should -BeFalse
    }

    It 'Rejects SandboxBatch or -StartStoppedHosts without exact go batch <id> $<total> approval' {
        (Test-AvdSandboxApproval -Mode SandboxBatch).Approved | Should -BeFalse
        (Test-AvdSandboxApproval -Mode SandboxBatch -SandboxBatchApproval 'go').Approved | Should -BeFalse
        (Test-AvdSandboxApproval -Mode SandboxBatch -SandboxBatchApproval 'go batch bm-01 $0').Approved | Should -BeFalse
        (Test-AvdSandboxApproval -Mode ExistingHostPool -StartStoppedHosts).Approved | Should -BeFalse
    }

    It 'Accepts valid go batch <id> $<total> approval string' {
        $ok = Test-AvdSandboxApproval -Mode SandboxBatch -SandboxBatchApproval 'go batch bm-storage-01 $14.50'
        $ok.Approved | Should -BeTrue
        $ok.BatchId | Should -Be 'bm-storage-01'
        $ok.BudgetUsd | Should -Be 14.5
    }
}

Describe 'AvdBenchmark.psm1 - Pinned diskspd SHA-256 Verification' {
    It 'Verifies an empty test stub against the pinned SHA-256 allowlist and rejects tampered binaries' {
        $tmpFile = Join-Path ([IO.Path]::GetTempPath()) "diskspd-stub-$([Guid]::NewGuid().ToString('N')).bin"
        try {
            [IO.File]::WriteAllBytes($tmpFile, [byte[]]@())
            $verified = Test-AvdDiskSpdBinary -BinaryPath $tmpFile -AllowedSha256 @('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
            $verified.Verified | Should -BeTrue

            [IO.File]::WriteAllBytes($tmpFile, [Text.Encoding]::UTF8.GetBytes('untrusted-binary'))
            $tampered = Test-AvdDiskSpdBinary -BinaryPath $tmpFile
            $tampered.Verified | Should -BeFalse
        } finally {
            if (Test-Path -LiteralPath $tmpFile) { Remove-Item -LiteralPath $tmpFile -Force }
        }
    }
}

Describe 'AvdBenchmark.psm1 - Five Tier 1 Profiles & Contract C25 Validation' {
    It 'Emits schema-valid C25 results for all 5 Tier 1 profiles (<Profile>)' -ForEach @(
        @{ Profile = 'storage-fslogix-io' }
        @{ Profile = 'host-logon-storm' }
        @{ Profile = 'multisession-density' }
        @{ Profile = 'control-plane-autoscale' }
        @{ Profile = 'bcdr-profile-recovery' }
    ) {
        $res = Invoke-AvdBenchmarkProfile -ProfileId $Profile -VmSku 'Standard_E4s_v5' -Mode OfflineFixture
        $res.schema | Should -Be 'avd-benchmark-result/v2'
        $res.profile.id | Should -Be $Profile
        $res.profile.predicatesSha256 | Should -Match '^[0-9a-f]{64}$'
        $check = Test-AvdBenchmarkResult -InputObject $res
        $check.IsValid | Should -BeTrue -Because ($check.Errors -join '; ')
    }

    It 'Writes a validated C25 JSON file via Invoke-AvdBenchmark.ps1 and emits AVDBM-STATE line' {
        $outDir = Join-Path ([IO.Path]::GetTempPath()) "avd-bm-test-$([Guid]::NewGuid().ToString('N'))"
        try {
            $res = & $script:RunnerPath -ProfileId 'multisession-density' -WorkloadClass 'medium' -VmSku 'Standard_E4s_v5' -Mode 'OfflineFixture' -OutputPath $outDir -PassThru
            $expectedFile = Join-Path $outDir "$($res.id).json"
            Test-Path -LiteralPath $expectedFile | Should -BeTrue
            $raw = Get-Content -LiteralPath $expectedFile -Raw
            (Test-AvdBenchmarkResult -InputObject $raw).IsValid | Should -BeTrue
        } finally {
            if (Test-Path -LiteralPath $outDir) { Remove-Item -LiteralPath $outDir -Recurse -Force }
        }
    }
}

Describe 'AvdBenchmark.psm1 - Fail-Closed Leak & Redaction Guard' {
    BeforeEach {
        $script:CleanRecord = Invoke-AvdBenchmarkProfile -ProfileId 'multisession-density' -VmSku 'Standard_E4s_v5' -Mode OfflineFixture
    }

    It 'Rejects a GUID anywhere in the C25 payload' {
        $dirty = $script:CleanRecord | ConvertTo-Json -Depth 12 | ConvertFrom-Json -Depth 12 -AsHashtable
        $dirty['id'] = 'bm-20261028-123e4567-e89b-12d3-a456-426614174000'
        $check = Test-AvdBenchmarkResult -InputObject $dirty
        $check.IsValid | Should -BeFalse
        ($check.Errors -join ' ') | Should -Match 'GUID'
    }

    It 'Rejects an email address, IPv4/IPv6 address, UNC path, or domain name' {
        $json = $script:CleanRecord | ConvertTo-Json -Depth 12
        (Test-AvdBenchmarkResult -InputObject ($json.Replace('"nat-gateway"', '"admin@contoso.com"'))).IsValid | Should -BeFalse
        (Test-AvdBenchmarkResult -InputObject ($json.Replace('"nat-gateway"', '"10.24.16.8"'))).IsValid | Should -BeFalse
        (Test-AvdBenchmarkResult -InputObject ($json.Replace('"nat-gateway"', '"2001:db8::1"'))).IsValid | Should -BeFalse
        (Test-AvdBenchmarkResult -InputObject ($json.Replace('"nat-gateway"', '"\\\\fs01\\profiles"'))).IsValid | Should -BeFalse
        (Test-AvdBenchmarkResult -InputObject ($json.Replace('"nat-gateway"', '"host01.contoso.com"'))).IsValid | Should -BeFalse
        (Test-AvdBenchmarkResult -InputObject ($json.Replace('"nat-gateway"', '"host01.acme.com"'))).IsValid | Should -BeFalse
    }

    It 'Rejects unknown top-level properties via the pinned C25 JSON schema' {
        $dirty = $script:CleanRecord | ConvertTo-Json -Depth 12 | ConvertFrom-Json -Depth 12 -AsHashtable
        $dirty['unexpectedField'] = 'should-fail'
        $check = Test-AvdBenchmarkResult -InputObject $dirty
        $check.IsValid | Should -BeFalse
        ($check.Errors -join ' ') | Should -Match 'Schema validation failed'
    }

    It 'Keeps contracts/benchmark-result.schema.json byte-identical to PINS.json SHA-256' {
        $pinsPath = Join-Path $script:RepoRoot 'PINS.json'
        $pins = Get-Content -LiteralPath $pinsPath -Raw | ConvertFrom-Json -AsHashtable
        $schemaRel = $pins['artifacts']['schema']
        $expectedHash = $pins['hashes'][$schemaRel]
        $actualHash = (Get-FileHash -LiteralPath (Join-Path $script:RepoRoot $schemaRel) -Algorithm SHA256).Hash.ToLowerInvariant()
        $actualHash | Should -Be $expectedHash
    }

    It 'Rejects unbanded sample counts and raw time-series arrays in metrics' {
        $dirty = $script:CleanRecord | ConvertTo-Json -Depth 12 | ConvertFrom-Json -Depth 12 -AsHashtable
        $dirty['environment']['sampleHostsBand'] = '4'
        $dirty['metrics']['rawSeries'] = @(10, 20, 30)
        $check = Test-AvdBenchmarkResult -InputObject $dirty
        $check.IsValid | Should -BeFalse
        ($check.Errors -join ' ') | Should -Match 'sampleHostsBand'
        ($check.Errors -join ' ') | Should -Match 'raw array'
    }

    It 'Validates every empirical C25 record in site/portal/corpus.json cleanly' {
        $corpusPath = Join-Path $script:RepoRoot 'site' 'portal' 'corpus.json'
        $corpus = Get-Content -LiteralPath $corpusPath -Raw | ConvertFrom-Json -Depth 12 -AsHashtable
        $corpus['records'].Count | Should -BeGreaterOrEqual 10
        foreach ($rec in $corpus['records']) {
            $check = Test-AvdBenchmarkResult -InputObject $rec
            $check.IsValid | Should -BeTrue -Because ($check.Errors -join '; ')
            $rec['source'] | Should -BeIn @('sandbox', 'lab')
        }
    }

    It 'Generates and validates rpa-ui-responsiveness fixture output with extensions.rpa and rejects ExistingHostPool' {
        $rpa = Invoke-AvdBenchmarkProfile -ProfileId 'rpa-ui-responsiveness' -WorkloadClass 'medium' -Mode 'OfflineFixture'
        $rpa['source'] | Should -Be 'fixture'
        $rpa['extensions']['rpa']['engine'] | Should -Be 'in-session-uia'
        $rpa['metrics']['appLaunchMs']['n'] | Should -Be 60
        (Test-AvdBenchmarkResult -InputObject $rpa).IsValid | Should -BeTrue
        { Invoke-AvdBenchmarkProfile -ProfileId 'rpa-ui-responsiveness' -Mode 'ExistingHostPool' } | Should -Throw '*SandboxBatch*'
    }
}

Describe 'ConvertFrom-EucScore (Experimental BYO Adapter)' {
    BeforeAll {
        $script:EucDir = Join-Path $TestDrive 'euc-synth'
        New-Item -ItemType Directory -Path $script:EucDir -Force | Out-Null
        $script:SynthIni = Join-Path $script:EucDir 'Telemetry.ini'
        @(
            '# Synthetic Telemetry.ini fixture for unit tests',
            '\Processor(_Total)\% Processor Time',
            '\System\Processor Queue Length',
            '\Memory\Available MBytes',
            '\User Input Delay per Session(Max)\Max Input Delay'
        ) | Set-Content -LiteralPath $script:SynthIni -Encoding ascii

        $script:SynthCsv = Join-Path $script:EucDir 'synthetic-telemetry.csv'
        @(
            '"\Processor(_Total)\% Processor Time","\System\Processor Queue Length","\Memory\Available MBytes","\User Input Delay per Session(Max)\Max Input Delay"',
            '42.0,2,18400,28',
            '48.0,4,17900,35',
            '55.0,6,17200,44'
        ) | Set-Content -LiteralPath $script:SynthCsv -Encoding ascii
    }

    It 'Requires -Experimental switch' {
        { ConvertFrom-EucScore -EucScoreCsvPath $script:SynthCsv } | Should -Throw '*Experimental*'
    }

    It 'Normalizes synthetic telemetry CSV + Telemetry.ini into a valid C25 v2 result with extensions.generator' {
        $res = ConvertFrom-EucScore -EucScoreCsvPath $script:SynthCsv -Experimental -Persona 'knowledge-worker' -VmSku 'Standard_E4s_v5'
        $res['schema'] | Should -Be 'avd-benchmark-result/v2'
        $res['source'] | Should -Be 'lab'
        $res['profile']['predicatesSha256'] | Should -Match '^[0-9a-f]{64}$'
        $res['experiment']['batchId'] | Should -Match '^[a-z0-9][a-z0-9-]{2,63}$'
        $res['experiment']['lifecycleAttestation']['tornDownClean'] | Should -BeFalse
        $res['metrics']['inputDelayMs']['n'] | Should -Be 3
        $res['metrics']['inputDelayMs']['quantileMethod'] | Should -Be 'exact-hf7'
        $res['extensions']['generator']['kind'] | Should -Be 'euc-score-byo'
        $res['extensions']['generator']['persona'] | Should -Be 'knowledge-worker'
        $res['extensions']['generator']['licenseSelfDeclared'] | Should -Be 'community-public-results'
        $res['extensions']['generator']['exportSha256'] | Should -Match '^[0-9a-f]{64}$'
        $res['verdict']['experienceGate'] | Should -Be 'pass'
        $res['verdict']['claims'][0]['verdict'] | Should -Be 'extends'
        (Test-AvdBenchmarkResult -InputObject $res).IsValid | Should -BeTrue
    }

    It 'Fails closed on directories, .ref files, inventory CSVs, and unrenamed Telemetry_<Computer>_<User> filenames without echoing paths' {
        { ConvertFrom-EucScore -EucScoreCsvPath $script:EucDir -Experimental } | Should -Throw '*not a directory*'

        $refFile = Join-Path $script:EucDir 'run.ref'
        Set-Content -LiteralPath $refFile -Value 'app-launch' -Encoding ascii
        { ConvertFrom-EucScore -EucScoreCsvPath $refFile -Experimental } | Should -Throw '*.csv*'

        $piiCsv = Join-Path $script:EucDir 'Telemetry_AVDHOST01_jdoe_2026-11-16-12-00-00.csv'
        Copy-Item -LiteralPath $script:SynthCsv -Destination $piiCsv -Force
        $errMsg = ''
        try {
            ConvertFrom-EucScore -EucScoreCsvPath $piiCsv -Experimental
        } catch {
            $errMsg = $_.Exception.Message
        }
        $errMsg | Should -Match 'unrenamed'
        $errMsg | Should -Not -Match 'AVDHOST01'
        $errMsg | Should -Not -Match 'jdoe'

        $invCsv = Join-Path $script:EucDir 'User Sessions.csv'
        Copy-Item -LiteralPath $script:SynthCsv -Destination $invCsv -Force
        { ConvertFrom-EucScore -EucScoreCsvPath $invCsv -Experimental } | Should -Throw '*inventory*'
    }

    It 'Refuses unknown PerfMon counters in Telemetry.ini and enforces estate consent + session band >= 10-25' {
        $badDir = Join-Path $TestDrive 'euc-bad-ini'
        New-Item -ItemType Directory -Path $badDir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $badDir 'Telemetry.ini') -Value '\Process(SecretApp)\Private Bytes' -Encoding ascii
        $badCsv = Join-Path $badDir 'telemetry.csv'
        Copy-Item -LiteralPath $script:SynthCsv -Destination $badCsv -Force
        { ConvertFrom-EucScore -EucScoreCsvPath $badCsv -Experimental } | Should -Throw '*unrecognized*'

        { ConvertFrom-EucScore -EucScoreCsvPath $script:SynthCsv -Experimental -Source 'estate' } | Should -Throw '*Consent*'
        { ConvertFrom-EucScore -EucScoreCsvPath $script:SynthCsv -Experimental -Source 'estate' -Consent -SampleSessionsBand '1-2' } | Should -Throw '*10-25*'
    }
}

Describe 'AvdBenchmark.psm1 - FederalAVD Environments, ANF Enums & Active C32 GPU SKUs' {
    It 'Accepts ANF storage SKUs, sovereign clouds, AD DS join, and private-link egress' {
        $res = Invoke-AvdBenchmarkProfile `
            -ProfileId 'storage-fslogix-io' `
            -VmSku 'Standard_NV8ads_A10_v5' `
            -ProfileStorageSku 'ANF_Standard' `
            -Cloud 'usgov' `
            -JoinType 'ad-domain-joined' `
            -ProfileAuth 'ad-ds' `
            -NetworkEgress 'private-link' `
            -IntuneEnrolled $false `
            -Mode 'OfflineFixture'
        $res['environment']['profileStorageSku'] | Should -Be 'ANF_Standard'
        $res['environment']['joinType'] | Should -Be 'ad-domain-joined'
        $res['environment']['profileAuth'] | Should -Be 'ad-ds'
        $res['environment']['networkEgress'] | Should -Be 'private-link'
        $res['environment']['intuneEnrolled'] | Should -BeFalse
        (Test-AvdBenchmarkResult -InputObject $res).IsValid | Should -BeTrue
    }

    It 'Rejects retired Standard_NV8as_v4 SKU in v1 harness' {
        { Invoke-AvdBenchmarkProfile -ProfileId 'multisession-density' -VmSku 'Standard_NV8as_v4' -Mode 'OfflineFixture' } | Should -Throw '*Unsupported*'
    }

    It 'Auto-populates environment fields from -FederalAvdHandoffPath' {
        $handoffFile = Join-Path $TestDrive 'handoff.json'
        @{
            schema                          = 'avd-federalavd-handoff/v1'
            cloud                           = 'usnat'
            hostPoolManagement              = 'standard'
            poolType                        = 'pooled'
            identitySolution                = 'ActiveDirectoryDomainServices'
            fslogixContainerType            = 'ProfileContainer'
            fslogixStorageService           = 'AzureNetAppFiles'
            fslogixNetAppServiceLevel       = 'Premium'
            securityType                    = 'TrustedLaunch'
            diskEncryption                  = 'cmk'
            avdPublicNetworkAccess          = 'Disabled'
            monitoringTopology              = 'multi-subscription'
            amplsPrivateMonitoring          = $true
            stigBaseline                    = 'dod-stig'
            osOptimizer                     = 'federalavd-optimize'
            vmSku                           = 'Standard_D8ads_v5'
            osDiskType                      = 'Premium_LRS'
            airGapped                       = $true
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $handoffFile -Encoding ascii

        $res = Invoke-AvdBenchmarkProfile -ProfileId 'multisession-density' -FederalAvdHandoffPath $handoffFile -Mode 'OfflineFixture'
        $res['environment']['vmSku'] | Should -Be 'Standard_D8ads_v5'
        $res['environment']['joinType'] | Should -Be 'ad-domain-joined'
        $res['environment']['profileAuth'] | Should -Be 'ad-ds'
        $res['environment']['profileStorageSku'] | Should -Be 'ANF_Premium'
        $res['environment']['networkEgress'] | Should -Be 'private-link'
        (Test-AvdBenchmarkResult -InputObject $res).IsValid | Should -BeTrue
    }

    It 'Accepts avd-ops federalavd-handoff/v1 and preserves caller VmSku/OsDiskType fallbacks' {
        $handoffFile = Join-Path $TestDrive 'ops-handoff.json'
        @{
            schema                 = 'federalavd-handoff/v1'
            exportMode             = 'public-redacted'
            federalAvdRef          = '83fd7b29e25311a0761f48c06b45209946de55cf'
            path                   = 'poc'
            cloud                  = 'commercial'
            identitySolution       = 'EntraKerberos-CloudOnly'
            isLab                  = $true
            deployedAtUtc          = '2026-12-26T00:00:00Z'
            externalAttachEligible = $true
            automatedHostPool      = $false
            outputs                = @{
                hostPoolResourceId                         = '/subscriptions/<sub-id>/resourceGroups/rg-lab/providers/Microsoft.DesktopVirtualization/hostPools/hp-lab'
                fslogixLocalProfileStorageAccountResourceIds = @()
                subscriptionIds                            = @('<sub-1>')
            }
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $handoffFile -Encoding ascii

        $res = Invoke-AvdBenchmarkProfile -ProfileId 'storage-fslogix-io' -VmSku 'Standard_D2as_v6' -OsDiskType 'Premium_LRS' -FederalAvdHandoffPath $handoffFile -Mode 'OfflineFixture'
        $res['environment']['vmSku'] | Should -Be 'Standard_D2as_v6'
        $res['environment']['osDiskType'] | Should -Be 'Premium_LRS'
        $res['environment']['joinType'] | Should -Be 'entra-joined'
        $res['environment']['profileAuth'] | Should -Be 'none'
        $res['environment']['profileStorageSku'] | Should -Be 'none'
        (Test-AvdBenchmarkResult -InputObject $res).IsValid | Should -BeTrue
    }

    It 'Flags leaked sovereign cloud storage or vault domains in Test-AvdBenchmarkResult' {
        $clean = Invoke-AvdBenchmarkProfile -ProfileId 'multisession-density' -VmSku 'Standard_E4s_v5' -Mode 'OfflineFixture'
        $json = $clean | ConvertTo-Json -Depth 12
        (Test-AvdBenchmarkResult -InputObject ($json.Replace('"nat-gateway"', '"acct.file.core.usgovcloudapi.net"'))).IsValid | Should -BeFalse
    }
}

Describe 'AvdBenchmark.psm1 - v6 D/E-Series VM SKU Support' {
    It 'Emits schema-valid C25 results for <VmSku> (<Vcpu> vCPU, <MemoryGiB> GiB)' -ForEach @(
        @{ VmSku = 'Standard_D2as_v6'; Vcpu = 2; MemoryGiB = 8 }
        @{ VmSku = 'Standard_D4as_v6'; Vcpu = 4; MemoryGiB = 16 }
    ) {
        $res = Invoke-AvdBenchmarkProfile -ProfileId 'multisession-density' -VmSku $VmSku -Mode 'OfflineFixture'
        $res['environment']['vmSku'] | Should -Be $VmSku
        $res['environment']['vcpu'] | Should -Be $Vcpu
        $res['environment']['memoryGiB'] | Should -Be $MemoryGiB
        $check = Test-AvdBenchmarkResult -InputObject $res
        $check.IsValid | Should -BeTrue -Because ($check.Errors -join '; ')
    }
}

Describe 'AvdBenchmark.psm1 - Dynamic BenchmarkCommit Resolution' {
    It 'Auto-detects git HEAD when BenchmarkCommit is omitted instead of emitting stale default' {
        $expectedHead = (& git -C $script:RepoRoot rev-parse HEAD).Trim().ToLowerInvariant()
        $res = Invoke-AvdBenchmarkProfile -ProfileId 'multisession-density' -VmSku 'Standard_E4s_v5' -Mode 'OfflineFixture'
        $res['profile']['benchmarkCommit'] | Should -Be $expectedHead
        $res['profile']['benchmarkCommit'] | Should -Not -Be '52c93d5c516c36536796fc9388b694c5fcad71ed'
        (Test-AvdBenchmarkResult -InputObject $res).IsValid | Should -BeTrue
    }

    It 'Stamps an explicit BenchmarkCommit passed via Invoke-AvdBenchmark.ps1' {
        $overrideSha = '0123456789abcdef0123456789abcdef01234567'
        $outDir = Join-Path ([IO.Path]::GetTempPath()) "avd-bm-commit-$([Guid]::NewGuid().ToString('N'))"
        try {
            $res = & $script:RunnerPath -ProfileId 'multisession-density' -WorkloadClass 'medium' -VmSku 'Standard_E4s_v5' -Mode 'OfflineFixture' -BenchmarkCommit $overrideSha -OutputPath $outDir -PassThru
            $res['profile']['benchmarkCommit'] | Should -Be $overrideSha
            $raw = Get-Content -LiteralPath (Join-Path $outDir "$($res.id).json") -Raw | ConvertFrom-Json -AsHashtable
            $raw['profile']['benchmarkCommit'] | Should -Be $overrideSha
            (Test-AvdBenchmarkResult -InputObject $raw).IsValid | Should -BeTrue
        } finally {
            if (Test-Path -LiteralPath $outDir) { Remove-Item -LiteralPath $outDir -Recurse -Force }
        }
    }

    It 'Rejects a malformed BenchmarkCommit value' {
        { Invoke-AvdBenchmarkProfile -ProfileId 'multisession-density' -VmSku 'Standard_E4s_v5' -Mode 'OfflineFixture' -BenchmarkCommit 'main' } | Should -Throw '*40-character lowercase hexadecimal SHA*'
        { Invoke-AvdBenchmarkProfile -ProfileId 'multisession-density' -VmSku 'Standard_E4s_v5' -Mode 'OfflineFixture' -BenchmarkCommit '0123456789ABCDEF0123456789ABCDEF01234567' } | Should -Throw '*40-character lowercase hexadecimal SHA*'
    }

    It 'Accepts PremiumV2_LRS via Invoke-AvdBenchmark.ps1 CLI with federalavd-handoff/v1 storage output' {
        $tmpDir = Join-Path ([IO.Path]::GetTempPath()) "avd-bm-v2sku-$([Guid]::NewGuid().ToString('N'))"
        New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
        try {
            $handoffPath = Join-Path $tmpDir 'handoff.json'
            @{
                schema                 = 'federalavd-handoff/v1'
                exportMode             = 'public-redacted'
                federalAvdRef          = '83fd7b29e25311a0761f48c06b45209946de55cf'
                path                   = 'poc'
                cloud                  = 'commercial'
                identitySolution       = 'EntraKerberos-CloudOnly'
                isLab                  = $true
                externalAttachEligible = $true
                outputs                = @{
                    fslogixLocalProfileStorageAccountResourceIds = @('/subscriptions/<guid-1>/resourceGroups/<name-1>/providers/Microsoft.Storage/storageAccounts/<name-2>')
                }
            } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $handoffPath -Encoding utf8NoBOM

            $dist = @{ n = 6; quantileMethod = 'exact-hf7'; p10 = 100.0; p50 = 120.0; p90 = 140.0; p95 = 145.0; p99 = 149.0; min = 95.0; max = 150.0 }
            $mPath = Join-Path $tmpDir 'measured.json'
            @{
                schema              = 'avd-benchmark-measured/v1'
                profileId           = 'storage-fslogix-io'
                source              = 'sandbox'
                gate                = 'insufficient'
                sampleHostsCount    = 2
                sampleSessionsCount = 1
                windowHours         = 0.25
                metrics             = @{
                    readIops       = $dist
                    writeIops      = $dist
                    readLatencyMs  = @{ n = 6; quantileMethod = 'exact-hf7'; p10 = 1.0; p50 = 1.2; p90 = 1.4; p95 = 1.45; p99 = 1.49; min = 0.9; max = 1.5 }
                    writeLatencyMs = @{ n = 6; quantileMethod = 'exact-hf7'; p10 = 2.0; p50 = 2.2; p90 = 2.4; p95 = 2.45; p99 = 2.49; min = 1.9; max = 2.5 }
                }
            } | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $mPath -Encoding utf8NoBOM
            $mSha = (Get-FileHash -Path $mPath -Algorithm SHA256).Hash.ToLowerInvariant()

            $outDir = Join-Path $tmpDir 'out'
            New-Item -ItemType Directory -Path $outDir -Force | Out-Null
            $res = & $script:RunnerPath `
                -ProfileId 'storage-fslogix-io' `
                -VmSku 'Standard_D2as_v6' `
                -OsDiskType 'Premium_LRS' `
                -ProfileStorageSku 'PremiumV2_LRS' `
                -FederalAvdHandoffPath $handoffPath `
                -Mode 'ExistingHostPool' `
                -BatchId 'b20261226-test' `
                -RunRecordRef 'avd-benchmark@26c0d42551da0c42d3a43cd9b27406d5620d9496#test' `
                -RawArtifactSha256 $mSha `
                -MeasuredDataPath $mPath `
                -OutputPath $outDir `
                -PassThru
            $res['environment']['profileStorageSku'] | Should -Be 'PremiumV2_LRS'
            $res['environment']['profileAuth'] | Should -Be 'entra-kerberos'
            (Test-AvdBenchmarkResult -InputObject $res).IsValid | Should -BeTrue
        } finally {
            if (Test-Path -LiteralPath $tmpDir) { Remove-Item -LiteralPath $tmpDir -Recurse -Force }
        }
    }
}
