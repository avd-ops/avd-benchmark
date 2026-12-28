#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:LauncherModule = Join-Path $script:RepoRoot 'scripts' 'twin' 'AvdUserTwinLauncher.psm1'
    $script:LauncherScript = Join-Path $script:RepoRoot 'scripts' 'twin' 'Invoke-AvdUserTwinLauncher.ps1'
    $script:BenchmarkModule = Join-Path $script:RepoRoot 'scripts' 'AvdBenchmark.psm1'

    Import-Module $script:LauncherModule -Force
    Import-Module $script:BenchmarkModule -Force

    function New-FakeSessionMeasured {
        param(
            [string]$SessionId = 'sess-1',
            [string]$Persona = 'medium',
            [string]$ManifestCommit = '5f630d870c1759727d8d20e44ecc7d0e34e9236c',
            [int]$N = 10,
            [int]$Censored = 0,
            [double]$SuccessRate = 100.0,
            [double]$P50 = 420.0,
            [double]$P95 = 980.0,
            [double]$P99 = 1120.0,
            [double]$InputP50 = 18.0,
            [double]$InputP95 = 42.0,
            [bool]$AllLogsUsed = $true,
            [bool]$DailyCapTruncated = $false
        )
        return [ordered]@{
            schema              = 'avd-benchmark-measured/v1'
            sessionId           = $SessionId
            profileId           = 'multisession-density'
            source              = 'sandbox'
            workloadClass       = $Persona
            manifestCommit      = $ManifestCommit
            sampleHostsCount    = 1
            sampleSessionsCount = 1
            windowHours         = 1
            gate                = 'pass'
            extensions          = [ordered]@{
                generator = [ordered]@{
                    kind    = 'user-twin'
                    version = '9.9.2'
                    persona = $Persona
                }
            }
            telemetryIntegrity  = [ordered]@{
                dailyCapTruncated      = $DailyCapTruncated
                ingestionFlushComplete = $true
                allLogsUsed            = $AllLogsUsed
            }
            metrics             = [ordered]@{
                actionLatencyMs    = [ordered]@{
                    n                  = $N
                    quantileMethod     = 'exact-hf7'
                    censoredCount      = $Censored
                    censoredLowerBound = 30000.0
                    stepTimeoutSec     = 30.0
                    p10                = 210.0
                    p50                = $P50
                    p90                = 880.0
                    p95                = $P95
                    p99                = $P99
                    min                = 180.0
                    max                = 1250.0
                }
                stepSuccessRatePct = $SuccessRate
                stepTimeoutRatePct = [Math]::Round(([double]$Censored / [double]$N) * 100.0, 1)
                inputDelayMs       = [ordered]@{
                    n              = 5
                    quantileMethod = 'exact-hf7'
                    p50            = $InputP50
                    p90            = 38.0
                    p95            = $InputP95
                    p99            = 55.0
                }
            }
            claims              = @([ordered]@{ claim = 'ref:session-host-sizing#multisession-vcpu-range'; observation = 'obs:sizing-floor-not-measured'; verdict = 'extends' })
        }
    }
}

Describe 'New-AvdUserTwinLaunchSchedule' {
    It 'produces deterministic staggered schedules and enforces transport invariants' {
        $s1 = New-AvdUserTwinLaunchSchedule -SessionCount 4 -MinSessionsRequired 2 -DriverVmCount 4 -RampIntervalSec 5 -JitterPct 15 -Seed 99 -Transport 'MsRdpEx'
        $s2 = New-AvdUserTwinLaunchSchedule -SessionCount 4 -MinSessionsRequired 2 -DriverVmCount 4 -RampIntervalSec 5 -JitterPct 15 -Seed 99 -Transport 'MsRdpEx'
        ($s1 | ConvertTo-Json -Compress) | Should -Be ($s2 | ConvertTo-Json -Compress)
        $s1.Count | Should -Be 4
        $s1[0].scheduledDelaySec | Should -Be 0
        $s1[3].scheduledDelaySec | Should -BeGreaterThan $s1[0].scheduledDelaySec

        { New-AvdUserTwinLaunchSchedule -SessionCount 1 -MinSessionsRequired 2 -DriverVmCount 2 } | Should -Throw '*MinSessionsRequired*'
        { New-AvdUserTwinLaunchSchedule -SessionCount 3 -DriverVmCount 1 -Transport 'MsRdpEx' } | Should -Throw '*sessionsPerDriverVm = 1*'

        $override = New-AvdUserTwinLaunchSchedule -SessionCount 3 -DriverVmCount 1 -Transport 'MsRdpEx' -AllowMultiSessionSingleDriver
        $override.Count | Should -Be 3

        $pw = New-AvdUserTwinLaunchSchedule -SessionCount 10 -DriverVmCount 2 -MaxContextsPerDriver 5 -Transport 'PlaywrightWebClient'
        $pw.Count | Should -Be 10
        { New-AvdUserTwinLaunchSchedule -SessionCount 11 -DriverVmCount 2 -MaxContextsPerDriver 5 -Transport 'PlaywrightWebClient' } | Should -Throw '*MaxContextsPerDriver*'
    }
}

Describe 'Test-AvdUserTwinRdpFile & Test-AvdUserTwinWebClientUrl' {
    It 'accepts brokered Entra ID RDP files and rejects raw IPs or embedded passwords' {
        $goodRdp = Join-Path $TestDrive 'brokered.rdp'
        Set-Content -LiteralPath $goodRdp -Value @(
            'enablerdsaadauth:i:1',
            'workspace id:s:lab-workspace.contoso.example',
            'gatewayhostname:s:rdgateway.wvd.microsoft.com'
        ) -Encoding ascii
        (Test-AvdUserTwinRdpFile -RdpFilePath $goodRdp).IsValid | Should -BeTrue

        $badIp = Join-Path $TestDrive 'rawip.rdp'
        Set-Content -LiteralPath $badIp -Value @(
            'enablerdsaadauth:i:1',
            'workspace id:s:lab-workspace',
            'full address:s:203.0.113.10:3389'
        ) -Encoding ascii
        (Test-AvdUserTwinRdpFile -RdpFilePath $badIp).IsValid | Should -BeFalse

        $badPwd = Join-Path $TestDrive 'pwd.rdp'
        Set-Content -LiteralPath $badPwd -Value @(
            'enablerdsaadauth:i:1',
            'gatewayhostname:s:rdgateway.wvd.microsoft.com',
            'password 51:b:01000000'
        ) -Encoding ascii
        (Test-AvdUserTwinRdpFile -RdpFilePath $badPwd).IsValid | Should -BeFalse

        $noAad = Join-Path $TestDrive 'noaad.rdp'
        Set-Content -LiteralPath $noAad -Value @('gatewayhostname:s:rdgateway.wvd.microsoft.com') -Encoding ascii
        (Test-AvdUserTwinRdpFile -RdpFilePath $noAad).IsValid | Should -BeFalse
    }

    It 'validates Web Client URLs across all four clouds and rejects leaks or IP literals' {
        # Commercial (Windows App apex + legacy WVD subdomain)
        (Test-AvdUserTwinWebClientUrl -Url 'https://windows.cloud.microsoft/' -CloudProfile 'commercial').IsValid | Should -BeTrue
        (Test-AvdUserTwinWebClientUrl -Url 'https://rdweb.wvd.microsoft.com/arm/webclient' -CloudProfile 'commercial').IsValid | Should -BeTrue

        # US Gov (Windows App USGov apex + subdomain + legacy WVD USGov; rejects commercial apex)
        (Test-AvdUserTwinWebClientUrl -Url 'https://windows.usgovcloud.microsoft/' -CloudProfile 'usgov').IsValid | Should -BeTrue
        (Test-AvdUserTwinWebClientUrl -Url 'https://service.windows.usgovcloud.microsoft/' -CloudProfile 'usgov').IsValid | Should -BeTrue
        (Test-AvdUserTwinWebClientUrl -Url 'https://client.wvd.azure.us/arm/webclient' -CloudProfile 'usgov').IsValid | Should -BeTrue
        (Test-AvdUserTwinWebClientUrl -Url 'https://windows.cloud.microsoft/' -CloudProfile 'usgov').IsValid | Should -BeFalse
        (Test-AvdUserTwinWebClientUrl -Url 'https://rdweb.wvd.microsoft.com/arm/webclient' -CloudProfile 'usgov').IsValid | Should -BeFalse

        # USSEC / USNat (cloud-profiles.json suffixes; mock domains rejected unless opted in)
        (Test-AvdUserTwinWebClientUrl -Url 'https://rdweb.wvd.azure.microsoft.scloud/arm/webclient' -CloudProfile 'ussec').IsValid | Should -BeTrue
        (Test-AvdUserTwinWebClientUrl -Url 'https://evil.scloud/webclient' -CloudProfile 'ussec').IsValid | Should -BeFalse
        (Test-AvdUserTwinWebClientUrl -Url 'https://web.internal.example.com/client' -CloudProfile 'ussec').IsValid | Should -BeFalse
        (Test-AvdUserTwinWebClientUrl -Url 'https://web.internal.example.com/client' -CloudProfile 'ussec' -AllowMockInternalHost).IsValid | Should -BeTrue

        (Test-AvdUserTwinWebClientUrl -Url 'https://rdweb.wvd.azure.eaglex.ic.gov/arm/webclient' -CloudProfile 'usnat').IsValid | Should -BeTrue
        (Test-AvdUserTwinWebClientUrl -Url 'https://evil.eaglex.ic.gov/webclient' -CloudProfile 'usnat').IsValid | Should -BeFalse
        (Test-AvdUserTwinWebClientUrl -Url 'https://web.internal.example.com/client' -CloudProfile 'usnat').IsValid | Should -BeFalse
        (Test-AvdUserTwinWebClientUrl -Url 'https://web.internal.example.com/client' -CloudProfile 'usnat' -AllowMockInternalHost).IsValid | Should -BeTrue

        # Protocol, credentials, IP literal, and query string rejections
        (Test-AvdUserTwinWebClientUrl -Url 'http://rdweb.wvd.microsoft.com/arm/webclient' -CloudProfile 'commercial').IsValid | Should -BeFalse
        (Test-AvdUserTwinWebClientUrl -Url 'https://user:pass@rdweb.wvd.microsoft.com/arm/webclient' -CloudProfile 'commercial').IsValid | Should -BeFalse
        (Test-AvdUserTwinWebClientUrl -Url 'https://203.0.113.5/webclient' -CloudProfile 'commercial').IsValid | Should -BeFalse
        (Test-AvdUserTwinWebClientUrl -Url 'https://rdweb.wvd.microsoft.com/arm/webclient?token=abc' -CloudProfile 'commercial').IsValid | Should -BeFalse
    }
}

Describe 'Merge-AvdUserTwinSessionResults' {
    It 'merges multiple sessions, computes timeToConnectMs and sessionsPerVcpuTested, and strips sessionId' {
        $s1 = New-FakeSessionMeasured -SessionId 'sess-a' -N 10 -Censored 0 -SuccessRate 100.0
        $s2 = New-FakeSessionMeasured -SessionId 'sess-b' -N 10 -Censored 0 -SuccessRate 100.0 -P50 510.0 -InputP95 55.0
        $s3 = New-FakeSessionMeasured -SessionId 'sess-c' -N 10 -Censored 0 -SuccessRate 100.0 -P50 480.0 -InputP95 49.0
        $s4 = New-FakeSessionMeasured -SessionId 'sess-d' -N 10 -Censored 0 -SuccessRate 100.0 -P50 530.0 -InputP95 62.0

        $launches = @(
            [pscustomobject]@{ slotIndex = 0; succeeded = $true; timedOut = $false; durationMs = 4200.0 },
            [pscustomobject]@{ slotIndex = 1; succeeded = $true; timedOut = $false; durationMs = 4800.0 },
            [pscustomobject]@{ slotIndex = 2; succeeded = $true; timedOut = $false; durationMs = 5100.0 },
            [pscustomobject]@{ slotIndex = 3; succeeded = $true; timedOut = $false; durationMs = 4600.0 }
        )

        $merged = Merge-AvdUserTwinSessionResults `
            -SessionResults @($s1, $s2, $s3, $s4) `
            -ProfileId 'host-logon-storm' `
            -LaunchResults $launches `
            -LaunchTimeoutSec 120 `
            -SampleHostsCount 1 `
            -HostVcpuCount 8

        $merged.sampleSessionsCount | Should -Be 4
        $merged.metrics.actionLatencyMs.n | Should -Be 40
        $merged.metrics.actionLatencyMs.Contains('p95') | Should -BeTrue
        $merged.metrics.actionLatencyMs.Contains('p99') | Should -BeTrue
        $merged.metrics.timeToConnectMs.n | Should -Be 4
        $merged.metrics.connectionFailureRatePct | Should -Be 0.0
        $merged.metrics.sessionsPerVcpuTested | Should -Be 0.5
        $merged.gate | Should -Be 'insufficient'
        $merged.Contains('sessionId') | Should -BeFalse
    }

    It 'omits p95 and p99 under ADR 0059 when pooled timeout rate exceeds 5 percent and aligns gate to predicates.json' {
        $s1 = New-FakeSessionMeasured -SessionId 'sess-1' -N 10 -Censored 1 -SuccessRate 90.0
        $s2 = New-FakeSessionMeasured -SessionId 'sess-2' -N 10 -Censored 1 -SuccessRate 90.0

        $merged = Merge-AvdUserTwinSessionResults -SessionResults @($s1, $s2)
        $merged.metrics.stepTimeoutRatePct | Should -Be 10.0
        $merged.metrics.actionLatencyMs.censoredCount | Should -Be 2
        $merged.metrics.actionLatencyMs.Contains('p95') | Should -BeFalse
        $merged.metrics.actionLatencyMs.Contains('p99') | Should -BeFalse
        $merged.gate | Should -Be 'insufficient'

        $s3 = New-FakeSessionMeasured -SessionId 'sess-3' -N 10 -Censored 0 -SuccessRate 100.0 -InputP95 50.0
        $s4 = New-FakeSessionMeasured -SessionId 'sess-4' -N 10 -Censored 0 -SuccessRate 100.0 -InputP95 60.0
        $passMerged = Merge-AvdUserTwinSessionResults -SessionResults @($s1, $s2, $s3, $s4) -WindowHours 0.25
        $passMerged.metrics.inputDelayMs.n | Should -Be 20
        $passMerged.gate | Should -Be 'pass'

        $sf1 = New-FakeSessionMeasured -SessionId 'sess-f1' -N 10 -InputP95 110.0
        $sf2 = New-FakeSessionMeasured -SessionId 'sess-f2' -N 10 -InputP95 120.0
        $sf3 = New-FakeSessionMeasured -SessionId 'sess-f3' -N 10 -InputP95 130.0
        $sf4 = New-FakeSessionMeasured -SessionId 'sess-f4' -N 10 -InputP95 140.0
        $failMerged = Merge-AvdUserTwinSessionResults -SessionResults @($sf1, $sf2, $sf3, $sf4) -WindowHours 0.25
        $failMerged.gate | Should -Be 'fail'

        $shortMerged = Merge-AvdUserTwinSessionResults -SessionResults @($s1, $s2, $s3, $s4) -WindowHours 0.1
        $shortMerged.gate | Should -Be 'insufficient'
    }

    It 'rejects duplicate sessionId, persona mismatch, commit mismatch, and leaks' {
        $s1 = New-FakeSessionMeasured -SessionId 'dup'
        $s2 = New-FakeSessionMeasured -SessionId 'dup'
        { Merge-AvdUserTwinSessionResults -SessionResults @($s1, $s2) } | Should -Throw '*Duplicate sessionId*'

        $sp = New-FakeSessionMeasured -SessionId 's-p' -Persona 'heavy'
        { Merge-AvdUserTwinSessionResults -SessionResults @($s1, $sp) } | Should -Throw '*Mismatched persona*'

        $sc = New-FakeSessionMeasured -SessionId 's-c' -ManifestCommit ('a' * 40)
        { Merge-AvdUserTwinSessionResults -SessionResults @($s1, $sc) } | Should -Throw '*Mismatched manifestCommit*'

        $leak = New-FakeSessionMeasured -SessionId 's-l'
        $leak.extensions.generator.version = '192.0.2.1'
        { Merge-AvdUserTwinSessionResults -SessionResults @($leak, $s1) } | Should -Throw '*leak check*'
    }
}

Describe 'Invoke-AvdUserTwinLauncher.ps1' {
    It 'refuses execution on SUT role and requires -DriverVmConfirmed for real runs' {
        $outPath = Join-Path $TestDrive 'refused.json'
        $prev = $env:AVD_BENCHMARK_HOST_ROLE
        try {
            $env:AVD_BENCHMARK_HOST_ROLE = 'sut'
            { & $script:LauncherScript -OutputPath $outPath } | Should -Throw '*driver-VM-only*'
        } finally {
            $env:AVD_BENCHMARK_HOST_ROLE = $prev
        }
        { & $script:LauncherScript -OutputPath $outPath } | Should -Throw '*DriverVmConfirmed*'
    }

    It 'runs DI-mocked MsRdpEx and PlaywrightWebClient launches and produces C25 v2 valid aggregates' {
        $rdpPath = Join-Path $TestDrive 'lab.rdp'
        $exePath = Join-Path $TestDrive 'msrdc-stub.exe'
        $pwScript = Join-Path $TestDrive 'pw-stub.mjs'
        Set-Content -LiteralPath $rdpPath -Value @('enablerdsaadauth:i:1', 'workspace id:s:lab-ws') -Encoding ascii
        Set-Content -LiteralPath $exePath -Value 'stub' -Encoding ascii
        Set-Content -LiteralPath $pwScript -Value '// stub' -Encoding ascii

        $outMs = Join-Path $TestDrive 'ms-merged.json'
        $sumMs = Join-Path $TestDrive 'ms-summary.json'
        $mockLauncher = {
            param($slot, $timeoutSec)
            $null = $timeoutSec
            return [pscustomobject]@{ Succeeded = $true; TimedOut = $false; ExitCode = 0; DurationMs = (3000.0 + ($slot.slotIndex * 250.0)) }
        }
        $mockCollector = {
            param($launches)
            $null = $launches
            return @(
                (New-FakeSessionMeasured -SessionId 'ms-1'),
                (New-FakeSessionMeasured -SessionId 'ms-2' -P50 470.0)
            )
        }

        $merged = & $script:LauncherScript `
            -ProfileId 'multisession-density' `
            -Transport 'MsRdpEx' `
            -SessionCount 2 `
            -MinSessionsRequired 2 `
            -DriverVmCount 2 `
            -RdpFilePath $rdpPath `
            -MsRdpExExecutablePath $exePath `
            -HostVcpuCount 8 `
            -OutputPath $outMs `
            -LaunchSummaryPath $sumMs `
            -SkipWait `
            -SessionLauncher $mockLauncher `
            -SessionResultCollector $mockCollector

        Test-Path -LiteralPath $outMs | Should -BeTrue
        Test-Path -LiteralPath $sumMs | Should -BeTrue
        $merged.sampleSessionsCount | Should -Be 2
        $merged.metrics.sessionsPerVcpuTested | Should -Be 0.25

        $c25 = Invoke-AvdBenchmarkProfile `
            -ProfileId 'multisession-density' `
            -Mode 'SandboxBatch' `
            -SandboxBatchApproval 'go batch twin-launch $1.00' `
            -MeasuredDataPath $outMs
        $check = Test-AvdBenchmarkResult -InputObject $c25
        $check.IsValid | Should -BeTrue -Because ($check.Errors -join '; ')
        $c25.extensions.generator.kind | Should -Be 'user-twin'

        $outPw = Join-Path $TestDrive 'pw-launch.json'
        $summary = & $script:LauncherScript `
            -ProfileId 'host-logon-storm' `
            -Transport 'PlaywrightWebClient' `
            -CloudProfile 'usgov' `
            -SessionCount 2 `
            -MinSessionsRequired 2 `
            -DriverVmCount 1 `
            -WebClientUrl 'https://client.wvd.azure.us/arm/webclient' `
            -PlaywrightScriptPath $pwScript `
            -OutputPath $outPw `
            -SkipWait `
            -SessionLauncher $mockLauncher
        $summary.schema | Should -Be 'avd-user-twin-launch/v1'
        $summary.succeededCount | Should -Be 2
    }
}
