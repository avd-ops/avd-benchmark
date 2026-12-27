#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:SelfTestPath = $PSCommandPath
    $script:BootstrapPath = Join-Path $script:RepoRoot 'infra' 'driver-vm' 'driver-bootstrap.ps1'
    $script:DriverCaptureProj = Join-Path $script:RepoRoot 'src' 'AvdBenchmark.DriverCapture' 'AvdBenchmark.DriverCapture.csproj'

    function script:Resolve-Dotnet8SdkExe {
        $candidates = @()
        if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            $candidates += (Join-Path $env:LOCALAPPDATA 'Microsoft' 'dotnet' 'dotnet.exe')
        }
        $cmd = Get-Command dotnet -ErrorAction SilentlyContinue
        if ($cmd) {
            $candidates += $cmd.Source
        }
        foreach ($exe in $candidates) {
            if (-not [string]::IsNullOrWhiteSpace($exe) -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
                $sdks = & $exe --list-sdks 2>$null
                if ($LASTEXITCODE -eq 0 -and @($sdks | Where-Object { $_ -match '^8\.' }).Count -gt 0) {
                    return $exe
                }
            }
        }
        return $null
    }

    function script:New-TestInstallBundle {
        param(
            [Parameter(Mandatory)][string]$RootPath,
            [string[]]$FileNames = @('AvdBenchmark.DriverCapture.exe'),
            [switch]$TamperFile
        )

        New-Item -ItemType Directory -Path $RootPath -Force | Out-Null
        $utf8 = [System.Text.UTF8Encoding]::new($false)
        $entries = [System.Collections.Generic.List[hashtable]]::new()

        foreach ($rel in ($FileNames | Sort-Object)) {
            $full = Join-Path $RootPath $rel
            $parent = Split-Path -Parent $full
            if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
                New-Item -ItemType Directory -Path $parent -Force | Out-Null
            }
            $content = "stub-binary-for-$rel`n"
            [System.IO.File]::WriteAllText($full, $content, $utf8)
            $hash = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
            $entries.Add(@{
                path   = ($rel -replace '\\', '/')
                sha256 = $hash
            })
        }

        $manifestObj = [ordered]@{
            schema = 'avd-benchmark-rpa-manifest/v1'
            files  = @($entries)
        }
        $manifestPath = Join-Path $RootPath 'manifest.sha256.json'
        [System.IO.File]::WriteAllText($manifestPath, ($manifestObj | ConvertTo-Json -Depth 6), $utf8)

        if ($TamperFile -and $FileNames.Count -gt 0) {
            $firstPath = Join-Path $RootPath $FileNames[0]
            [System.IO.File]::WriteAllText($firstPath, "tampered-content`n", $utf8)
        }

        return $manifestPath
    }

    function script:New-MockEgressProbe {
        param(
            [string[]]$AllowExternalMatch = @(),
            [switch]$FailInternalHealth
        )

        return {
            param($Target)
            $ep = "$Target"
            foreach ($extPattern in $AllowExternalMatch) {
                if ($ep -like $extPattern) {
                    return [pscustomobject]@{ Endpoint = $ep; Connected = $true }
                }
            }
            if ($ep -like '10.0.0.10*') {
                return [pscustomobject]@{ Endpoint = $ep; Connected = (-not $FailInternalHealth) }
            }
            return [pscustomobject]@{ Endpoint = $ep; Connected = $false }
        }.GetNewClosure()
    }
}

Describe '1. AvdBenchmark.DriverCapture Build, --self-test & --drain-ledger Guards' {
    It 'Builds AvdBenchmark.DriverCapture.csproj (-c Release) into TestDrive and passes --self-test without extra bundle artifacts' -Skip:(-not $IsWindows) {
        $dotnet = Resolve-Dotnet8SdkExe
        $dotnet | Should -Not -BeNullOrEmpty -Because '.NET 8 SDK must be installed to build net48 DriverCapture'

        Test-Path -LiteralPath $script:DriverCaptureProj -PathType Leaf | Should -BeTrue
        $bundleDir = Join-Path $TestDrive 'driver-capture-bundle'
        $buildOut = & $dotnet build $script:DriverCaptureProj -c Release -o $bundleDir 2>&1
        $LASTEXITCODE | Should -Be 0 -Because (($buildOut | ForEach-Object { "$_" }) -join "`n")

        $exePath = Join-Path $bundleDir 'AvdBenchmark.DriverCapture.exe'
        Test-Path -LiteralPath $exePath -PathType Leaf | Should -BeTrue

        $beforeFiles = @(Get-ChildItem -LiteralPath $bundleDir -Recurse -File | ForEach-Object { $_.FullName } | Sort-Object)
        $selfOut = & $exePath --self-test 2>&1
        $LASTEXITCODE | Should -Be 0 -Because (($selfOut | ForEach-Object { "$_" }) -join "`n")
        $afterFiles = @(Get-ChildItem -LiteralPath $bundleDir -Recurse -File | ForEach-Object { $_.FullName } | Sort-Object)
        ($afterFiles -join '|') | Should -Be ($beforeFiles -join '|') -Because '--self-test must not write extra files into bundle output directory'
    }

    It 'Drains valid held-input ledgers and rejects unknown keys, >64 KB files, disallowed VK 0x5B, and parent NTFS junctions' -Skip:(-not $IsWindows) {
        $dotnet = Resolve-Dotnet8SdkExe
        $dotnet | Should -Not -BeNullOrEmpty

        $bundleDir = Join-Path $TestDrive 'driver-drain-bundle'
        $workDir = Join-Path $TestDrive 'driver-drain-work'
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null

        $buildOut = & $dotnet build $script:DriverCaptureProj -c Release -o $bundleDir 2>&1
        $LASTEXITCODE | Should -Be 0 -Because (($buildOut | ForEach-Object { "$_" }) -join "`n")

        $exePath = Join-Path $bundleDir 'AvdBenchmark.DriverCapture.exe'
        $utf8 = [System.Text.UTF8Encoding]::new($false)
        $ticks = [DateTime]::UtcNow.Ticks
        $baseJson = "{`"schema`":`"avdbm-held-input-ledger/v1`",`"ownerPid`":$PID,`"ownerCreationTimeUtcTicks`":$ticks,`"entries`":[]}"

        # Valid empty ledger drains cleanly and removes file
        $validPath = Join-Path $workDir 'valid-empty.json'
        [System.IO.File]::WriteAllText($validPath, $baseJson, $utf8)
        & $exePath --drain-ledger $validPath
        $LASTEXITCODE | Should -Be 0
        Test-Path -LiteralPath $validPath | Should -BeFalse

        # Unknown root key rejected without deleting ledger
        $unkPath = Join-Path $workDir 'unknown-key.json'
        [System.IO.File]::WriteAllText($unkPath, "{`"schema`":`"avdbm-held-input-ledger/v1`",`"ownerPid`":$PID,`"ownerCreationTimeUtcTicks`":$ticks,`"unexpectedKey`":true,`"entries`":[]}", $utf8)
        & $exePath --drain-ledger $unkPath
        $LASTEXITCODE | Should -Not -Be 0
        Test-Path -LiteralPath $unkPath | Should -BeTrue

        # >64 KB (65537 bytes) rejected without deleting ledger
        $bigPath = Join-Path $workDir 'oversized.json'
        [System.IO.File]::WriteAllText($bigPath, ($baseJson + (' ' * (65537 - $baseJson.Length))), $utf8)
        & $exePath --drain-ledger $bigPath
        $LASTEXITCODE | Should -Not -Be 0
        Test-Path -LiteralPath $bigPath | Should -BeTrue

        # Disallowed VK 0x5B (91) rejected without deleting ledger
        $vkPath = Join-Path $workDir 'disallowed-vk-0x5B.json'
        [System.IO.File]::WriteAllText($vkPath, "{`"schema`":`"avdbm-held-input-ledger/v1`",`"ownerPid`":$PID,`"ownerCreationTimeUtcTicks`":$ticks,`"entries`":[{`"kind`":`"vk`",`"code`":91,`"extended`":false}]}", $utf8)
        & $exePath --drain-ledger $vkPath
        $LASTEXITCODE | Should -Not -Be 0 -Because 'Disallowed VK 0x5B must be rejected'
        Test-Path -LiteralPath $vkPath | Should -BeTrue

        # Parent-directory NTFS junction rejected and target file preserved
        $victimDir = Join-Path $workDir 'victim-dir'
        New-Item -ItemType Directory -Path $victimDir -Force | Out-Null
        $victimFile = Join-Path $victimDir 'victim-ledger.json'
        [System.IO.File]::WriteAllText($victimFile, $baseJson, $utf8)

        $junctionDir = Join-Path $workDir 'junction-parent'
        New-Item -ItemType Junction -Path $junctionDir -Target $victimDir | Out-Null
        try {
            $viaJunction = Join-Path $junctionDir 'victim-ledger.json'
            & $exePath --drain-ledger $viaJunction
            $LASTEXITCODE | Should -Not -Be 0 -Because '--drain-ledger must reject parent-directory NTFS junctions'
            Test-Path -LiteralPath $victimFile | Should -BeTrue -Because 'Target file behind parent NTFS junction must not be deleted'
        }
        finally {
            if (Test-Path -LiteralPath $junctionDir) {
                [System.IO.Directory]::Delete($junctionDir)
            }
        }
    }
}

Describe '2. driver-bootstrap.ps1 Egress Isolation Guard (-Action CheckEgressIsolation & -Action Start)' {
    BeforeAll {
        $script:CanaryBoth = @('example.com:443', '203.0.113.1:443')
        $script:HealthyInternal = '10.0.0.10:8444'
    }

    It 'Passes CheckEgressIsolation when RFC 5737 IP + DNS canaries fail, internal health succeeds, and subnet/NSG flags are isolated' {
        $probe = New-MockEgressProbe
        $res = & $script:BootstrapPath -Action CheckEgressIsolation `
            -CanaryEndpoints $script:CanaryBoth `
            -InternalHealthEndpoint $script:HealthyInternal `
            -SubnetDefaultOutboundAccess $false `
            -NsgEnabled $true `
            -EgressProbe $probe

        $null -ne $res | Should -BeTrue
    }

    It 'Fails closed when raw IP canary, DNS canary, or InternalHealthEndpoint is missing' {
        $probe = New-MockEgressProbe

        {
            & $script:BootstrapPath -Action CheckEgressIsolation `
                -CanaryEndpoints @('example.com:443') `
                -InternalHealthEndpoint $script:HealthyInternal `
                -EgressProbe $probe
        } | Should -Throw -Because 'Missing raw IP canary must fail closed'

        {
            & $script:BootstrapPath -Action CheckEgressIsolation `
                -CanaryEndpoints @('203.0.113.1:443') `
                -InternalHealthEndpoint $script:HealthyInternal `
                -EgressProbe $probe
        } | Should -Throw -Because 'Missing DNS canary must fail closed'

        {
            & $script:BootstrapPath -Action CheckEgressIsolation `
                -CanaryEndpoints $script:CanaryBoth `
                -InternalHealthEndpoint '' `
                -EgressProbe $probe
        } | Should -Throw -Because 'Missing InternalHealthEndpoint must fail closed'
    }

    It 'Fails closed when external canary connects or internal health endpoint fails' {
        $ipReachable = New-MockEgressProbe -AllowExternalMatch @('203.0.113.1*')
        {
            & $script:BootstrapPath -Action CheckEgressIsolation `
                -CanaryEndpoints $script:CanaryBoth `
                -InternalHealthEndpoint $script:HealthyInternal `
                -EgressProbe $ipReachable
        } | Should -Throw -Because 'Reachable raw IP canary must fail closed'

        $dnsReachable = New-MockEgressProbe -AllowExternalMatch @('example.com*')
        {
            & $script:BootstrapPath -Action CheckEgressIsolation `
                -CanaryEndpoints $script:CanaryBoth `
                -InternalHealthEndpoint $script:HealthyInternal `
                -EgressProbe $dnsReachable
        } | Should -Throw -Because 'Reachable DNS canary must fail closed'

        $internalDown = New-MockEgressProbe -FailInternalHealth
        {
            & $script:BootstrapPath -Action CheckEgressIsolation `
                -CanaryEndpoints $script:CanaryBoth `
                -InternalHealthEndpoint $script:HealthyInternal `
                -EgressProbe $internalDown
        } | Should -Throw -Because 'Unreachable InternalHealthEndpoint must fail closed'
    }

    It 'Fails closed when SubnetDefaultOutboundAccess is true or NsgEnabled is false' {
        $probe = New-MockEgressProbe

        {
            & $script:BootstrapPath -Action CheckEgressIsolation `
                -CanaryEndpoints $script:CanaryBoth `
                -InternalHealthEndpoint $script:HealthyInternal `
                -SubnetDefaultOutboundAccess $true `
                -NsgEnabled $true `
                -EgressProbe $probe
        } | Should -Throw

        {
            & $script:BootstrapPath -Action CheckEgressIsolation `
                -CanaryEndpoints $script:CanaryBoth `
                -InternalHealthEndpoint $script:HealthyInternal `
                -SubnetDefaultOutboundAccess $false `
                -NsgEnabled $false `
                -EgressProbe $probe
        } | Should -Throw
    }

    It 'Runs CheckEgressIsolation unconditionally in -Action Start and aborts before starting job when egress leaks' {
        $scratch = Join-Path $TestDrive 'egress-start-scratch'
        $secrets = Join-Path $TestDrive 'egress-start-secrets'
        $installRoot = Join-Path $TestDrive 'egress-start-install'
        $null = New-TestInstallBundle -RootPath $installRoot -FileNames @('AvdBenchmark.DriverCapture.exe')
        $runnerPath = Join-Path $installRoot 'AvdBenchmark.DriverCapture.exe'
        $sid = 'S-1-5-21-100-200-300-1001'
        $jobInvoked = $false

        $leakingProbe = New-MockEgressProbe -AllowExternalMatch @('203.0.113.1*')
        {
            & $script:BootstrapPath -Action Start `
                -ScratchRoot $scratch -SecretsRoot $secrets -DriverSid $sid `
                -InstallRoot $installRoot -ScenarioRunnerPath $runnerPath `
                -CanaryEndpoints $script:CanaryBoth -InternalHealthEndpoint $script:HealthyInternal `
                -EgressProbe $leakingProbe `
                -SessionValidator { return @{ SessionId = 2; InputDesktopName = 'Default' } } `
                -JobProcessRunner { param($exe, $argList, $timeout, $meta) $jobInvoked = $true; return @{ ExitCode = 0 } }
        } | Should -Throw

        $jobInvoked | Should -BeFalse -Because '-Action Start must fail egress isolation before invoking job runner'
    }
}

Describe '3. driver-bootstrap.ps1 Confinement, Manifest Verification, --require-dxgi & RegisterTask' {
    BeforeAll {
        $script:CanaryBoth = @('example.com:443', '203.0.113.1:443')
        $script:HealthyInternal = '10.0.0.10:8444'
    }

    It 'Refuses missing manifest, tampered file SHA-256, runner outside InstallRoot, and reparse points in -Action Start' {
        $sid = 'S-1-5-21-100-200-300-1001'
        $probe = New-MockEgressProbe
        $validSession = { return @{ SessionId = 2; InputDesktopName = 'Default' } }
        $okRunner = { param($exe, $argList, $timeout, $meta) return @{ ExitCode = 0 } }

        # Missing manifest.sha256.json
        $noManifestInstall = Join-Path $TestDrive 'no-manifest-install'
        New-Item -ItemType Directory -Path $noManifestInstall -Force | Out-Null
        $unlistedRunner = Join-Path $noManifestInstall 'AvdBenchmark.DriverCapture.exe'
        [System.IO.File]::WriteAllText($unlistedRunner, "stub`n", [System.Text.UTF8Encoding]::new($false))
        {
            & $script:BootstrapPath -Action Start `
                -ScratchRoot (Join-Path $TestDrive 'c1-scratch') -SecretsRoot (Join-Path $TestDrive 'c1-secrets') -DriverSid $sid `
                -InstallRoot $noManifestInstall -ScenarioRunnerPath $unlistedRunner `
                -CanaryEndpoints $script:CanaryBoth -InternalHealthEndpoint $script:HealthyInternal -EgressProbe $probe `
                -SessionValidator $validSession -JobProcessRunner $okRunner
        } | Should -Throw

        # Tampered file fails SHA-256 verification
        $tamperedInstall = Join-Path $TestDrive 'tampered-install'
        $null = New-TestInstallBundle -RootPath $tamperedInstall -FileNames @('AvdBenchmark.DriverCapture.exe') -TamperFile
        $tamperedRunner = Join-Path $tamperedInstall 'AvdBenchmark.DriverCapture.exe'
        {
            & $script:BootstrapPath -Action Start `
                -ScratchRoot (Join-Path $TestDrive 'c2-scratch') -SecretsRoot (Join-Path $TestDrive 'c2-secrets') -DriverSid $sid `
                -InstallRoot $tamperedInstall -ScenarioRunnerPath $tamperedRunner `
                -CanaryEndpoints $script:CanaryBoth -InternalHealthEndpoint $script:HealthyInternal -EgressProbe $probe `
                -SessionValidator $validSession -JobProcessRunner $okRunner
        } | Should -Throw

        # Runner outside InstallRoot refused even when InstallRoot manifest is valid
        $validInstall = Join-Path $TestDrive 'valid-install'
        $null = New-TestInstallBundle -RootPath $validInstall -FileNames @('AvdBenchmark.DriverCapture.exe')
        $outsideRunner = Join-Path $TestDrive 'outside-runner.exe'
        [System.IO.File]::WriteAllText($outsideRunner, "outside`n", [System.Text.UTF8Encoding]::new($false))
        {
            & $script:BootstrapPath -Action Start `
                -ScratchRoot (Join-Path $TestDrive 'c3-scratch') -SecretsRoot (Join-Path $TestDrive 'c3-secrets') -DriverSid $sid `
                -InstallRoot $validInstall -ScenarioRunnerPath $outsideRunner `
                -CanaryEndpoints $script:CanaryBoth -InternalHealthEndpoint $script:HealthyInternal -EgressProbe $probe `
                -SessionValidator $validSession -JobProcessRunner $okRunner
        } | Should -Throw

        # Reparse-point InstallRoot refused on Windows
        if ($IsWindows) {
            $realTarget = Join-Path $TestDrive 'reparse-real-install'
            $null = New-TestInstallBundle -RootPath $realTarget -FileNames @('AvdBenchmark.DriverCapture.exe')
            $junctionInstall = Join-Path $TestDrive 'reparse-junction-install'
            New-Item -ItemType Junction -Path $junctionInstall -Target $realTarget | Out-Null
            try {
                $junctionRunner = Join-Path $junctionInstall 'AvdBenchmark.DriverCapture.exe'
                {
                    & $script:BootstrapPath -Action Start `
                        -ScratchRoot (Join-Path $TestDrive 'c4-scratch') -SecretsRoot (Join-Path $TestDrive 'c4-secrets') -DriverSid $sid `
                        -InstallRoot $junctionInstall -ScenarioRunnerPath $junctionRunner `
                        -CanaryEndpoints $script:CanaryBoth -InternalHealthEndpoint $script:HealthyInternal -EgressProbe $probe `
                        -SessionValidator $validSession -JobProcessRunner $okRunner
                } | Should -Throw '*reparse*'
            }
            finally {
                if (Test-Path -LiteralPath $junctionInstall) {
                    [System.IO.Directory]::Delete($junctionInstall)
                }
            }
        }
    }

    It 'Auto-passes --require-dxgi for gpu-remoting-ux / clientDecodedFps and enforces gpuDecode SKU guard' {
        $sid = 'S-1-5-21-100-200-300-1001'
        $installRoot = Join-Path $TestDrive 'dxgi-install'
        $null = New-TestInstallBundle -RootPath $installRoot -FileNames @('AvdBenchmark.DriverCapture.exe')
        $runnerExe = Join-Path $installRoot 'AvdBenchmark.DriverCapture.exe'
        $probe = New-MockEgressProbe
        $validSession = { return @{ SessionId = 2; InputDesktopName = 'Default' } }

        # Non-GPU SKU rejected pre-spend for gpu-remoting-ux, clientDecodedFps, and explicit -RequireDxgi
        foreach ($badCase in @(
            @{ ScenarioId = 'gpu-remoting-ux'; PrimaryEndpoint = ''; RequireDxgi = $false },
            @{ ScenarioId = 'knowledge-worker-multiapp'; PrimaryEndpoint = 'clientDecodedFps'; RequireDxgi = $false },
            @{ ScenarioId = ''; PrimaryEndpoint = ''; RequireDxgi = $true }
        )) {
            {
                & $script:BootstrapPath -Action Start `
                    -ScratchRoot (Join-Path $TestDrive 'dxgi-fail-scratch') -SecretsRoot (Join-Path $TestDrive 'dxgi-fail-secrets') -DriverSid $sid `
                    -DriverVmSku 'Standard_D4s_v5' `
                    -InstallRoot $installRoot -ScenarioRunnerPath $runnerExe `
                    -ScenarioId $badCase.ScenarioId -PrimaryEndpoint $badCase.PrimaryEndpoint -RequireDxgi:($badCase.RequireDxgi) `
                    -CanaryEndpoints $script:CanaryBoth -InternalHealthEndpoint $script:HealthyInternal -EgressProbe $probe `
                    -SessionValidator $validSession `
                    -JobProcessRunner { param($exe, $argList, $timeout, $meta) return @{ ExitCode = 0 } }
            } | Should -Throw
        }

        # GPU-decode SKU passes and receives --require-dxgi for gpu-remoting-ux and clientDecodedFps
        $res1 = & $script:BootstrapPath -Action Start `
            -ScratchRoot (Join-Path $TestDrive 'dxgi-ok1-scratch') -SecretsRoot (Join-Path $TestDrive 'dxgi-ok1-secrets') -DriverSid $sid `
            -DriverVmSku 'Standard_NV4ads_V710_v5' `
            -InstallRoot $installRoot -ScenarioRunnerPath $runnerExe `
            -ScenarioId 'gpu-remoting-ux' `
            -CanaryEndpoints $script:CanaryBoth -InternalHealthEndpoint $script:HealthyInternal -EgressProbe $probe `
            -SessionValidator $validSession `
            -JobProcessRunner {
                param($exe, $argList, $timeout, $meta)
                return [pscustomobject]@{ ExitCode = 0; Args = @($argList) }
            }
        $res1.Action | Should -Be 'Start'
        ($res1.JobResult.Details.Args -contains '--require-dxgi') | Should -BeTrue

        $res2 = & $script:BootstrapPath -Action Start `
            -ScratchRoot (Join-Path $TestDrive 'dxgi-ok2-scratch') -SecretsRoot (Join-Path $TestDrive 'dxgi-ok2-secrets') -DriverSid $sid `
            -DriverVmSku 'Standard_NV6ads_A10_v5' `
            -InstallRoot $installRoot -ScenarioRunnerPath $runnerExe `
            -PrimaryEndpoint 'clientDecodedFps' `
            -CanaryEndpoints $script:CanaryBoth -InternalHealthEndpoint $script:HealthyInternal -EgressProbe $probe `
            -SessionValidator $validSession `
            -JobProcessRunner {
                param($exe, $argList, $timeout, $meta)
                return [pscustomobject]@{ ExitCode = 0; Args = @($argList) }
            }
        $res2.Action | Should -Be 'Start'
        ($res2.JobResult.Details.Args -contains '--require-dxgi') | Should -BeTrue
    }

    It 'Forwards InstallRoot, CanaryEndpoints, InternalHealthEndpoint, ScenarioId, PrimaryEndpoint, and RequireDxgi in RegisterTask' {
        $sid = 'S-1-5-21-100-200-300-1001'
        $installRoot = Join-Path $TestDrive 'reg-install'
        $null = New-TestInstallBundle -RootPath $installRoot -FileNames @('AvdBenchmark.DriverCapture.exe')
        $runnerExe = Join-Path $installRoot 'AvdBenchmark.DriverCapture.exe'

        $reg = & $script:BootstrapPath -Action RegisterTask `
            -ScratchRoot (Join-Path $TestDrive 'reg-scratch') -SecretsRoot (Join-Path $TestDrive 'reg-secrets') -DriverSid $sid `
            -InstallRoot $installRoot -ScenarioRunnerPath $runnerExe `
            -CanaryEndpoints $script:CanaryBoth -InternalHealthEndpoint $script:HealthyInternal `
            -ScenarioId 'gpu-remoting-ux' -PrimaryEndpoint 'clientDecodedFps' -RequireDxgi `
            -TaskOperator { param($op, $spec) return $spec }

        $reg.Registered | Should -BeTrue
        $argStr = [string]$reg.Details.actionArgument
        $argStr | Should -Match '-InstallRoot'
        $argStr | Should -Match '-CanaryEndpoints'
        $argStr | Should -Match '203\.0\.113\.1:443'
        $argStr | Should -Match 'example\.com:443'
        $argStr | Should -Match '-InternalHealthEndpoint'
        $argStr | Should -Match '10\.0\.0\.10:8444'
        $argStr | Should -Match '-ScenarioId'
        $argStr | Should -Match 'gpu-remoting-ux'
        $argStr | Should -Match '-PrimaryEndpoint'
        $argStr | Should -Match 'clientDecodedFps'
        $argStr | Should -Match '-RequireDxgi'
    }
}

Describe '4. Non-Short-Circuiting Cleanup, Win32 Buffer Fix & Hygiene' {
    It 'Runs all downstream Cleanup steps even when HeldInputDrainer or CngKeyCleaner throws, then surfaces failure' {
        $scratch = Join-Path $TestDrive 'clean-nonshort-scratch'
        $secrets = Join-Path $TestDrive 'clean-nonshort-secrets'
        New-Item -ItemType Directory -Path $scratch, $secrets -Force | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $scratch 'leftover.txt'), 'remove-me', [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::WriteAllText((Join-Path $secrets 'beacon.key'), '0' * 32, [System.Text.UTF8Encoding]::new($false))

        $state = [hashtable]::Synchronized(@{
            drainCalled   = $false
            cngCalled     = $false
            lsaCleared    = $false
            winlogonReset = $false
            taskCleaned   = $false
            userRemoved   = $false
        })

        $failingDrainer = {
            param($Target)
            $state.drainCalled = $true
            throw 'simulated-held-input-drain-error'
        }.GetNewClosure()

        $failingCng = {
            param($Target)
            $state.cngCalled = $true
            throw 'simulated-cng-key-delete-error'
        }.GetNewClosure()

        $lsaWriter = {
            param($k, $v)
            if ($k -eq 'DefaultPassword' -and $null -eq $v) { $state.lsaCleared = $true }
        }.GetNewClosure()

        $regWriter = {
            param($p, $vals)
            if ($vals['AutoAdminLogon'] -eq '0' -and $vals['AutoLogonCount'] -eq '0') { $state.winlogonReset = $true }
        }.GetNewClosure()

        $taskOp = {
            param($op, $spec)
            if ($op -eq 'Cleanup') { $state.taskCleaned = $true }
        }.GetNewClosure()

        $acctOp = {
            param($u, $act, $pw)
            if ($act -eq 'Remove') { $state.userRemoved = $true }
        }.GetNewClosure()

        {
            & $script:BootstrapPath -Action Cleanup `
                -ScratchRoot $scratch -SecretsRoot $secrets `
                -HeldInputDrainer $failingDrainer `
                -CngKeyCleaner $failingCng `
                -LsaSecretWriter $lsaWriter `
                -RegistryWriter $regWriter `
                -TaskOperator $taskOp `
                -LocalAccountProvisioner $acctOp
        } | Should -Throw

        $state.drainCalled | Should -BeTrue
        $state.cngCalled | Should -BeTrue
        $state.lsaCleared | Should -BeTrue
        $state.winlogonReset | Should -BeTrue
        $state.taskCleaned | Should -BeTrue
        $state.userRemoved | Should -BeTrue
        Test-Path -LiteralPath $scratch | Should -BeFalse
        Test-Path -LiteralPath $secrets | Should -BeFalse
    }

    It 'Uses UTF-16 byte length (Capacity * 2) for GetUserObjectInformationW and passes strict ASCII, UTF-8 no BOM, AST, and help parity' {
        $bootstrapRaw = Get-Content -LiteralPath $script:BootstrapPath -Raw
        $bootstrapRaw | Should -Match 'GetUserObjectInformationW'
        $bootstrapRaw | Should -Match '\$sb\.Capacity\s*\*\s*2'

        foreach ($filePath in @($script:BootstrapPath, $script:SelfTestPath)) {
            Test-Path -LiteralPath $filePath -PathType Leaf | Should -BeTrue
            $bytes = [System.IO.File]::ReadAllBytes($filePath)
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $hasBom | Should -BeFalse -Because "UTF-8 BOM prohibited in $filePath"

            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            ($text -match '[^\x00-\x7F]') | Should -BeFalse -Because "Non-ASCII char prohibited in $filePath"
            ($text -match ('\bInvoke-' + 'Expression\b')) | Should -BeFalse -Because "Dynamic script evaluation prohibited in $filePath"

            $winUserPrefix = ('C:' + [char]92 + 'Users' + [char]92)
            ($text -match [regex]::Escape($winUserPrefix)) | Should -BeFalse -Because "Local user path prohibited in $filePath"

            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($filePath, [ref]$tokens, [ref]$errors)
            @($errors).Count | Should -Be 0 -Because "AST parse error in $filePath"

            if ($filePath -eq $script:BootstrapPath) {
                $headerEnd = if ($ast.ParamBlock) { $ast.ParamBlock.Extent.StartOffset } else { $ast.Extent.Text.Length }
                $headerText = $ast.Extent.Text.Substring(0, $headerEnd)
                ($headerText -match '(?m)^[ \t]*#[^\r\n]*\r?\n[ \t]*<#') | Should -BeFalse -Because "Blank line required before <# in $filePath"

                $help = Get-Help -Name $filePath -Full
                $synopsis = if ($help.PSObject.Properties['Synopsis'] -and $help.Synopsis) { "$($help.Synopsis)".Trim() } else { '' }
                $synopsis | Should -Not -BeNullOrEmpty -Because "Missing .SYNOPSIS in $filePath"
                $synopsis | Should -Not -Match '\.ps1(\s|$)' -Because "Unparsed .SYNOPSIS in $filePath"

                $declared = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
                $rawDocParams = @([regex]::Matches($headerText, '(?im)^\s*\.PARAMETER\s+([A-Za-z0-9_]+)') | ForEach-Object { $_.Groups[1].Value })
                foreach ($name in $declared) {
                    ($rawDocParams -contains $name) | Should -BeTrue -Because "Missing .PARAMETER $name in $filePath"
                }
                foreach ($docParam in $rawDocParams) {
                    ($declared -contains $docParam) | Should -BeTrue -Because "Orphaned .PARAMETER $docParam in $filePath"
                }
            }
        }
    }
}
