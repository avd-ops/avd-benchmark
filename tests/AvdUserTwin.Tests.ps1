Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $repoRoot 'scripts' 'twin' 'AvdUserTwin.psm1') -Force
    Import-Module (Join-Path $repoRoot 'scripts' 'AvdBenchmarkV2.psm1') -Force
    $script:RepoRoot = $repoRoot
}

Describe 'Test-AvdUserTwinConfig' {
    It 'accepts templates/user-twin/application.offline.json' {
        $cfg = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'templates' 'user-twin' 'application.offline.json') -Raw | ConvertFrom-Json
        $res = Test-AvdUserTwinConfig -Config $cfg
        $res.IsValid | Should -BeTrue -Because ($res.Errors -join '; ')
    }

    It 'rejects enabled server hooks, non-negative Listener.Port, traversal paths, and unknown keys' {
        $cfg = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'templates' 'user-twin' 'application.offline.json') -Raw | ConvertFrom-Json
        $cfg.Sockets.IsEnabled = $true
        $cfg.ClientResults.IsEnabled = $true
        $cfg.Listener.Port = 8080
        $cfg.Timeline.Location = '..\outside.json'
        $cfg | Add-Member -NotePropertyName 'UnexpectedKey' -NotePropertyValue $true

        $res = Test-AvdUserTwinConfig -Config $cfg
        $res.IsValid | Should -BeFalse
        ($res.Errors -join ' ') | Should -Match 'Sockets\.IsEnabled'
        ($res.Errors -join ' ') | Should -Match 'ClientResults\.IsEnabled'
        ($res.Errors -join ' ') | Should -Match 'Listener\.Port'
        ($res.Errors -join ' ') | Should -Match 'Timeline\.Location'
        ($res.Errors -join ' ') | Should -Match 'Unknown top-level'
    }
}

Describe 'Test-AvdUserTwinTimeline' {
    It 'validates all four persona timelines under templates/user-twin/timeline.*.json' {
        $files = Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'templates' 'user-twin') -Filter 'timeline.*.json' -File
        $files.Count | Should -Be 4
        foreach ($f in $files) {
            $tl = Get-Content -LiteralPath $f.FullName -Raw | ConvertFrom-Json
            $res = Test-AvdUserTwinTimeline -Timeline $tl
            $res.IsValid | Should -BeTrue -Because "$($f.Name): $($res.Errors -join '; ')"
        }
    }

    It 'rejects Outlook/AutoItX handlers, non-100 weights, missing browser preflight, and public URLs' {
        $tl = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'templates' 'user-twin' 'timeline.light.json') -Raw | ConvertFrom-Json
        $tl.handlers[0].requiresBrowserPreflight = $false
        $tl.handlers[0].mockUrls = @('https://public.contoso.org/')
        $tl.handlers[1].handler = 'Outlookv2'
        $tl.handlers[2].weightPct = 10

        $res = Test-AvdUserTwinTimeline -Timeline $tl
        $res.IsValid | Should -BeFalse
        ($res.Errors -join ' ') | Should -Match 'requiresBrowserPreflight'
        ($res.Errors -join ' ') | Should -Match 'internal\.example\.com'
        ($res.Errors -join ' ') | Should -Match 'Disallowed non-OSS handler'
        ($res.Errors -join ' ') | Should -Match 'sum strictly to 100'
    }
}

Describe 'Test-AvdUserTwinManifestMitOnly' {
    It 'accepts clean MIT-only manifests and enforces -RequireWebDriver when requested' {
        $digest = 'a' * 64
        $mit = [pscustomobject]@{
            files = @(
                [pscustomobject]@{ path = 'bin/ghosts.exe'; sha256 = $digest },
                [pscustomobject]@{ path = 'config/application.json'; sha256 = $digest }
            )
        }
        (Test-AvdUserTwinManifestMitOnly -Manifest $mit).IsValid | Should -BeTrue
        $needDriver = Test-AvdUserTwinManifestMitOnly -Manifest $mit -RequireWebDriver
        $needDriver.IsValid | Should -BeFalse
        ($needDriver.Errors -join ' ') | Should -Match 'msedgedriver\.exe'

        $withDriver = [pscustomobject]@{
            files = @(
                [pscustomobject]@{ path = 'bin/ghosts.exe'; sha256 = $digest },
                [pscustomobject]@{ path = 'bin/msedgedriver.exe'; sha256 = $digest }
            )
        }
        (Test-AvdUserTwinManifestMitOnly -Manifest $withDriver -RequireWebDriver).IsValid | Should -BeTrue
    }

    It 'rejects Redemption.dll, Redemption64.dll, and AutoItX binaries' {
        $digest = 'b' * 64
        foreach ($badFile in @('lib/Redemption.dll', 'lib/Redemption64.dll', 'bin/AutoItX3_x64.dll')) {
            $m = [pscustomobject]@{
                files = @(
                    [pscustomobject]@{ path = $badFile; sha256 = $digest }
                )
            }
            $res = Test-AvdUserTwinManifestMitOnly -Manifest $m
            $res.IsValid | Should -BeFalse
            ($res.Errors -join ' ') | Should -Match 'Non-OSS binary disallowed'
        }
    }
}

Describe 'Resolve-AvdUserTwinPaths' {
    It 'splits harness scratch outside FSLogix and opts into LocalAppData only when requested' {
        $base = Resolve-AvdUserTwinPaths -SessionSid 'S-1-5-21-test-1001' -ScratchRoot 'C:\AvdBmTmp' -LocalAppDataRoot 'C:\Users\lab\AppData\Local'
        $base.HarnessDir | Should -Match 'AvdBmTmp[\\/]S-1-5-21-test-1001$'
        $base.StopFilePath | Should -Match 'config[\\/]stop\.txt$'
        $base.FslogixWorkDir | Should -BeNullOrEmpty

        $soak = Resolve-AvdUserTwinPaths -SessionSid 'S-1-5-21-test-1001' -ScratchRoot 'C:\AvdBmTmp' -LocalAppDataRoot 'C:\Users\lab\AppData\Local' -EnableFslogixSoak
        $soak.FslogixWorkDir | Should -Match 'AvdBenchmarkTwin$'

        { Resolve-AvdUserTwinPaths -SessionSid '..\bad' } | Should -Throw '*Unsafe SessionSid*'
    }
}

Describe 'Install-AvdBenchmarkGuest.ps1 & New-AvdBenchmarkOfflineBundle.ps1' {
    BeforeAll {
        $script:InstallerPath = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Install-AvdBenchmarkGuest.ps1'
        $script:BundlerPath = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'New-AvdBenchmarkOfflineBundle.ps1'
    }

    It 'declares ReadAndExecute ACL grant with default BUILTIN\Users and optional -SessionUserGroup' {
        $code = Get-Content -LiteralPath $script:InstallerPath -Raw
        $code | Should -Match 'ReadAndExecute'
        $code | Should -Match "BUILTIN\\Users"
        $code | Should -Match '\$SessionUserGroup'
        $code | Should -Match '\$UserProfilesRoot'
        $code | Should -Match "Get-Process -Name 'ghosts'"
    }

    It 'bundles user twin templates cleanly and blocks non-OSS DLLs unless overridden' {
        $bundleDir = Join-Path $TestDrive 'twin-bundle'
        $out = & $script:BundlerPath -OutputPath $bundleDir -IncludeUserTwinTemplates
        $out.FileCount | Should -BeGreaterOrEqual 11
        $prov = Test-AvdV2ManifestProvenance -RootPath $bundleDir -ManifestPath $out.ManifestPath
        $prov.IsValid | Should -BeTrue -Because ($prov.Errors -join '; ')

        $manifest = Get-Content -LiteralPath $out.ManifestPath -Raw | ConvertFrom-Json
        (Test-AvdUserTwinManifestMitOnly -Manifest $manifest).IsValid | Should -BeTrue

        $fakeRedemption = Join-Path $TestDrive 'Redemption64.dll'
        $fakeAutoIt = Join-Path $TestDrive 'AutoItX3.dll'
        Set-Content -LiteralPath $fakeRedemption -Value 'dummy' -Encoding ascii
        Set-Content -LiteralPath $fakeAutoIt -Value 'dummy' -Encoding ascii

        { & $script:BundlerPath -OutputPath (Join-Path $TestDrive 'bad-r') -AdditionalBinaryPaths @($fakeRedemption) } | Should -Throw '*Proprietary binary disallowed*'
        { & $script:BundlerPath -OutputPath (Join-Path $TestDrive 'bad-a') -AdditionalBinaryPaths @($fakeAutoIt) } | Should -Throw '*Non-OSS binary disallowed*'
    }

    It 'verifies bundle and uninstalls scratch and mock per-user LocalAppData folders cleanly' {
        $bundleDir = Join-Path $TestDrive 'verify-bundle'
        $installDir = Join-Path $TestDrive 'installed'
        $scratchDir = Join-Path $TestDrive 'scratch'
        $profilesDir = Join-Path $TestDrive 'Users'
        $userTwinDir = Join-Path $profilesDir 'labuser1\AppData\Local\AvdBenchmarkTwin'

        & $script:BundlerPath -OutputPath $bundleDir -IncludeUserTwinTemplates | Out-Null
        (& $script:InstallerPath -Action Verify -SourcePath $bundleDir) | Should -Be 'VERIFIED'

        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        New-Item -ItemType Directory -Path $scratchDir -Force | Out-Null
        New-Item -ItemType Directory -Path $userTwinDir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $userTwinDir 'cache.dat') -Value 'tmp' -Encoding ascii

        (& $script:InstallerPath -Action Uninstall -InstallRoot $installDir -ScratchRoot $scratchDir -UserProfilesRoot $profilesDir) | Should -Be 'UNINSTALLED'
        Test-Path -LiteralPath $installDir | Should -BeFalse
        Test-Path -LiteralPath $scratchDir | Should -BeFalse
        Test-Path -LiteralPath $userTwinDir | Should -BeFalse
    }
}

Describe 'Invoke-AvdUserTwinWatchdog' {
    It 'closes stdin immediately so Console.ReadLine returns EOF without hanging' {
        $pwshExe = (Get-Process -Id $PID).Path
        $res = Invoke-AvdUserTwinWatchdog `
            -FilePath $pwshExe `
            -ArgumentList @('-NoLogo', '-NoProfile', '-Command', '$line = [Console]::ReadLine(); if ($null -eq $line) { Write-Output "EOF_OK"; exit 0 } else { exit 2 }') `
            -TimeoutSeconds 5

        $res.StdinClosed | Should -BeTrue
        $res.TimedOut | Should -BeFalse
        $res.ExitCode | Should -Be 0
        $res.Stdout | Should -Match 'EOF_OK'
        $res.DurationMs | Should -BeLessThan 5000
    }

    It 'kills a hung process cleanly when wall-clock timeout expires' {
        $pwshExe = (Get-Process -Id $PID).Path
        $stopFile = Join-Path $TestDrive 'watchdog-stop\stop.txt'
        $res = Invoke-AvdUserTwinWatchdog `
            -FilePath $pwshExe `
            -ArgumentList @('-NoLogo', '-NoProfile', '-Command', 'Start-Sleep -Seconds 30') `
            -TimeoutSeconds 1 `
            -StopFilePath $stopFile

        $res.TimedOut | Should -BeTrue
        $res.DurationMs | Should -BeLessThan 10000
        Test-Path -LiteralPath $stopFile | Should -BeTrue
    }
}
