# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:Session1Script = Join-Path $script:RepoRoot 'scripts' 'twin' 'Invoke-AvdUserTwinSession1.ps1'
    $script:WorkloadScript = Join-Path $script:RepoRoot 'scripts' 'twin' 'Invoke-AvdUserTwinWorkload.ps1'
    $script:TwinModule = Join-Path $script:RepoRoot 'scripts' 'twin' 'AvdUserTwin.psm1'
    $script:LauncherModule = Join-Path $script:RepoRoot 'scripts' 'twin' 'AvdUserTwinLauncher.psm1'
    $script:Phase2bTimeline = Join-Path $script:RepoRoot 'templates' 'user-twin' 'timeline.phase2b.json'
    $script:TimelineSchema = Join-Path $script:RepoRoot 'contracts' 'user-twin-timeline.schema.json'
    $script:C25Schema = Join-Path $script:RepoRoot 'contracts' 'benchmark-result.schema.json'

    Import-Module $script:TwinModule -Force
    Import-Module $script:LauncherModule -Force
}

Describe 'Phase 2b Track 3 PS Hygiene, ASCII, and Windows PowerShell 5.1 Compatibility' {
    It 'enforces strict ASCII, zero UTF-8 BOM, zero Invoke-Expression, and 1-to-1 help parameter parity' {
        $files = @(
            $script:Session1Script,
            $script:TwinModule,
            $script:WorkloadScript,
            $script:LauncherModule
        )
        foreach ($f in $files) {
            $bytes = [System.IO.File]::ReadAllBytes($f)
            if ($bytes.Length -ge 3) {
                ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeFalse -Because "$f must be UTF-8 no-BOM"
            }
            $nonAscii = @($bytes | Where-Object { $_ -gt 0x7F })
            $nonAscii.Count | Should -Be 0 -Because "$f must be strictly ASCII"

            $tokens = $null
            $parseErrors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tokens, [ref]$parseErrors)
            $parseErrors.Count | Should -Be 0 -Because "$f must parse cleanly"
            ($ast.Extent.Text -match '\bInvoke-Expression\b') | Should -BeFalse -Because "$f must not use Invoke-Expression"
        }

        # Verify 1-to-1 .PARAMETER parity on script files.
        foreach ($sf in @($script:Session1Script, $script:WorkloadScript)) {
            $raw = [System.IO.File]::ReadAllText($sf, [System.Text.Encoding]::ASCII)
            $t = $null; $e = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($sf, [ref]$t, [ref]$e)
            $declared = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath } | Sort-Object)
            $helpMatches = [regex]::Matches($raw, '(?m)^\s*\.PARAMETER\s+([A-Za-z0-9_]+)\s*$')
            $documented = @($helpMatches | ForEach-Object { $_.Groups[1].Value } | Sort-Object)
            ($documented -join ',') | Should -Be ($declared -join ',') -Because "$sf help .PARAMETER tags must match param() 1-to-1"
            ($raw -match '(?m)^#[^\r\n]*\r?\n\r?\n<#') | Should -BeTrue -Because "$sf requires a blank line before <#"
        }
    }

    It 'parses and executes Invoke-AvdUserTwinSession1.ps1 cleanly under Windows PowerShell 5.1' {
        $ps51 = Get-Command 'powershell.exe' -CommandType Application -ErrorAction SilentlyContinue
        if ($null -eq $ps51) {
            Set-ItResult -Skipped -Because 'powershell.exe 5.1 is only present on Windows'
            return
        }
        $parseCmd = '$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile("' + $script:Session1Script + '",[ref]$t,[ref]$e); if ($e.Count -gt 0) { throw ($e | Out-String) }; Write-Output "OK"'
        $out = & $ps51.Source -NoProfile -NonInteractive -Command $parseCmd
        $LASTEXITCODE | Should -Be 0
        ($out -join "`n") | Should -Match 'OK'

        $instRoot = Join-Path $TestDrive 'ps51-inst'
        $scrRoot = Join-Path $TestDrive 'ps51-scr'
        $secRoot = Join-Path $TestDrive 'ps51-sec'
        New-Item -ItemType Directory -Path (Join-Path $instRoot 'scripts\twin'), (Join-Path $instRoot 'twin'), (Join-Path $instRoot 'templates\user-twin') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $instRoot 'manifest.sha256.json') -Value '{"schema":"avd-benchmark-manifest/v1","files":[]}' -Encoding ascii
        Set-Content -LiteralPath (Join-Path $instRoot 'scripts\twin\Invoke-AvdUserTwinWorkload.ps1') -Value '# stub' -Encoding ascii
        Set-Content -LiteralPath (Join-Path $instRoot 'twin\ghosts.exe') -Value 'stub' -Encoding ascii
        Copy-Item -LiteralPath $script:Phase2bTimeline -Destination (Join-Path $instRoot 'templates\user-twin\timeline.phase2b.json') -Force

        $runScript = Join-Path $TestDrive 'run-ps51-prepare.ps1'
        $ps51TestCode = @"
`$ErrorActionPreference = 'Stop'
`$res = & '$($script:Session1Script)' ``
    -Action Prepare ``
    -BatchId 'b51-01' ``
    -InstallRoot '$instRoot' ``
    -ScratchRoot '$scrRoot' ``
    -SecretsRoot '$secRoot' ``
    -PwshVersionProber { param(`$p) @{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = '7.4.2' } } ``
    -LocalAccountProvisioner { param(`$u,`$op,`$pw) if (`$op -eq 'Ensure') { return @{ Sid = 'S-1-5-21-1000-2000-3000-1001'; IsAdmin = `$false } }; return `$null } ``
    -LsaSecretWriter { param(`$k,`$v) } ``
    -RegistryOperator { param(`$op,`$p,`$v) if (`$op -eq 'Get') { return @{} } } ``
    -TaskOperator { param(`$op,`$spec) }
Write-Output ("PS51_PREPARE=" + `$res.Action + ":" + `$res.PwshVersion)
"@
        Set-Content -LiteralPath $runScript -Value $ps51TestCode -Encoding ascii
        $runOut = & $ps51.Source -NoProfile -NonInteractive -File $runScript
        $LASTEXITCODE | Should -Be 0
        ($runOut -join "`n") | Should -Match 'PS51_PREPARE=Prepare:7\.4\.2'
    }

    It 'executes -Action Start preflight from Windows PowerShell 5.1 by delegating to pwsh 7.2+ without ScriptRequiresUnmatchedPSVersion' {
        $ps51 = Get-Command 'powershell.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        $pwsh7Exe = (Get-Process -Id $PID).Path
        if ($null -eq $ps51 -or [string]::IsNullOrWhiteSpace($pwsh7Exe)) {
            Set-ItResult -Skipped -Because 'Both powershell.exe 5.1 and pwsh.exe 7.2+ are required on Windows'
            return
        }

        $instRoot = Join-Path $TestDrive 'ps51-start-inst'
        $secRoot = Join-Path $TestDrive 'ps51-start-sec'
        New-Item -ItemType Directory -Path (Join-Path $instRoot 'scripts\twin'), (Join-Path $instRoot 'twin'), $secRoot -Force | Out-Null
        Copy-Item -LiteralPath $script:TwinModule -Destination (Join-Path $instRoot 'scripts\twin\AvdUserTwin.psm1') -Force

        $stubExe = Join-Path $instRoot 'twin\ghosts.exe'
        $compileStub = Join-Path $TestDrive 'build-stub.ps1'
        Set-Content -LiteralPath $compileStub -Value @"
Add-Type -TypeDefinition 'public class StubGhosts { public static int Main(string[] args) { System.Console.WriteLine("{\"success\":true}"); return 0; } }' -OutputAssembly '$stubExe' -OutputType ConsoleApplication
"@ -Encoding ascii
        & $ps51.Source -NoProfile -NonInteractive -File $compileStub
        $LASTEXITCODE | Should -Be 0
        Test-Path -LiteralPath $stubExe | Should -BeTrue

        $stateFile = Join-Path $secRoot 'session1-state.json'
        Set-Content -LiteralPath $stateFile -Value (@{ schema = 'avdbm-session1-state/v1'; batchId = 'b51-start'; pwshPath = $pwsh7Exe } | ConvertTo-Json) -Encoding ascii

        $startRunner = Join-Path $TestDrive 'run-ps51-start.ps1'
        Set-Content -LiteralPath $startRunner -Value @"
`$ErrorActionPreference = 'Stop'
`$res = & '$($script:Session1Script)' ``
    -Action Start ``
    -BatchId 'b51-start' ``
    -InstallRoot '$instRoot' ``
    -SecretsRoot '$secRoot' ``
    -SessionValidator { param(`$u) return @{ SessionId = 3; InputDesktopName = 'Default'; Username = `$u } } ``
    -TaskOperator { param(`$op,`$spec) }
Write-Output ("PS51_START=" + `$res.Action + ":" + `$res.PreflightPassed + ":" + `$res.SessionId)
"@ -Encoding ascii

        $out = & $ps51.Source -NoProfile -NonInteractive -File $startRunner 2>&1
        $outStr = ($out | Out-String)
        $LASTEXITCODE | Should -Be 0 -Because $outStr
        $outStr | Should -Not -Match 'ScriptRequiresUnmatchedPSVersion'
        $outStr | Should -Match 'PS51_START=Start:True:3'
    }

    It 'uses valid Set-LocalUser and New-LocalUser parameter names verified against Microsoft.PowerShell.LocalAccounts' {
        $setCmd = Get-Command 'Set-LocalUser' -ErrorAction SilentlyContinue
        $newCmd = Get-Command 'New-LocalUser' -ErrorAction SilentlyContinue
        if ($null -eq $setCmd -or $null -eq $newCmd) {
            Set-ItResult -Skipped -Because 'Microsoft.PowerShell.LocalAccounts is not available'
            return
        }

        $tokens = $null; $parseErr = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Session1Script, [ref]$tokens, [ref]$parseErr)
        $parseErr.Count | Should -Be 0

        $cmdAsts = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
        $setCalls = @($cmdAsts | Where-Object { $_.GetCommandName() -eq 'Set-LocalUser' })
        $newCalls = @($cmdAsts | Where-Object { $_.GetCommandName() -eq 'New-LocalUser' })
        $setCalls.Count | Should -BeGreaterOrEqual 1
        $newCalls.Count | Should -BeGreaterOrEqual 1

        foreach ($call in $setCalls) {
            $paramAsts = @($call.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] })
            foreach ($p in $paramAsts) {
                $pName = $p.ParameterName
                $setCmd.Parameters.ContainsKey($pName) | Should -BeTrue -Because "Set-LocalUser does not accept -$pName"
            }
            $paramNames = @($paramAsts | ForEach-Object { $_.ParameterName })
            $paramNames | Should -Contain 'UserMayChangePassword'
            $paramNames | Should -Not -Contain 'UserMayNotChangePassword'
        }

        foreach ($call in $newCalls) {
            $paramAsts = @($call.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] })
            foreach ($p in $paramAsts) {
                $pName = $p.ParameterName
                $newCmd.Parameters.ContainsKey($pName) | Should -BeTrue -Because "New-LocalUser does not accept -$pName"
            }
        }
    }
}

Describe 'templates/user-twin/timeline.phase2b.json' {
    It 'validates against user-twin-timeline.schema.json and Test-AvdUserTwinTimeline with MIT-only handlers' {
        $raw = Get-Content -LiteralPath $script:Phase2bTimeline -Raw
        ($raw | Test-Json -SchemaFile $script:TimelineSchema) | Should -BeTrue
        $tl = $raw | ConvertFrom-Json
        $res = Test-AvdUserTwinTimeline -Timeline $tl
        $res.IsValid | Should -BeTrue -Because ($res.Errors -join '; ')

        $handlerNames = @($tl.handlers | ForEach-Object { $_.handler })
        $handlerNames | Should -Contain 'BrowserEdge'
        $handlerNames | Should -Contain 'LightWord'
        $handlerNames | Should -Contain 'LightExcel'
        $handlerNames | Should -Contain 'LightPowerPoint'
        $handlerNames | Should -Contain 'PowerShell'
        $handlerNames | Should -Not -Contain 'Word'
        $handlerNames | Should -Not -Contain 'Excel'
        $handlerNames | Should -Not -Contain 'PowerPoint'

        $psHandler = $tl.handlers | Where-Object { $_.handler -eq 'PowerShell' }
        $psHandler.commands | Should -Not -Contain 'random'

        $edgeHandler = $tl.handlers | Where-Object { $_.handler -eq 'BrowserEdge' }
        $edgeHandler.mockUrls | Should -Contain 'https://mock.internal.example.com/'
        $edgeHandler.mockUrls | Should -Contain 'https://mock.internal.example.com/docs'
        $edgeHandler.mockUrls | Should -Contain 'https://mock.internal.example.com/form'
        $edgeHandler.mockUrls | Should -Contain 'https://mock.internal.example.com/table'
    }
}

Describe 'Invoke-AvdUserTwinSession1.ps1 Lifecycle & Security Guards' {
    BeforeAll {
        function New-Session1TestRoot {
            param([string]$Name)
            $root = Join-Path $TestDrive $Name
            $inst = Join-Path $root 'inst'
            $scr = Join-Path $root 'scr'
            $sec = Join-Path $root 'sec'
            New-Item -ItemType Directory -Path (Join-Path $inst 'scripts\twin'), (Join-Path $inst 'twin'), (Join-Path $inst 'templates\user-twin'), $scr, $sec -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $inst 'manifest.sha256.json') -Value '{"schema":"avd-benchmark-manifest/v1","files":[]}' -Encoding ascii
            Set-Content -LiteralPath (Join-Path $inst 'scripts\twin\Invoke-AvdUserTwinWorkload.ps1') -Value '# stub' -Encoding ascii
            Set-Content -LiteralPath (Join-Path $inst 'twin\ghosts.exe') -Value 'stub' -Encoding ascii
            Copy-Item -LiteralPath $script:Phase2bTimeline -Destination (Join-Path $inst 'templates\user-twin\timeline.phase2b.json') -Force
            return [pscustomobject]@{
                Root    = $root
                Install = $inst
                Scratch = $scr
                Secrets = $sec
            }
        }
    }

    It 'fails closed on pwsh.exe < 7.2 or missing BEFORE creating avdbmuser or modifying Winlogon/LSA' {
        $envDirs = New-Session1TestRoot -Name 'preflight-fail'
        $called = @{ Account = $false; Lsa = $false; Reg = $false; Task = $false }

        {
            & $script:Session1Script `
                -Action Prepare `
                -BatchId 'b-pre-fail' `
                -InstallRoot $envDirs.Install `
                -ScratchRoot $envDirs.Scratch `
                -SecretsRoot $envDirs.Secrets `
                -PwshVersionProber { param($p) @{ Path = 'C:\pwsh.exe'; Version = '7.1.9' } } `
                -LocalAccountProvisioner { $called.Account = $true; return @{ Sid = 'S-1-5-21-1000-2000-3000-1001' } } `
                -LsaSecretWriter { $called.Lsa = $true } `
                -RegistryOperator { $called.Reg = $true } `
                -TaskOperator { $called.Task = $true }
        } | Should -Throw '*require >= 7.2.0*'

        $called.Account | Should -BeFalse
        $called.Lsa | Should -BeFalse
        $called.Reg | Should -BeFalse
        $called.Task | Should -BeFalse
    }

    It 'prepares Session 1 with >=24-char LSA secret, AutoLogonCount=1, zero plaintext DefaultPassword, and ManifestPath task arg' {
        $envDirs = New-Session1TestRoot -Name 'prepare-ok'
        $state = @{
            LsaKey       = ''
            LsaLen       = 0
            RegWrites    = @{}
            TaskSpec     = $null
            TestSid      = 'S-1-5-21-1000-2000-3000-1005'
        }

        $res = & $script:Session1Script `
            -Action Prepare `
            -BatchId 'b2b-01' `
            -InstallRoot $envDirs.Install `
            -ScratchRoot $envDirs.Scratch `
            -SecretsRoot $envDirs.Secrets `
            -PwshVersionProber { param($p) @{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = '7.4.5' } } `
            -LocalAccountProvisioner { param($u, $op, $pw) return @{ Sid = $state.TestSid; IsAdmin = $false } } `
            -LsaSecretWriter { param($k, $sec) $state.LsaKey = $k; if ($null -ne $sec) { $state.LsaLen = $sec.Length } } `
            -RegistryOperator { param($op, $path, $vals) if ($op -eq 'Get') { return @{} }; $state.RegWrites[$path] = $vals } `
            -TaskOperator { param($op, $spec) $state.TaskSpec = $spec }

        $res.LsaSecretStored | Should -BeTrue
        $res.AutoLogonCount | Should -Be 1
        $state.LsaKey | Should -Be 'DefaultPassword'
        $state.LsaLen | Should -BeGreaterOrEqual 24

        $wlPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $state.RegWrites[$wlPath]['AutoAdminLogon'] | Should -Be '1'
        $state.RegWrites[$wlPath]['DefaultUserName'] | Should -Be 'avdbmuser'
        $state.RegWrites[$wlPath]['AutoLogonCount'] | Should -Be 1
        $state.RegWrites[$wlPath].ContainsKey('DefaultPassword') | Should -BeFalse

        $state.TaskSpec.logonType | Should -Be 'Interactive'
        $state.TaskSpec.runLevel | Should -Be 'Limited'
        $state.TaskSpec.arguments | Should -Match '-ManifestPath'
        $state.TaskSpec.arguments | Should -Match 'manifest\.sha256\.json'
        $state.TaskSpec.arguments | Should -Match '-RequireUnlockedDesktop'
        $state.TaskSpec.arguments | Should -Match '-EnableWin32InputProbe'
        Test-Path -LiteralPath (Join-Path $envDirs.Secrets 'session1-state.json') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $envDirs.Scratch $state.TestSid) | Should -BeTrue
    }

    It 'enforces logon timeout and BrowserEdge preflight in Start' {
        $envDirs = New-Session1TestRoot -Name 'start-check'
        {
            & $script:Session1Script `
                -Action Start `
                -BatchId 'b2b-start' `
                -InstallRoot $envDirs.Install `
                -LogonTimeoutSeconds 1 `
                -SessionValidator { param($u) return @{ SessionId = 0; InputDesktopName = 'Winlogon'; Username = $u } } `
                -SleepHandler { param($ms) Start-Sleep -Milliseconds 600 }
        } | Should -Throw '*Timed out*'

        $seen = @{ PreflightArgs = @(); TaskStarted = $false }
        $startRes = & $script:Session1Script `
            -Action Start `
            -BatchId 'b2b-start' `
            -InstallRoot $envDirs.Install `
            -LogonTimeoutSeconds 5 `
            -SessionValidator { param($u) return @{ SessionId = 2; InputDesktopName = 'Default'; Username = $u } } `
            -PreflightRunner { param($exe, $preArgList, $sid) $seen.PreflightArgs = $preArgList; return @{ ExitCode = 0; OrphanCount = 0 } } `
            -TaskOperator { param($op, $spec) if ($op -eq 'Start') { $seen.TaskStarted = $true } }

        $startRes.SessionId | Should -Be 2
        $startRes.PreflightPassed | Should -BeTrue
        $startRes.PreflightAttempts | Should -Be 1
        $seen.TaskStarted | Should -BeTrue
        ($seen.PreflightArgs -join ' ') | Should -Match 'https://mock\.internal\.example\.com/'
    }

    It 'enforces parent-chain reparse check, hardlink check, 1 MiB cap, and SYSTEM leak/schema check in Collect' {
        $envDirs = New-Session1TestRoot -Name 'collect-guards'
        $testSid = 'S-1-5-21-1000-2000-3000-1009'
        $perSid = Join-Path $envDirs.Scratch $testSid
        New-Item -ItemType Directory -Path $perSid -Force | Out-Null

        $stateObj = @{
            schema  = 'avdbm-session1-state/v1'
            batchId = 'b2b-col'
            userSid = $testSid
        }
        Set-Content -LiteralPath (Join-Path $envDirs.Secrets 'session1-state.json') -Value ($stateObj | ConvertTo-Json) -Encoding ascii

        $validMeasured = @{
            schema              = 'avd-benchmark-measured/v1'
            profileId           = 'multisession-density'
            source              = 'sandbox'
            workloadClass       = 'medium'
            manifestCommit      = ('b' * 40)
            sampleHostsCount    = 1
            sampleSessionsCount = 1
            windowHours         = 0.25
            gate                = 'pass'
            extensions          = @{ generator = @{ kind = 'user-twin'; version = '9.9.2'; persona = 'medium' } }
            telemetryIntegrity  = @{ dailyCapTruncated = $false; ingestionFlushComplete = $true; allLogsUsed = $false }
            metrics             = @{ actionLatencyMs = @{ n = 10; quantileMethod = 'exact-hf7'; p50 = 10.0; p95 = 20.0 } }
            claims              = @(@{ claim = 'ref:session-host-sizing#multisession-vcpu-range'; observation = 'obs:sizing-floor-not-measured'; verdict = 'extends' })
        }
        $measuredPath = Join-Path $perSid 'measured.json'
        $outDest = Join-Path $envDirs.Root 'collected.json'
        Set-Content -LiteralPath $measuredPath -Value ($validMeasured | ConvertTo-Json -Depth 8) -Encoding ascii

        $colOk = & $script:Session1Script `
            -Action Collect `
            -BatchId 'b2b-col' `
            -ScratchRoot $envDirs.Scratch `
            -SecretsRoot $envDirs.Secrets `
            -OutputPath $outDest
        $colOk.gate | Should -Be 'pass'
        Test-Path -LiteralPath $outDest | Should -BeTrue

        # 1 MiB cap enforcement
        $oversize = @{
            schema              = 'avd-benchmark-measured/v1'
            profileId           = 'multisession-density'
            manifestCommit      = ('b' * 40)
            windowHours         = 0.25
            gate                = 'pass'
            extensions          = @{ generator = @{ kind = 'user-twin'; pad = ('x' * 1050000) } }
            telemetryIntegrity  = @{ dailyCapTruncated = $false; ingestionFlushComplete = $true; allLogsUsed = $false }
            metrics             = @{ actionLatencyMs = @{ n = 1; quantileMethod = 'exact-hf7' } }
        }
        Set-Content -LiteralPath $measuredPath -Value ($oversize | ConvertTo-Json -Depth 6) -Encoding ascii
        {
            & $script:Session1Script -Action Collect -BatchId 'b2b-col' -ScratchRoot $envDirs.Scratch -SecretsRoot $envDirs.Secrets
        } | Should -Throw '*byte cap*'

        # Leak rejection under SYSTEM (banned term)
        $validMeasured.extensions.generator.version = ('ai-' + 'brain')
        Set-Content -LiteralPath $measuredPath -Value ($validMeasured | ConvertTo-Json -Depth 8) -Encoding ascii
        {
            & $script:Session1Script -Action Collect -BatchId 'b2b-col' -ScratchRoot $envDirs.Scratch -SecretsRoot $envDirs.Secrets
        } | Should -Throw '*leak check*'

        if ($IsWindows) {
            # Hardlink rejection (nNumberOfLinks > 1)
            $validMeasured.extensions.generator.version = '9.9.2'
            $hardTarget = Join-Path $envDirs.Root 'hard-target.json'
            Set-Content -LiteralPath $hardTarget -Value ($validMeasured | ConvertTo-Json -Depth 8) -Encoding ascii
            Remove-Item -LiteralPath $measuredPath -Force
            & cmd.exe /c mklink /H "`"$measuredPath`"" "`"$hardTarget`"" | Out-Null
            if ($LASTEXITCODE -eq 0) {
                {
                    & $script:Session1Script -Action Collect -BatchId 'b2b-col' -ScratchRoot $envDirs.Scratch -SecretsRoot $envDirs.Secrets
                } | Should -Throw '*nNumberOfLinks*'
                Remove-Item -LiteralPath $measuredPath -Force
            }

            # Parent-chain junction rejection
            $juncRoot = Join-Path $envDirs.Root 'junc-scr'
            $realTarget = Join-Path $envDirs.Root 'real-scr'
            New-Item -ItemType Directory -Path (Join-Path $realTarget $testSid) -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $realTarget "$testSid\measured.json") -Value ($validMeasured | ConvertTo-Json -Depth 8) -Encoding ascii
            New-Item -ItemType Junction -Path $juncRoot -Target $realTarget | Out-Null
            try {
                {
                    & $script:Session1Script -Action Collect -BatchId 'b2b-col' -ScratchRoot $juncRoot -SecretsRoot $envDirs.Secrets
                } | Should -Throw '*reparse point*'
            } finally {
                [System.IO.Directory]::Delete($juncRoot, $false)
            }
        }
    }

    It 'protects profile cleanup against junctions/reparse traversal outside profile root' {
        if (-not $IsWindows) {
            Set-ItResult -Skipped -Because 'Windows junctions test requires Windows'
            return
        }
        $envDirs = New-Session1TestRoot -Name 'cleanup-reparse'
        $profilesRoot = Join-Path $envDirs.Root 'Users'
        $profDir = Join-Path $profilesRoot 'avdbmuser'
        $desktopDir = Join-Path $profDir 'Desktop'
        $outsideTarget = Join-Path $envDirs.Root 'OutsideTarget'
        New-Item -ItemType Directory -Path $desktopDir, $outsideTarget -Force | Out-Null
        $sentinel = Join-Path $outsideTarget 'keep.txt'
        Set-Content -LiteralPath $sentinel -Value 'must-survive' -Encoding ascii

        $escapeJunc = Join-Path $desktopDir 'escape'
        New-Item -ItemType Junction -Path $escapeJunc -Target $outsideTarget | Out-Null

        # Mode 1: -RejectProfileReparsePoints fails closed without touching target.
        {
            & $script:Session1Script `
                -Action Cleanup `
                -BatchId 'b2b-cln' `
                -ScratchRoot $envDirs.Scratch `
                -SecretsRoot $envDirs.Secrets `
                -UserProfilesRoot $profilesRoot `
                -RejectProfileReparsePoints `
                -TaskOperator { param($op, $spec) } `
                -LsaSecretWriter { param($k, $v) } `
                -RegistryOperator { param($op, $p, $v) } `
                -ProcessStopper { param($u) } `
                -LocalAccountProvisioner { param($u, $op, $pw) if ($op -eq 'GetSid') { return 'S-1-5-21-1000-2000-3000-1010' } } `
                -ProfileDeleter { param($s, $u, $p) }
        } | Should -Throw '*reparse point*'
        Test-Path -LiteralPath $sentinel | Should -BeTrue

        # Mode 2: Default pre-delete scan unlinks junction safely without touching target, then completes Cleanup.
        $deletedProfiles = @{ Paths = @() }
        $clnRes = & $script:Session1Script `
            -Action Cleanup `
            -BatchId 'b2b-cln' `
            -ScratchRoot $envDirs.Scratch `
            -SecretsRoot $envDirs.Secrets `
            -UserProfilesRoot $profilesRoot `
            -TaskOperator { param($op, $spec) } `
            -LsaSecretWriter { param($k, $v) } `
            -RegistryOperator { param($op, $p, $v) } `
            -ProcessStopper { param($u) } `
            -LocalAccountProvisioner { param($u, $op, $pw) if ($op -eq 'GetSid') { return 'S-1-5-21-1000-2000-3000-1010' } } `
            -ProfileDeleter { param($s, $u, $p) $deletedProfiles.Paths = $p }

        $clnRes.Action | Should -Be 'Cleanup'
        Test-Path -LiteralPath $escapeJunc | Should -BeFalse
        Test-Path -LiteralPath $sentinel | Should -BeTrue
        (Get-Content -LiteralPath $sentinel -Raw).Trim() | Should -Be 'must-survive'
        $deletedProfiles.Paths | Should -Contain $profDir
    }
}

Describe 'Invoke-AvdUserTwinWatchdog Job Object Containment & Safe Directory Cleanup' {
    It 'kills a spawned child process tree on forced timeout via TerminateJobObject and sets JobKilled' {
        if (-not $IsWindows) {
            Set-ItResult -Skipped -Because 'Win32 Job Object test requires Windows'
            return
        }
        $pidFile = Join-Path $TestDrive 'watchdog-grandchild.pid'
        $pythonCmd = Get-Command 'python' -CommandType Application -All -ErrorAction SilentlyContinue | Where-Object { $_.Source -notmatch 'WindowsApps' } | Select-Object -First 1
        if ($null -ne $pythonCmd) {
            $pyScript = Join-Path $TestDrive 'spawn-tree.py'
            Set-Content -LiteralPath $pyScript -Value @"
import subprocess, sys, time
p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
with open(r'$pidFile', 'w', encoding='ascii') as f:
    f.write(str(p.pid))
time.sleep(60)
"@ -Encoding ascii
            $res = Invoke-AvdUserTwinWatchdog `
                -FilePath $pythonCmd.Source `
                -ArgumentList @($pyScript) `
                -TimeoutSeconds 2
        } else {
            $ps51 = Get-Command 'powershell.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            $runnerExe = if ($null -ne $ps51) { $ps51.Source } else { (Get-Process -Id $PID).Path }
            $childCmd = "`$c = Start-Process -FilePath '$runnerExe' -ArgumentList @('-NoLogo','-NoProfile','-Command','Start-Sleep -Seconds 60') -PassThru -WindowStyle Hidden; Set-Content -LiteralPath '$pidFile' -Value `$c.Id -Encoding ascii; Start-Sleep -Seconds 60"
            $res = Invoke-AvdUserTwinWatchdog `
                -FilePath $runnerExe `
                -ArgumentList @('-NoLogo', '-NoProfile', '-Command', $childCmd) `
                -TimeoutSeconds 6
        }

        $res.TimedOut | Should -BeTrue
        $res.StdinClosed | Should -BeTrue
        $res.JobObjectUsed | Should -BeTrue
        $res.JobKilled | Should -BeTrue

        Test-Path -LiteralPath $pidFile | Should -BeTrue
        $grandChildPid = [int](Get-Content -LiteralPath $pidFile -Raw).Trim()
        Start-Sleep -Milliseconds 300
        (Get-Process -Id $grandChildPid -ErrorAction SilentlyContinue) | Should -BeNullOrEmpty
    }

    It 'deletes regular scratch trees with Remove-AvdUserTwinSafeDirectory and refuses junctions' {
        $regDir = Join-Path $TestDrive 'safe-del-ok'
        New-Item -ItemType Directory -Path (Join-Path $regDir 'sub') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $regDir 'sub\a.txt') -Value '1' -Encoding ascii
        Remove-AvdUserTwinSafeDirectory -DirectoryPath $regDir
        Test-Path -LiteralPath $regDir | Should -BeFalse

        if ($IsWindows) {
            $extTarget = Join-Path $TestDrive 'safe-del-target'
            $juncDir = Join-Path $TestDrive 'safe-del-junc'
            New-Item -ItemType Directory -Path $extTarget, $juncDir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $extTarget 'keep.txt') -Value 'safe' -Encoding ascii
            $nestedJunc = Join-Path $juncDir 'link'
            New-Item -ItemType Junction -Path $nestedJunc -Target $extTarget | Out-Null
            try {
                { Remove-AvdUserTwinSafeDirectory -DirectoryPath $juncDir } | Should -Throw '*reparse point*'
                Test-Path -LiteralPath (Join-Path $extTarget 'keep.txt') | Should -BeTrue
            } finally {
                [System.IO.Directory]::Delete($nestedJunc, $false)
            }
        }
    }
}

Describe 'Invoke-AvdUserTwinWorkload.ps1 Concurrent PerfMon, Unlocked Desktop, Win32 Probe, and Leak Parity' {
    It 'runs concurrent PerfMon child script, measures monotonic windowHours, and enforces unlocked desktop + Win32 probe' {
        $scratch = Join-Path $TestDrive 'conc-scr'
        $outJson = Join-Path $TestDrive 'conc-out\measured.json'
        $mockPerfScript = Join-Path $TestDrive 'mock-perfmon.ps1'
        $perfScriptBody = @'
param(
    [int]$SampleCount = 5,
    [int]$SampleIntervalMs = 100,
    [int]$SessionId = -1,
    [string]$OutputPath = '',
    [switch]$AllowEmptySampleForTest
)
Start-Sleep -Milliseconds 300
$rep = [ordered]@{
    schema = 'avdbm-input-delay-perfmon/v1'
    counterRegistered = $true
    activeNonSystemSessionDetected = ($SessionId -ge 1)
    sessionMaxInputDelayMs = [ordered]@{
        n = 20
        p50 = 15.0
        p90 = 30.0
        p95 = 40.0
        p99 = 55.0
        quantileMethod = 'exact-hf7'
    }
    processMaxInputDelayMs = [ordered]@{
        n = 20
        p50 = 15.0
        p90 = 30.0
        p95 = 40.0
        p99 = 55.0
        quantileMethod = 'exact-hf7'
    }
}
$json = $rep | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText($OutputPath, $json, [System.Text.UTF8Encoding]::new($false))
'@
        Set-Content -LiteralPath $mockPerfScript -Value $perfScriptBody -Encoding ascii

        $probeObserved = @{ Texts = [System.Collections.Generic.List[string]]::new() }
        $okStep = {
            param($exe, $argList, $timeoutSec, $workDir, $stopFile)
            return [pscustomobject]@{ ExitCode = 0; TimedOut = $false; StdinClosed = $true; DurationMs = 50.0; Stdout = '{"success":true}'; Stderr = ''; JobObjectUsed = $true; JobKilled = $false }
        }

        $measured = & $script:WorkloadScript `
            -ProfileId 'multisession-density' `
            -Persona 'medium' `
            -ExecutionMode 'OneShot' `
            -SessionSid 'session-conc-1' `
            -ScratchRoot $scratch `
            -StepCount 3 `
            -TargetDurationSec 1 `
            -SessionId 2 `
            -PerfMonSampleCount 2 `
            -PerfMonSampleIntervalMs 100 `
            -PerfMonScriptPath $mockPerfScript `
            -RequireUnlockedDesktop `
            -EnableWin32InputProbe `
            -DesktopStateChecker { @{ SessionId = 2; InputDesktopName = 'Default'; Locked = $false } } `
            -Win32InputProbeRunner { param($txt, $sid) $probeObserved.Texts.Add($txt); return @{ Sent = $true } } `
            -StepExecutor $okStep `
            -OutputPath $outJson `
            -CleanupScratch

        $probeObserved.Texts.Count | Should -BeGreaterOrEqual 1
        foreach ($pt in $probeObserved.Texts) {
            $pt | Should -Match '^[ -~]+$'
        }
        $measured.windowHours | Should -BeGreaterThan 0
        $measured.windowHours | Should -BeLessThan 0.25
        $measured.gate | Should -Be 'insufficient'
        Test-Path -LiteralPath (Join-Path $scratch 'session-conc-1') | Should -BeFalse

        # Locked desktop fails closed.
        {
            & $script:WorkloadScript `
                -Persona 'light' `
                -ScratchRoot (Join-Path $TestDrive 'locked-scr') `
                -RequireUnlockedDesktop `
                -DesktopStateChecker { @{ SessionId = 2; InputDesktopName = 'Winlogon'; Locked = $true } } `
                -StepExecutor $okStep `
                -PerfMonScriptPath $mockPerfScript `
                -OutputPath (Join-Path $TestDrive 'locked-out.json')
        } | Should -Throw '*Unlocked desktop check failed*'
    }

    It 'rejects ipv6, banned-term, local drive paths, and raw thumbprints in leak checks' {
        $mockPerf = {
            return @(
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(1)\Max Input Delay'; InstanceName = '1'; CookedValue = 20.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Process(1:100)\Max Input Delay'; InstanceName = '1:100'; CookedValue = 20.0 }
            )
        }
        $okStep = { param($a,$b,$c,$d,$e) [pscustomobject]@{ ExitCode = 0; TimedOut = $false; DurationMs = 10.0; Stdout = '{"success":true}'; Stderr = '' } }

        # Banned term via TwinVersion
        {
            & $script:WorkloadScript `
                -Persona 'light' `
                -TwinVersion ('ai-' + 'brain') `
                -StepCount 1 `
                -ScratchRoot (Join-Path $TestDrive 'lk-ban') `
                -OutputPath (Join-Path $TestDrive 'lk-ban.json') `
                -StepExecutor $okStep `
                -PerfMonSampler $mockPerf `
                -CleanupScratch
        } | Should -Throw '*banned-term*'

        # Raw 40-hex thumbprint in launcher Assert-LauncherNoLeaks + ipv6 + local drive path
        $ipv6Sample = '{"a":"' + '2001:' + 'db8::1' + '"}'
        { Assert-LauncherNoLeaks -Text $ipv6Sample } | Should -Throw '*ipv6*'

        $driveSample = '{"p":"' + 'C:\\' + 'Users\\sample\\file.json' + '"}'
        { Assert-LauncherNoLeaks -Text $driveSample } | Should -Throw '*local-drive-path*'

        $rawThumb = '{"thumb":"' + ('A1B2C3D4' * 5) + '"}'
        { Assert-LauncherNoLeaks -Text $rawThumb } | Should -Throw '*raw-thumbprint*'
    }

    It 'Enforces real-Windows LocalUser description length, PerfMon Users SID, x64 SendInput struct size, and WebDriver PATH' {
        $sess1Text = Get-Content -LiteralPath $script:Session1Script -Raw
        $descMatch = [regex]::Match($sess1Text, "New-LocalUser[^\r\n]*-Description\s+'([^']*)'")
        $descMatch.Success | Should -BeTrue
        $descVal = $descMatch.Groups[1].Value
        $descVal.Length | Should -BeLessOrEqual 48
        if (Get-Command New-LocalUser -ErrorAction SilentlyContinue) {
            $lenAttr = (Get-Command New-LocalUser).Parameters['Description'].Attributes |
                Where-Object { $_ -is [System.Management.Automation.ValidateLengthAttribute] } |
                Select-Object -First 1
            if ($null -ne $lenAttr) {
                $descVal.Length | Should -BeLessOrEqual $lenAttr.MaxLength
            }
        }

        $sess1Text | Should -Match "Get-LocalGroup -SID 'S-1-5-32-558'"
        $sess1Text | Should -Match "Add-LocalGroupMember -Group \`$perfMonGroup\.Name -Member \`$Username"
        $sess1Text | Should -Match "Refusing administrative privileges on ephemeral session user"

        $workloadText = Get-Content -LiteralPath $script:WorkloadScript -Raw
        $csMatch = [regex]::Match($workloadText, "(?s)\`$probeCs\s*=\s*'\s*(using System;.*?)\r?\n'\s*\r?\n\s*Add-Type")
        $csMatch.Success | Should -BeTrue
        $probeCs = $csMatch.Groups[1].Value
        $probeCs | Should -Match 'public MOUSEINPUT mi;'
        $probeCs | Should -Match 'if \(injected != 2\)'
        $probeCs | Should -Match 'AttachThreadInput'

        $uniqueNs = 'AvdBenchmarkTest_' + ([Guid]::NewGuid().ToString('N').Substring(0, 8))
        $testCs = $probeCs.Replace('namespace AvdBenchmark {', "namespace $uniqueNs {")
        $testCs += "`nnamespace $uniqueNs { public static class InputSizeHelper { public static int SizeOfInput() { return Marshal.SizeOf(typeof(TwinWin32Probe).GetNestedType(""INPUT"", System.Reflection.BindingFlags.NonPublic)); } } }"
        Add-Type -TypeDefinition $testCs -Language CSharp -ErrorAction Stop
        $expectedSize = if ([IntPtr]::Size -eq 8) { 40 } else { 28 }
        ([type]"$uniqueNs.InputSizeHelper")::SizeOfInput() | Should -Be $expectedSize

        $pathEnvMatches = [regex]::Matches($workloadText, '-EnvironmentVariables\s+@\{\s*SE_OFFLINE\s*=\s*''true'';\s*SE_AVOID_STATS\s*=\s*''true'';\s*PATH\s*=\s*"\$twinDir;\$\(\$env:PATH\)"\s*\}')
        $pathEnvMatches.Count | Should -Be 2
    }

    It 'Calls ShowWindow(hwnd, SW_SHOW) at least twice before SetForegroundWindow in TwinWin32Probe.RunProbe' {
        $workloadText = Get-Content -LiteralPath $script:WorkloadScript -Raw
        $csMatch = [regex]::Match($workloadText, "(?s)\`$probeCs\s*=\s*'\s*(using System;.*?)\r?\n'\s*\r?\n\s*Add-Type")
        $csMatch.Success | Should -BeTrue
        $probeCs = $csMatch.Groups[1].Value

        $fgIdx = $probeCs.IndexOf('SetForegroundWindow(hwnd);', [System.StringComparison]::Ordinal)
        $fgIdx | Should -BeGreaterThan 0
        $beforeFg = $probeCs.Substring(0, $fgIdx)
        $showMatches = [regex]::Matches($beforeFg, 'ShowWindow\(hwnd,\s*SW_SHOW\);')
        $showMatches.Count | Should -BeGreaterOrEqual 2
    }

    It 'fails closed in Session 1 Start preflight when ghosts.exe exits 0 with empty results or HandlerCrashed stderr' {
        $cscPath = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
        if (-not (Test-Path -LiteralPath $cscPath -PathType Leaf)) {
            Set-ItResult -Skipped -Because 'csc.exe is required to compile stub ghosts.exe on Windows'
            return
        }

        $instEmpty = Join-Path $TestDrive 'pf-empty-inst'
        New-Item -ItemType Directory -Path (Join-Path $instEmpty 'scripts\twin'), (Join-Path $instEmpty 'twin') -Force | Out-Null
        Copy-Item -LiteralPath $script:TwinModule -Destination (Join-Path $instEmpty 'scripts\twin\AvdUserTwin.psm1') -Force
        $csEmpty = Join-Path $TestDrive 'stub_empty.cs'
        $exeEmpty = Join-Path $instEmpty 'twin\ghosts.exe'
        Set-Content -LiteralPath $csEmpty -Value 'class P { static int Main() { System.Console.WriteLine("{\"handler\":\"BrowserEdge\",\"success\":true,\"results\":[]}"); return 0; } }' -Encoding ascii
        & $cscPath /nologo /target:exe "/out:$exeEmpty" $csEmpty | Out-Null
        $LASTEXITCODE | Should -Be 0

        {
            & $script:Session1Script `
                -Action Start `
                -BatchId 'b-pf-empty' `
                -InstallRoot $instEmpty `
                -SessionValidator { param($u) return @{ SessionId = 2; InputDesktopName = 'Default'; Username = $u } } `
                -TaskOperator { param($op, $spec) }
        } | Should -Throw '*empty results array*'

        $instCrash = Join-Path $TestDrive 'pf-crash-inst'
        New-Item -ItemType Directory -Path (Join-Path $instCrash 'scripts\twin'), (Join-Path $instCrash 'twin') -Force | Out-Null
        Copy-Item -LiteralPath $script:TwinModule -Destination (Join-Path $instCrash 'scripts\twin\AvdUserTwin.psm1') -Force
        $csCrash = Join-Path $TestDrive 'stub_crash.cs'
        $exeCrash = Join-Path $instCrash 'twin\ghosts.exe'
        Set-Content -LiteralPath $csCrash -Value 'class P { static int Main() { System.Console.WriteLine("{\"handler\":\"BrowserEdge\",\"success\":true,\"results\":[{\"Command\":\"browse\"}]}"); System.Console.Error.WriteLine("{\"Handler\":\"BrowserEdge\",\"Code\":\"HandlerCrashed\",\"Message\":\"Edge could not start\"}"); return 0; } }' -Encoding ascii
        & $cscPath /nologo /target:exe "/out:$exeCrash" $csCrash | Out-Null
        $LASTEXITCODE | Should -Be 0

        {
            & $script:Session1Script `
                -Action Start `
                -BatchId 'b-pf-crash' `
                -InstallRoot $instCrash `
                -SessionValidator { param($u) return @{ SessionId = 2; InputDesktopName = 'Default'; Username = $u } } `
                -TaskOperator { param($op, $spec) }
        } | Should -Throw '*HandlerCrashed*'
    }

    It 'dispatches Session 0 BrowserEdge preflight via interactive limited Session 1 scheduled task with cold-start settle and retry' {
        $sess1Text = Get-Content -LiteralPath $script:Session1Script -Raw
        $sess1Text | Should -Match 'Wait-Session1ShellReady'
        $sess1Text | Should -Match 'AvdBm-UserTwin-Preflight-\$BatchId'
        $sess1Text | Should -Match '-LogonType Interactive -RunLevel Limited'
        $sess1Text | Should -Match '-TimeoutSeconds 90'
        $sess1Text | Should -Not -Match '-TimeoutSeconds 45'
        $sess1Text | Should -Not -Match '-TimeoutSeconds 60'
        $sess1Text | Should -Match 'New-TimeSpan -Seconds 150'
        $sess1Text | Should -Match '\$maxPreflightAttempts = 2'
        $sess1Text | Should -Match "Read-UntrustedUserFileSafe -Path \`$preOutPath -Label 'PreflightResultJson'"
        $sess1Text | Should -Match 'Assert-BrowserPreflightResultValid -WdRes \$wdRes -RequireSession1 -Attempt \$preflightAttempts'
        $sess1Text | Should -Match 'Unregister-ScheduledTask -TaskName \$preTaskName'
    }

    It 'includes Attempt and DurationMs when Session 1 Start preflight fails with non-zero exit code' {
        if (-not $IsWindows) {
            Set-ItResult -Skipped -Because 'Windows csc.exe stub execution required'
            return
        }
        $cscPath = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
        if (-not (Test-Path -LiteralPath $cscPath -PathType Leaf)) {
            Set-ItResult -Skipped -Because 'csc.exe is required to compile stub ghosts.exe on Windows'
            return
        }

        $instFail = Join-Path $TestDrive 'pf-exit-inst'
        New-Item -ItemType Directory -Path (Join-Path $instFail 'scripts\twin'), (Join-Path $instFail 'twin') -Force | Out-Null
        Copy-Item -LiteralPath $script:TwinModule -Destination (Join-Path $instFail 'scripts\twin\AvdUserTwin.psm1') -Force
        $csFail = Join-Path $TestDrive 'stub_fail.cs'
        $exeFail = Join-Path $instFail 'twin\ghosts.exe'
        Set-Content -LiteralPath $csFail -Value 'class P { static int Main() { System.Console.Error.WriteLine("stub-exit-err"); return 7; } }' -Encoding ascii
        & $cscPath /nologo /target:exe "/out:$exeFail" $csFail | Out-Null
        $LASTEXITCODE | Should -Be 0

        {
            & $script:Session1Script `
                -Action Start `
                -BatchId 'b-pf-exit' `
                -InstallRoot $instFail `
                -SessionValidator { param($u) return @{ SessionId = 2; InputDesktopName = 'Default'; Username = $u } } `
                -TaskOperator { param($op, $spec) }
        } | Should -Throw '*Attempt=1*ExitCode=7*DurationMs=*'
    }

    It 'marks BrowserEdge OneShot step failed when exit code is 0 with empty results or HandlerCrashed stderr' {
        $tlPath = Join-Path $TestDrive 'edge-only-tl.json'
        $tlObj = @{
            schema                = 'avd-user-twin-timeline/v1'
            persona               = 'medium'
            buildProfile          = 'mit-only'
            requiresEphemeralTwin = $true
            fslogixSoakEnabled    = $false
            workingHours          = @{ start = '08:00'; end = '17:00'; ignoredInOneShotMode = $true }
            cadence               = @{ minIntervalSec = 10; maxIntervalSec = 20; jitterPct = 10 }
            handlers              = @(
                @{
                    handler                  = 'BrowserEdge'
                    weightPct                = 100
                    requiresBrowserPreflight = $true
                    commands                 = @('browse')
                    mockUrls                 = @('https://mock.internal.example.com/')
                }
            )
        }
        Set-Content -LiteralPath $tlPath -Value ($tlObj | ConvertTo-Json -Depth 6) -Encoding ascii

        $mockPerf = {
            return @(
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(1)\Max Input Delay'; InstanceName = '1'; CookedValue = 20.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Process(1:100)\Max Input Delay'; InstanceName = '1:100'; CookedValue = 20.0 }
            )
        }

        $emptyStep = {
            param($a, $b, $c, $d, $e)
            [pscustomobject]@{ ExitCode = 0; TimedOut = $false; DurationMs = 50.0; Stdout = '{"handler":"BrowserEdge","success":true,"results":[]}'; Stderr = '' }
        }
        $mEmpty = & $script:WorkloadScript `
            -Persona 'medium' `
            -TimelinePath $tlPath `
            -AllowBrowserHandlers `
            -BrowserPreflightPassed `
            -StepCount 1 `
            -ScratchRoot (Join-Path $TestDrive 'edge-empty-scr') `
            -OutputPath (Join-Path $TestDrive 'edge-empty.json') `
            -StepExecutor $emptyStep `
            -PerfMonSampler $mockPerf `
            -CleanupScratch
        $mEmpty.metrics.stepSuccessRatePct | Should -Be 0

        $crashStep = {
            param($a, $b, $c, $d, $e)
            [pscustomobject]@{ ExitCode = 0; TimedOut = $false; DurationMs = 50.0; Stdout = '{"handler":"BrowserEdge","success":true,"results":[{"Command":"browse"}]}'; Stderr = '{"Handler":"BrowserEdge","Code":"HandlerCrashed","Message":"crashed"}' }
        }
        $mCrash = & $script:WorkloadScript `
            -Persona 'medium' `
            -TimelinePath $tlPath `
            -AllowBrowserHandlers `
            -BrowserPreflightPassed `
            -StepCount 1 `
            -ScratchRoot (Join-Path $TestDrive 'edge-crash-scr') `
            -OutputPath (Join-Path $TestDrive 'edge-crash.json') `
            -StepExecutor $crashStep `
            -PerfMonSampler $mockPerf `
            -CleanupScratch
        $mCrash.metrics.stepSuccessRatePct | Should -Be 0
    }

    It 'passes -StatusOutputPath in Prepare and surfaces sanitized session1-status.json diagnostics on non-zero Poll' {
        $rootDir = Join-Path $TestDrive 'status-diag'
        $instDir = Join-Path $rootDir 'inst'
        $scrDir = Join-Path $rootDir 'scr'
        $secDir = Join-Path $rootDir 'sec'
        New-Item -ItemType Directory -Path (Join-Path $instDir 'scripts\twin'), (Join-Path $instDir 'twin'), (Join-Path $instDir 'templates\user-twin'), $scrDir, $secDir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $instDir 'manifest.sha256.json') -Value '{"schema":"avd-benchmark-manifest/v1","files":[]}' -Encoding ascii
        Set-Content -LiteralPath (Join-Path $instDir 'scripts\twin\Invoke-AvdUserTwinWorkload.ps1') -Value '# stub' -Encoding ascii
        Set-Content -LiteralPath (Join-Path $instDir 'twin\ghosts.exe') -Value 'stub' -Encoding ascii
        Copy-Item -LiteralPath $script:Phase2bTimeline -Destination (Join-Path $instDir 'templates\user-twin\timeline.phase2b.json') -Force
        $envDirs = [pscustomobject]@{ Root = $rootDir; Install = $instDir; Scratch = $scrDir; Secrets = $secDir }
        $testSid = 'S-1-5-21-1000-2000-3000-1099'
        $captured = @{ TaskSpec = $null }

        $null = & $script:Session1Script `
            -Action Prepare `
            -BatchId 'b2b-stat' `
            -InstallRoot $envDirs.Install `
            -ScratchRoot $envDirs.Scratch `
            -SecretsRoot $envDirs.Secrets `
            -PwshVersionProber { param($p) @{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = '7.4.5' } } `
            -LocalAccountProvisioner { param($u, $op, $pw) return @{ Sid = $testSid; IsAdmin = $false } } `
            -LsaSecretWriter { param($k, $sec) } `
            -RegistryOperator { param($op, $path, $vals) if ($op -eq 'Get') { return @{} } } `
            -TaskOperator { param($op, $spec) if ($op -eq 'Register') { $captured.TaskSpec = $spec } }

        $captured.TaskSpec.arguments | Should -Match '-StatusOutputPath'
        $captured.TaskSpec.arguments | Should -Match 'session1-status\.json'

        # Case 1: status file absent -> explicit statusFilePresent=false
        $perSid = Join-Path $envDirs.Scratch $testSid
        $statusFile = Join-Path $perSid 'session1-status.json'
        if (Test-Path -LiteralPath $statusFile) { Remove-Item -LiteralPath $statusFile -Force }
        {
            & $script:Session1Script `
                -Action Poll `
                -BatchId 'b2b-stat' `
                -ScratchRoot $envDirs.Scratch `
                -SecretsRoot $envDirs.Secrets `
                -TaskOperator { param($op, $spec) return @{ State = 'Ready'; LastTaskResult = 1 } }
        } | Should -Throw '*statusFilePresent=false*'

        # Case 2: status file present -> sanitized phase and errorMessage surfaced (SID/GUID redacted)
        $statusObj = @{
            schema           = 'avdbm-session1-status/v1'
            status           = 'error'
            phase            = 'steady-state'
            sessionId        = 1
            attempted        = 1
            succeeded        = 0
            timedOutCount    = 0
            errorMessage     = 'Probe failed for ' + $testSid + ' id 11111111-2222-3333-4444-555555555555'
            scriptStackTrace = "at Invoke-TwinWin32InputProbe, line 500`nat <ScriptBlock>, line 10"
            updatedAtUtc     = '2026-12-30T01:30:00Z'
        }
        Set-Content -LiteralPath $statusFile -Value ($statusObj | ConvertTo-Json -Compress) -Encoding ascii

        $thrownMsg = ''
        try {
            $null = & $script:Session1Script `
                -Action Poll `
                -BatchId 'b2b-stat' `
                -ScratchRoot $envDirs.Scratch `
                -SecretsRoot $envDirs.Secrets `
                -TaskOperator { param($op, $spec) return @{ State = 'Ready'; LastTaskResult = 1 } }
        } catch {
            $thrownMsg = $_.Exception.Message
        }
        $thrownMsg | Should -Match 'phase=steady-state'
        $thrownMsg | Should -Match 'sessionId=1'
        $thrownMsg | Should -Match '<sid>'
        $thrownMsg | Should -Match '<guid>'
        $thrownMsg | Should -Not -Match [regex]::Escape($testSid)
        $thrownMsg | Should -Not -Match '11111111-2222-3333-4444-555555555555'
    }

    It 'writes status=ok and status=error diagnostics to -StatusOutputPath in Invoke-AvdUserTwinWorkload.ps1' {
        $mockPerf = {
            return @(
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(1)\Max Input Delay'; InstanceName = '1'; CookedValue = 15.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Process(1:100)\Max Input Delay'; InstanceName = '1:100'; CookedValue = 15.0 }
            )
        }
        $okStep = { param($a, $b, $c, $d, $e) [pscustomobject]@{ ExitCode = 0; TimedOut = $false; DurationMs = 10.0; Stdout = '{"success":true}'; Stderr = '' } }

        $okStatusPath = Join-Path $TestDrive 'wl-ok-status.json'
        $null = & $script:WorkloadScript `
            -Persona 'light' `
            -StepCount 1 `
            -ScratchRoot (Join-Path $TestDrive 'wl-ok-scr') `
            -OutputPath (Join-Path $TestDrive 'wl-ok-out.json') `
            -StatusOutputPath $okStatusPath `
            -StepExecutor $okStep `
            -PerfMonSampler $mockPerf `
            -CleanupScratch
        Test-Path -LiteralPath $okStatusPath -PathType Leaf | Should -BeTrue
        $okStat = Get-Content -LiteralPath $okStatusPath -Raw | ConvertFrom-Json
        $okStat.schema | Should -Be 'avdbm-session1-status/v1'
        $okStat.status | Should -Be 'ok'
        $okStat.phase | Should -Be 'complete'

        $errStatusPath = Join-Path $TestDrive 'wl-err-status.json'
        {
            & $script:WorkloadScript `
                -Persona 'light' `
                -StepCount 1 `
                -ScratchRoot (Join-Path $TestDrive 'wl-err-scr') `
                -OutputPath (Join-Path $TestDrive 'wl-err-out.json') `
                -StatusOutputPath $errStatusPath `
                -RequireUnlockedDesktop `
                -DesktopStateChecker { @{ SessionId = 1; InputDesktopName = 'Default'; Locked = $false } } `
                -EnableWin32InputProbe `
                -Win32InputProbeRunner { param($t, $s) throw 'simulated-probe-boom' } `
                -StepExecutor $okStep `
                -PerfMonSampler $mockPerf `
                -CleanupScratch
        } | Should -Throw '*simulated-probe-boom*'
        Test-Path -LiteralPath $errStatusPath -PathType Leaf | Should -BeTrue
        $errStat = Get-Content -LiteralPath $errStatusPath -Raw | ConvertFrom-Json
        $errStat.status | Should -Be 'error'
        $errStat.phase | Should -Be 'steady-state'
        $errStat.errorMessage | Should -Match 'simulated-probe-boom'
    }

    It 'precompiles win32-probe.dll once and reuses it across multiple -EnableWin32InputProbe steps on Windows' {
        if (-not $IsWindows) {
            Set-ItResult -Skipped -Because 'Win32 SendInput probe requires Windows'
            return
        }
        $scrRoot = Join-Path $TestDrive 'dll-reuse-scr'
        $sessTok = 'sess-dll-reuse'
        $mockPerf = {
            return @(
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(1)\Max Input Delay'; InstanceName = '1'; CookedValue = 12.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Process(1:100)\Max Input Delay'; InstanceName = '1:100'; CookedValue = 12.0 }
            )
        }
        $okStep = { param($a, $b, $c, $d, $e) [pscustomobject]@{ ExitCode = 0; TimedOut = $false; DurationMs = 15.0; Stdout = '{"success":true}'; Stderr = '' } }
        $res = & $script:WorkloadScript `
            -Persona 'light' `
            -SessionSid $sessTok `
            -ScratchRoot $scrRoot `
            -OutputPath (Join-Path $TestDrive 'dll-reuse-out.json') `
            -EnableWin32InputProbe `
            -StepCount 2 `
            -StepExecutor $okStep `
            -PerfMonSampler $mockPerf
        $res.metrics.stepSuccessRatePct | Should -Be 100
        Test-Path -LiteralPath (Join-Path (Join-Path $scrRoot $sessTok) 'win32-probe.dll') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path (Join-Path $scrRoot $sessTok) 'win32-probe.ps1') -PathType Leaf | Should -BeTrue
    }

    It 'guards Win32 probe click fallback with strict hit-test ownership, safe class diagnostics, and concise single-line stderr' {
        $workloadText = Get-Content -LiteralPath $script:WorkloadScript -Raw
        $csMatch = [regex]::Match($workloadText, "(?s)\`$probeCs\s*=\s*'\s*(using System;.*?)\r?\n'\s*\r?\n\s*Add-Type")
        $csMatch.Success | Should -BeTrue
        $probeCs = $csMatch.Groups[1].Value

        $probeCs | Should -Match 'WindowFromPoint'
        $probeCs | Should -Match 'hit == hwnd && hitPid == curPid'
        $probeCs | Should -Match 'if \(hitMatch\)'
        $probeCs | Should -Match 'GetSafeWindowClass'
        $probeCs | Should -Not -Match 'GetWindowText'

        $psMatch = [regex]::Match($workloadText, "(?s)\`$probeScriptContent\s*=\s*@'\r?\n(.*?)\r?\n'@")
        $psMatch.Success | Should -BeTrue
        $probeScript = $psMatch.Groups[1].Value
        $probeScript | Should -Match '\$ProgressPreference\s*=\s*''SilentlyContinue'''
        $probeScript | Should -Match 'WIN32_PROBE_ERR:'

        $tmpScript = Join-Path $TestDrive 'win32-probe-err-test.ps1'
        [System.IO.File]::WriteAllText($tmpScript, $probeScript, [System.Text.UTF8Encoding]::new($false))
        $pwshExe = (Get-Process -Id $PID).Path
        $psi = [System.Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $pwshExe
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        [void]$psi.ArgumentList.Add('-NoLogo')
        [void]$psi.ArgumentList.Add('-NoProfile')
        [void]$psi.ArgumentList.Add('-NonInteractive')
        [void]$psi.ArgumentList.Add('-File')
        [void]$psi.ArgumentList.Add($tmpScript)
        [void]$psi.ArgumentList.Add('-DllPath')
        [void]$psi.ArgumentList.Add((Join-Path $TestDrive 'does-not-exist.dll'))
        [void]$psi.ArgumentList.Add('-Text')
        [void]$psi.ArgumentList.Add("bad`ntext")
        $proc = [System.Diagnostics.Process]::Start($psi)
        try {
            $errText = $proc.StandardError.ReadToEnd().Trim()
            $null = $proc.StandardOutput.ReadToEnd()
            [void]$proc.WaitForExit(10000)
            $proc.ExitCode | Should -Be 1
            $errText | Should -Match '^WIN32_PROBE_ERR: '
            $errText | Should -Not -Match '[\r\n]'
            $errText | Should -Not -Match 'ParentContainsErrorRecordException'
        } finally {
            $proc.Dispose()
        }
    }
}
