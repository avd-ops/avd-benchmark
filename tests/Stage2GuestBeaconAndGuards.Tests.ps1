#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:SelfTestPath = $PSCommandPath
    $script:V2ModulePath = Join-Path $script:RepoRoot 'scripts' 'AvdBenchmarkV2.psm1'
    $script:PerfMonScriptPath = Join-Path $script:RepoRoot 'scripts' 'probes' 'Measure-AvdInputDelayPerfMon.ps1'

    Import-Module $script:V2ModulePath -Force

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
}

Describe '1. Test-AvdV2KeyedBeaconTag Monotonicity & StepSeq Domain' {
    BeforeAll {
        $script:TestKey = [byte[]](1..32)
    }

    It 'Preserves backward compatibility when -PreviousPhase is omitted (rejects equal stepSeq)' {
        $tagReady = New-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 3 -PhaseFlag 'READY'
        $tagEval = New-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 3 -PhaseFlag 'EVAL_DONE'

        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 3 -PhaseFlag 'READY' `
            -KeyedMacTag $tagReady.KeyedMacTag -PreviousStepSeq 2 | Should -BeTrue

        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 3 -PhaseFlag 'READY' `
            -KeyedMacTag $tagReady.KeyedMacTag -PreviousStepSeq 3 | Should -BeFalse

        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 3 -PhaseFlag 'EVAL_DONE' `
            -KeyedMacTag $tagEval.KeyedMacTag -PreviousStepSeq 3 | Should -BeFalse

        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 3 -PhaseFlag 'READY' `
            -KeyedMacTag $tagReady.KeyedMacTag -PreviousStepSeq 4 | Should -BeFalse
    }

    It 'Accepts lexicographical (stepSeq, phaseFlag) progression and rejects replays or regressions' {
        $phases = @('START', 'INPUT_RECV', 'READY', 'EVAL_DONE')

        # Intra-step strict forward progression at StepSeq = 5
        for ($i = 0; $i -lt $phases.Count; $i++) {
            $currPhase = $phases[$i]
            $tag = New-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 5 -PhaseFlag $currPhase
            if ($i -eq 0) {
                Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 5 -PhaseFlag $currPhase `
                    -KeyedMacTag $tag.KeyedMacTag -PreviousStepSeq 4 -PreviousPhase 'EVAL_DONE' | Should -BeTrue
            }
            else {
                $prevPhase = $phases[$i - 1]
                Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 5 -PhaseFlag $currPhase `
                    -KeyedMacTag $tag.KeyedMacTag -PreviousStepSeq 5 -PreviousPhase $prevPhase | Should -BeTrue
            }
        }

        # Replay (equal phase at equal stepSeq) and regression (earlier phase at equal stepSeq) rejected
        $tagReady = New-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 5 -PhaseFlag 'READY'
        $tagInput = New-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 5 -PhaseFlag 'INPUT_RECV'
        $tagStart = New-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 5 -PhaseFlag 'START'

        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 5 -PhaseFlag 'READY' `
            -KeyedMacTag $tagReady.KeyedMacTag -PreviousStepSeq 5 -PreviousPhase 'READY' | Should -BeFalse

        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 5 -PhaseFlag 'INPUT_RECV' `
            -KeyedMacTag $tagInput.KeyedMacTag -PreviousStepSeq 5 -PreviousPhase 'READY' | Should -BeFalse

        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 5 -PhaseFlag 'START' `
            -KeyedMacTag $tagStart.KeyedMacTag -PreviousStepSeq 5 -PreviousPhase 'EVAL_DONE' | Should -BeFalse

        # Higher stepSeq with reset phase accepted; lower stepSeq with higher phase rejected
        $tagNextStart = New-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 6 -PhaseFlag 'START'
        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 6 -PhaseFlag 'START' `
            -KeyedMacTag $tagNextStart.KeyedMacTag -PreviousStepSeq 5 -PreviousPhase 'EVAL_DONE' | Should -BeTrue

        $tagRegressStep = New-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 4 -PhaseFlag 'EVAL_DONE'
        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 4 -PhaseFlag 'EVAL_DONE' `
            -KeyedMacTag $tagRegressStep.KeyedMacTag -PreviousStepSeq 5 -PreviousPhase 'START' | Should -BeFalse

        # Invalid phase rejected
        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 6 -PhaseFlag 'READY' `
            -KeyedMacTag $tagReady.KeyedMacTag -PreviousStepSeq 5 -PreviousPhase 'BOGUS' | Should -BeFalse
    }

    It 'Enforces stepSeq domain 0..2147483647 and rejects -1 and 2147483648' {
        $tagZero = New-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 0 -PhaseFlag 'START'
        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 0 -PhaseFlag 'START' `
            -KeyedMacTag $tagZero.KeyedMacTag -PreviousStepSeq -1 | Should -BeTrue

        $tagMax = New-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 2147483647 -PhaseFlag 'EVAL_DONE'
        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 2147483647 -PhaseFlag 'EVAL_DONE' `
            -KeyedMacTag $tagMax.KeyedMacTag -PreviousStepSeq 2147483646 | Should -BeTrue

        { New-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq -1 -PhaseFlag 'START' } | Should -Throw
        { New-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 2147483648 -PhaseFlag 'START' } | Should -Throw

        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq -1 -PhaseFlag 'START' `
            -KeyedMacTag ('0' * 16) -PreviousStepSeq -2 | Should -BeFalse
        Test-AvdV2KeyedBeaconTag -SessionKey $script:TestKey -StepSeq 2147483648 -PhaseFlag 'START' `
            -KeyedMacTag ('0' * 16) -PreviousStepSeq 0 | Should -BeFalse
    }
}

Describe '2. Cross-Language BeaconCodec Parity & Guest Binary Self-Tests' {
    It 'Builds FixtureApp and RpaWorker (RestoreLockedMode=true), passes --self-test, and matches BeaconCodec golden HMAC vectors' -Skip:(-not $IsWindows) {
        $dotnet = Resolve-Dotnet8SdkExe
        $dotnet | Should -Not -BeNullOrEmpty -Because '.NET 8 SDK must be installed to build and verify net48 guest binaries'

        $bundleDir = Join-Path $TestDrive 'pr-a-bundle'
        $fixtureProj = Join-Path $script:RepoRoot 'src' 'AvdBenchmark.FixtureApp' 'AvdBenchmark.FixtureApp.csproj'
        $rpaProj = Join-Path $script:RepoRoot 'src' 'AvdBenchmark.RpaWorker' 'AvdBenchmark.RpaWorker.csproj'
        $rpaLock = Join-Path $script:RepoRoot 'src' 'AvdBenchmark.RpaWorker' 'packages.lock.json'

        Test-Path -LiteralPath $rpaLock -PathType Leaf | Should -BeTrue -Because 'packages.lock.json must be committed for RestoreLockedMode=true'

        $fixOut = & $dotnet build $fixtureProj -c Release -o $bundleDir 2>&1
        $LASTEXITCODE | Should -Be 0 -Because (($fixOut | ForEach-Object { "$_" }) -join "`n")

        $rpaOut = & $dotnet build $rpaProj -c Release -p:RestoreLockedMode=true -o $bundleDir 2>&1
        $LASTEXITCODE | Should -Be 0 -Because (($rpaOut | ForEach-Object { "$_" }) -join "`n")

        $fixtureExe = Join-Path $bundleDir 'AvdBenchmark.FixtureApp.exe'
        $rpaExe = Join-Path $bundleDir 'AvdBenchmark.RpaWorker.exe'
        Test-Path -LiteralPath $fixtureExe -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath $rpaExe -PathType Leaf | Should -BeTrue

        $fixProc = Start-Process -FilePath $fixtureExe -ArgumentList '--self-test' -Wait -PassThru -NoNewWindow
        $null -ne $fixProc | Should -BeTrue
        $fixProc.HasExited | Should -BeTrue
        $fixProc.ExitCode | Should -Be 0 -Because "AvdBenchmark.FixtureApp.exe --self-test exited with $($fixProc.ExitCode)"

        $rpaSelf = & $rpaExe --self-test 2>&1
        $LASTEXITCODE | Should -Be 0 -Because (($rpaSelf | ForEach-Object { "$_" }) -join "`n")

        # Cross-language parity: load net48 BeaconCodec from FixtureApp.exe under Windows PowerShell 5.1 (.NET 4.8)
        $ps51 = Get-Command powershell.exe -ErrorAction SilentlyContinue
        $ps51 | Should -Not -BeNullOrEmpty

        $goldenReady = (New-AvdV2KeyedBeaconTag -SessionKey ([byte[]](1..32)) -StepSeq 3 -PhaseFlag 'READY').KeyedMacTag
        $goldenStart0 = (New-AvdV2KeyedBeaconTag -SessionKey ([byte[]](1..32)) -StepSeq 0 -PhaseFlag 'START').KeyedMacTag
        $goldenEvalMax = (New-AvdV2KeyedBeaconTag -SessionKey ([byte[]](1..32)) -StepSeq 2147483647 -PhaseFlag 'EVAL_DONE').KeyedMacTag
        $goldenInput = (New-AvdV2KeyedBeaconTag -SessionKey ([byte[]](1..32)) -StepSeq 42 -PhaseFlag 'INPUT_RECV').KeyedMacTag

        $parityScript = @"
`$ErrorActionPreference = 'Stop'
`$asm = [System.Reflection.Assembly]::LoadFrom('$fixtureExe')
`$codec = `$asm.GetType('AvdBenchmark.Beacon.BeaconCodec', `$true)
`$phaseEnum = `$asm.GetType('AvdBenchmark.Beacon.BeaconPhase', `$true)
`$seqStateType = `$asm.GetType('AvdBenchmark.Beacon.BeaconSequenceState', `$true)

`$key = [byte[]](1..32)
`$cases = @(
    @{ Seq = 3;          Phase = 'Ready';     Expected = '$goldenReady' },
    @{ Seq = 0;          Phase = 'Start';     Expected = '$goldenStart0' },
    @{ Seq = 2147483647; Phase = 'EvalDone';  Expected = '$goldenEvalMax' },
    @{ Seq = 42;         Phase = 'InputRecv'; Expected = '$goldenInput' }
)
foreach (`$c in `$cases) {
    `$pVal = [Enum]::Parse(`$phaseEnum, `$c.Phase)
    `$macBytes = [AvdBenchmark.Beacon.BeaconCodec]::ComputeKeyedMacTag(`$key, [int]`$c.Seq, `$pVal)
    `$macHex = ([BitConverter]::ToString(`$macBytes)).Replace('-', '').ToLowerInvariant()
    if (`$macHex -cne `$c.Expected) {
        throw "HMAC parity mismatch for seq=`$(`$c.Seq) phase=`$(`$c.Phase): got `$macHex expected `$(`$c.Expected)"
    }
    `$frame = [AvdBenchmark.Beacon.BeaconCodec]::EncodeFrameBytes(`$key, [int]`$c.Seq, `$pVal)
    if (`$frame.Length -ne 16 -or `$frame[0] -ne 0xA5) {
        throw 'Unexpected frame length or preamble'
    }
    `$bgra = [byte[]]::new(256 * 128 * 4)
    [AvdBenchmark.Beacon.BeaconCodec]::RenderToBgra32(`$frame, `$bgra, 256 * 4)
    `$frameType = `$asm.GetType('AvdBenchmark.Beacon.BeaconFrame', `$true)
    `$decoded = [Activator]::CreateInstance(`$frameType)
    `$reason = ''
    `$ok = [AvdBenchmark.Beacon.BeaconCodec]::TryDecodeBgra32(`$bgra, 256, 128, 256 * 4, `$key, [ref]`$decoded, [ref]`$reason, 30.0)
    if (-not `$ok) {
        throw "TryDecodeBgra32 failed: `$reason"
    }
    if (`$decoded.StepSeq -ne [int]`$c.Seq) {
        throw "Decoded StepSeq mismatch: `$(`$decoded.StepSeq) != `$(`$c.Seq)"
    }
}

# Reject deadband grey pixels (luma = 125)
`$greyBgra = [byte[]]::new(256 * 128 * 4)
for (`$i = 0; `$i -lt `$greyBgra.Length; `$i += 4) {
    `$greyBgra[`$i] = 125; `$greyBgra[`$i + 1] = 125; `$greyBgra[`$i + 2] = 125; `$greyBgra[`$i + 3] = 255
}
`$d2 = [Activator]::CreateInstance(`$frameType)
`$r2 = ''
if ([AvdBenchmark.Beacon.BeaconCodec]::TryDecodeBgra32(`$greyBgra, 256, 128, 256 * 4, `$key, [ref]`$d2, [ref]`$r2, 30.0)) {
    throw 'Expected deadband grey frame to be rejected'
}

# Display geometry check (96 DPI and inside monitor bounds)
if (-not [AvdBenchmark.Beacon.BeaconCodec]::IsDisplayGeometryValid(96.0, 96.0, 0, 0, 0, 0, 1920, 1080)) {
    throw 'Expected valid 96 DPI geometry to pass'
}
if ([AvdBenchmark.Beacon.BeaconCodec]::IsDisplayGeometryValid(120.0, 96.0, 0, 0, 0, 0, 1920, 1080)) {
    throw 'Expected non-96 DPI geometry to fail'
}
if ([AvdBenchmark.Beacon.BeaconCodec]::IsDisplayGeometryValid(96.0, 96.0, 1700, 0, 0, 0, 1920, 1080)) {
    throw 'Expected clipped beacon geometry to fail'
}

# Lexicographical BeaconSequenceState checks
`$seqState = [Activator]::CreateInstance(`$seqStateType)
`$pStart = [Enum]::Parse(`$phaseEnum, 'Start')
`$pRecv  = [Enum]::Parse(`$phaseEnum, 'InputRecv')
`$pReady = [Enum]::Parse(`$phaseEnum, 'Ready')
`$pEval  = [Enum]::Parse(`$phaseEnum, 'EvalDone')
if (-not `$seqState.TryAccept(1, `$pStart)) { throw 'Failed 1:Start' }
if (-not `$seqState.TryAccept(1, `$pRecv))  { throw 'Failed 1:InputRecv' }
if (`$seqState.TryAccept(1, `$pRecv))      { throw 'Replay 1:InputRecv should fail' }
if (`$seqState.TryAccept(1, `$pStart))     { throw 'Regression 1:Start should fail' }
if (-not `$seqState.TryAccept(1, `$pReady)) { throw 'Failed 1:Ready' }
if (-not `$seqState.TryAccept(1, `$pEval))  { throw 'Failed 1:EvalDone' }
if (-not `$seqState.TryAccept(2, `$pStart)) { throw 'Failed 2:Start' }
Write-Output 'PARITY_OK'
"@
        $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($parityScript))
        $pOut = & $ps51.Source -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1
        $LASTEXITCODE | Should -Be 0 -Because (($pOut | ForEach-Object { "$_" }) -join "`n")
        ($pOut -join "`n") | Should -Match 'PARITY_OK'
    }
}

Describe '3. Measure-AvdInputDelayPerfMon.ps1 Input Delay Probe' {
    It 'Filters strictly numeric session IDs (excluding Average and Max), filters by -SessionId, separates session vs process, and emits exact-hf7 with zero PII' {
        Test-Path -LiteralPath $script:PerfMonScriptPath -PathType Leaf | Should -BeTrue

        $mockSampler = {
            return @(
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(Average)\Max Input Delay'; InstanceName = 'Average'; CookedValue = 999.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(Max)\Max Input Delay'; InstanceName = 'Max'; CookedValue = 888.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(2)\Max Input Delay'; InstanceName = '2'; CookedValue = 10.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(2)\Max Input Delay'; InstanceName = '2'; CookedValue = 20.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(2)\Max Input Delay'; InstanceName = '2'; CookedValue = 30.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(2)\Max Input Delay'; InstanceName = '2'; CookedValue = 40.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(2)\Max Input Delay'; InstanceName = '2'; CookedValue = 50.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(3)\Max Input Delay'; InstanceName = '3'; CookedValue = 200.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Process(2:1234:explorer.exe)\Max Input Delay'; InstanceName = '2:1234:explorer.exe'; CookedValue = 15.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Process(2:2345:FixtureApp.exe)\Max Input Delay'; InstanceName = '2:2345:FixtureApp.exe'; CookedValue = 25.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Process(2:3456:notepad.exe)\Max Input Delay'; InstanceName = '2:3456:notepad.exe'; CookedValue = 35.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Process(3:9999:secretapp.exe)\Max Input Delay'; InstanceName = '3:9999:secretapp.exe'; CookedValue = 400.0 }
            )
        }

        # All numeric sessions (Average and Max excluded)
        $allRes = & $script:PerfMonScriptPath -SampleCount 1 -SampleIntervalMs 100 -CounterSampler $mockSampler
        $allRes.schema | Should -Be 'avdbm-input-delay-perfmon/v1'
        $allRes.counterRegistered | Should -BeTrue
        $allRes.activeNonSystemSessionDetected | Should -BeTrue
        $allRes.sessionMaxInputDelayMs.n | Should -Be 6
        $allRes.sessionMaxInputDelayMs.p99 | Should -BeLessThan 888.0
        $allRes.processMaxInputDelayMs.n | Should -Be 4
        $allRes.sessionMaxInputDelayMs.quantileMethod | Should -Be 'exact-hf7'
        $allRes.processMaxInputDelayMs.quantileMethod | Should -Be 'exact-hf7'

        # Filtered by -SessionId 2 (separate distributions, exact-hf7, no pooling, no process names)
        $outJsonPath = Join-Path $TestDrive 'input-delay-s2.json'
        $s2Res = & $script:PerfMonScriptPath -SampleCount 1 -SampleIntervalMs 100 -SessionId 2 -OutputPath $outJsonPath -CounterSampler $mockSampler
        $s2Res.sessionMaxInputDelayMs.n | Should -Be 5
        $s2Res.sessionMaxInputDelayMs.p50 | Should -Be 30.0
        $s2Res.sessionMaxInputDelayMs.p90 | Should -Be 46.0
        $s2Res.sessionMaxInputDelayMs.p95 | Should -Be 48.0
        $s2Res.sessionMaxInputDelayMs.p99 | Should -Be 49.6
        $s2Res.sessionMaxInputDelayMs.quantileMethod | Should -Be 'exact-hf7'

        $s2Res.processMaxInputDelayMs.n | Should -Be 3
        $s2Res.processMaxInputDelayMs.p50 | Should -Be 25.0
        $s2Res.processMaxInputDelayMs.p90 | Should -Be 33.0
        $s2Res.processMaxInputDelayMs.p95 | Should -Be 34.0
        $s2Res.processMaxInputDelayMs.p99 | Should -Be 34.8
        $s2Res.processMaxInputDelayMs.quantileMethod | Should -Be 'exact-hf7'

        Test-Path -LiteralPath $outJsonPath -PathType Leaf | Should -BeTrue
        $rawJson = Get-Content -LiteralPath $outJsonPath -Raw -Encoding utf8
        $rawJson | Should -Not -Match 'explorer|FixtureApp|notepad|secretapp|Average|Max\b|1234|2345|3456|9999'
        (Protect-AvdV2RunRedaction -RunObject $rawJson).Passed | Should -BeTrue
    }

    It 'Emits null percentiles for n == 0 and fails closed unless -AllowEmptySampleForTest is set' {
        $emptySampler = {
            return @(
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(Average)\Max Input Delay'; InstanceName = 'Average'; CookedValue = 12.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(Max)\Max Input Delay'; InstanceName = 'Max'; CookedValue = 20.0 }
            )
        }

        $failOutPath = Join-Path $TestDrive 'input-delay-empty-fail.json'
        {
            & $script:PerfMonScriptPath -SampleCount 1 -SampleIntervalMs 100 -OutputPath $failOutPath -CounterSampler $emptySampler
        } | Should -Throw

        $testOutPath = Join-Path $TestDrive 'input-delay-empty-allow.json'
        $res = & $script:PerfMonScriptPath -SampleCount 1 -SampleIntervalMs 100 -OutputPath $testOutPath -AllowEmptySampleForTest -CounterSampler $emptySampler
        $res.sessionMaxInputDelayMs.n | Should -Be 0
        $null -eq $res.sessionMaxInputDelayMs.p50 | Should -BeTrue
        $null -eq $res.sessionMaxInputDelayMs.p90 | Should -BeTrue
        $null -eq $res.sessionMaxInputDelayMs.p95 | Should -BeTrue
        $null -eq $res.sessionMaxInputDelayMs.p99 | Should -BeTrue
        $res.sessionMaxInputDelayMs.quantileMethod | Should -Be 'exact-hf7'

        $res.processMaxInputDelayMs.n | Should -Be 0
        $null -eq $res.processMaxInputDelayMs.p50 | Should -BeTrue
        $null -eq $res.processMaxInputDelayMs.p90 | Should -BeTrue
        $null -eq $res.processMaxInputDelayMs.p95 | Should -BeTrue
        $null -eq $res.processMaxInputDelayMs.p99 | Should -BeTrue
        $res.processMaxInputDelayMs.quantileMethod | Should -Be 'exact-hf7'

        # Partial empty (session > 0, process == 0) still fails closed without -AllowEmptySampleForTest
        $partialSampler = {
            return @(
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(2)\Max Input Delay'; InstanceName = '2'; CookedValue = 18.0 }
            )
        }
        {
            & $script:PerfMonScriptPath -SampleCount 1 -SampleIntervalMs 100 -CounterSampler $partialSampler
        } | Should -Throw
        $partialRes = & $script:PerfMonScriptPath -SampleCount 1 -SampleIntervalMs 100 -AllowEmptySampleForTest -CounterSampler $partialSampler
        $partialRes.sessionMaxInputDelayMs.n | Should -Be 1
        $partialRes.processMaxInputDelayMs.n | Should -Be 0
        $null -eq $partialRes.processMaxInputDelayMs.p50 | Should -BeTrue
    }

    It 'Runs under Windows PowerShell 5.1 (powershell.exe) with injected CounterSampler' -Skip:(-not $IsWindows) {
        $ps51 = Get-Command powershell.exe -ErrorAction SilentlyContinue
        $ps51 | Should -Not -BeNullOrEmpty

        $ps51Script = @"
`$ErrorActionPreference = 'Stop'
if (`$PSVersionTable.PSVersion.Major -ne 5) { throw 'Expected PowerShell 5.1' }
`$sampler = {
    @(
        [pscustomobject]@{ CounterPath = '\User Input Delay per Session(2)\Max Input Delay'; InstanceName = '2'; CookedValue = 12.0 },
        [pscustomobject]@{ CounterPath = '\User Input Delay per Session(2)\Max Input Delay'; InstanceName = '2'; CookedValue = 24.0 },
        [pscustomobject]@{ CounterPath = '\User Input Delay per Process(2:444:app.exe)\Max Input Delay'; InstanceName = '2:444:app.exe'; CookedValue = 16.0 }
    )
}
`$res = & '$($script:PerfMonScriptPath)' -SampleCount 1 -SampleIntervalMs 100 -SessionId 2 -CounterSampler `$sampler
if (`$res.sessionMaxInputDelayMs.n -ne 2 -or `$res.processMaxInputDelayMs.n -ne 1) {
    throw 'Unexpected sample counts under PS 5.1'
}
Write-Output 'PS51_PERFMON_OK'
"@
        $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($ps51Script))
        $out = & $ps51.Source -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1
        $LASTEXITCODE | Should -Be 0 -Because (($out | ForEach-Object { "$_" }) -join "`n")
        ($out -join "`n") | Should -Match 'PS51_PERFMON_OK'
    }
}

Describe '4. PR A Hygiene, Encoding, AST & Help Parity' {
    It 'Enforces strict ASCII, UTF-8 no BOM, AST validity, and .PARAMETER help parity on PR A scripts and module functions' {
        foreach ($filePath in @($script:PerfMonScriptPath, $script:V2ModulePath, $script:SelfTestPath)) {
            Test-Path -LiteralPath $filePath -PathType Leaf | Should -BeTrue
            $bytes = [System.IO.File]::ReadAllBytes($filePath)
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $hasBom | Should -BeFalse -Because "UTF-8 BOM prohibited in $filePath"
            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            ($text -match '[^\x00-\x7F]') | Should -BeFalse -Because "Non-ASCII char prohibited in $filePath"

            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($filePath, [ref]$tokens, [ref]$errors)
            @($errors).Count | Should -Be 0 -Because "AST parse error in $filePath"

            if ($filePath -eq $script:PerfMonScriptPath) {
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

        # Verify Test-AvdV2KeyedBeaconTag help parity inside AvdBenchmarkV2.psm1
        $fnHelp = Get-Help -Name 'Test-AvdV2KeyedBeaconTag' -Full
        $fnSynopsis = if ($fnHelp.PSObject.Properties['Synopsis'] -and $fnHelp.Synopsis) { "$($fnHelp.Synopsis)".Trim() } else { '' }
        $fnSynopsis | Should -Not -BeNullOrEmpty
        $fnCmd = Get-Command -Name 'Test-AvdV2KeyedBeaconTag'
        $docParamNames = @($fnHelp.Parameters.Parameter | ForEach-Object { $_.Name })
        foreach ($pName in $fnCmd.Parameters.Keys) {
            if ($pName -in @('Verbose', 'Debug', 'ErrorAction', 'WarningAction', 'InformationAction', 'ErrorVariable', 'WarningVariable', 'InformationVariable', 'OutVariable', 'OutBuffer', 'PipelineVariable', 'ProgressAction')) {
                continue
            }
            ($docParamNames -contains $pName) | Should -BeTrue -Because "Missing .PARAMETER $pName on Test-AvdV2KeyedBeaconTag"
        }
    }
}

Describe '5. HeldInputLedger --drain-ledger Boundary & Junction Guards' {
    It 'Drains valid ledgers cleanly and rejects unknown JSON fields, >64KB files, disallowed VKs, and parent-directory NTFS junctions' -Skip:(-not $IsWindows) {
        $dotnet = Resolve-Dotnet8SdkExe
        $dotnet | Should -Not -BeNullOrEmpty

        $bundleDir = Join-Path $TestDrive 'drain-bundle'
        $workDir = Join-Path $TestDrive 'drain-work'
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null

        $rpaProj = Join-Path $script:RepoRoot 'src' 'AvdBenchmark.RpaWorker' 'AvdBenchmark.RpaWorker.csproj'
        $rpaOut = & $dotnet build $rpaProj -c Release -p:RestoreLockedMode=true -o $bundleDir 2>&1
        $LASTEXITCODE | Should -Be 0 -Because (($rpaOut | ForEach-Object { "$_" }) -join "`n")

        $rpaExe = Join-Path $bundleDir 'AvdBenchmark.RpaWorker.exe'
        $utf8 = [System.Text.UTF8Encoding]::new($false)
        $ticks = [DateTime]::UtcNow.Ticks
        $baseJson = "{`"schema`":`"avdbm-held-input-ledger/v1`",`"ownerPid`":$PID,`"ownerCreationTimeUtcTicks`":$ticks,`"entries`":[]}"

        # Valid empty ledger drains and deletes file
        $validPath = Join-Path $workDir 'valid-empty.json'
        [System.IO.File]::WriteAllText($validPath, $baseJson, $utf8)
        & $rpaExe --drain-ledger $validPath
        $LASTEXITCODE | Should -Be 0
        Test-Path -LiteralPath $validPath | Should -BeFalse

        # Unknown JSON root field rejected without deleting
        $unkPath = Join-Path $workDir 'unk-root.json'
        [System.IO.File]::WriteAllText($unkPath, "{`"schema`":`"avdbm-held-input-ledger/v1`",`"ownerPid`":$PID,`"ownerCreationTimeUtcTicks`":$ticks,`"extra`":1,`"entries`":[]}", $utf8)
        & $rpaExe --drain-ledger $unkPath
        $LASTEXITCODE | Should -Not -Be 0
        Test-Path -LiteralPath $unkPath | Should -BeTrue

        # Oversized >64KB (65537 bytes) rejected without deleting
        $bigPath = Join-Path $workDir 'oversized.json'
        [System.IO.File]::WriteAllText($bigPath, ($baseJson + (' ' * (65537 - $baseJson.Length))), $utf8)
        & $rpaExe --drain-ledger $bigPath
        $LASTEXITCODE | Should -Not -Be 0
        Test-Path -LiteralPath $bigPath | Should -BeTrue

        # Disallowed VKs 0x5B (91), 0x5C (92), 0x5D (93), 0x5F (95) rejected
        foreach ($vk in @(0x5B, 0x5C, 0x5D, 0x5F)) {
            $vkPath = Join-Path $workDir "disallowed-vk-$vk.json"
            [System.IO.File]::WriteAllText($vkPath, "{`"schema`":`"avdbm-held-input-ledger/v1`",`"ownerPid`":$PID,`"ownerCreationTimeUtcTicks`":$ticks,`"entries`":[{`"kind`":`"vk`",`"code`":$vk,`"extended`":false}]}", $utf8)
            & $rpaExe --drain-ledger $vkPath
            $LASTEXITCODE | Should -Not -Be 0 -Because "Disallowed VK $vk must be rejected"
            Test-Path -LiteralPath $vkPath | Should -BeTrue
        }

        # Parent-directory NTFS junction must be rejected and target file preserved
        $victimDir = Join-Path $workDir 'victim-dir'
        New-Item -ItemType Directory -Path $victimDir -Force | Out-Null
        $victimFile = Join-Path $victimDir 'victim-ledger.json'
        [System.IO.File]::WriteAllText($victimFile, $baseJson, $utf8)

        $junctionDir = Join-Path $workDir 'junction-parent'
        New-Item -ItemType Junction -Path $junctionDir -Target $victimDir | Out-Null
        try {
            $viaJunction = Join-Path $junctionDir 'victim-ledger.json'
            & $rpaExe --drain-ledger $viaJunction
            $LASTEXITCODE | Should -Not -Be 0 -Because '--drain-ledger must reject parent-directory NTFS junction reparse points'
            Test-Path -LiteralPath $victimFile | Should -BeTrue -Because 'Target file behind parent-directory junction must not be deleted'
        }
        finally {
            if (Test-Path -LiteralPath $junctionDir) {
                [System.IO.Directory]::Delete($junctionDir)
            }
        }
    }
}
