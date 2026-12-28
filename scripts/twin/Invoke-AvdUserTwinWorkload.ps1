#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Runs a supervised offline Windows User Digital Twin workload and emits redacted avd-benchmark-measured/v1 JSON.
.DESCRIPTION
    Validates standalone offline config/timeline templates, enforces the MIT-only manifest check and browser pre-flight
    gate, executes Ghosts.Client.Universal under Invoke-AvdUserTwinWatchdog (closed stdin, wall-clock timeout,
    Windows Job Object cleanup), captures User Input Delay PerfMon samples via Measure-AvdInputDelayPerfMon.ps1,
    preserves watchdog timeouts as ADR 0059 right-censored fields (censoredCount, censoredLowerBound, stepTimeoutSec),
    and writes a leak-scanned avd-benchmark-measured/v1 JSON artifact ready for Invoke-AvdBenchmarkProfile.
.PARAMETER ProfileId
    Target C25 benchmark profile identifier (multisession-density or host-logon-storm).
.PARAMETER Persona
    Standardized User Digital Twin persona workload class (light, medium, heavy, or power).
.PARAMETER ExecutionMode
    Execution mode: OneShot (--handle step-timed runs) or Timeline (long-lived local timeline with stop.txt).
.PARAMETER TwinBinaryPath
    Path to the MIT-only Ghosts.Client.Universal executable (ghosts.exe).
.PARAMETER ManifestPath
    Optional explicit path to manifest.sha256.json. When omitted, a sibling manifest.sha256.json beside TwinBinaryPath is checked if present.
.PARAMETER ConfigPath
    Path to offline application.json. Defaults to templates/user-twin/application.offline.json.
.PARAMETER TimelinePath
    Path to persona timeline JSON. Defaults to templates/user-twin/timeline.<Persona>.json.
.PARAMETER SessionSid
    Opaque per-session scratch folder token (never emitted to output JSON). Defaults to session-<pid>.
.PARAMETER ScratchRoot
    Host-local scratch root outside FSLogix VHDX containers. Defaults to %SystemDrive%\AvdBmTmp.
.PARAMETER LocalAppDataRoot
    Per-user LocalAppData root used only when -EnableFslogixSoak is enabled. Defaults to %LOCALAPPDATA%.
.PARAMETER EnableFslogixSoak
    Opt-in switch enabling simulated user files under LocalAppDataRoot\AvdBenchmarkTwin.
.PARAMETER AllowBrowserHandlers
    Opt-in switch enabling browser handlers (requires -BrowserPreflightPassed and pre-staged WebDriver in manifest).
.PARAMETER BrowserPreflightPassed
    Confirms the browser Job Object and air-gapped mock sidecar pre-flight passed before running browser handlers.
.PARAMETER AllowEmptyInputDelay
    Opt-in switch forwarding -AllowEmptySampleForTest to Measure-AvdInputDelayPerfMon.ps1 so non-interactive Session 0 runs omit inputDelayMs instead of failing on empty PerfMon series.
.PARAMETER ExpectedBrowserMajorVersion
    Optional expected Edge major version verified against the pre-staged msedgedriver.exe when browser handlers are enabled (0 skips version check).
.PARAMETER StepCount
    Number of deterministic weighted steps to execute in OneShot mode (1..500).
.PARAMETER Seed
    PRNG seed controlling deterministic step ordering in OneShot mode.
.PARAMETER StepTimeoutSec
    Per-step wall-clock watchdog timeout in seconds (1..600) in OneShot mode.
.PARAMETER RunDurationSec
    Total wall-clock watchdog timeout in seconds (5..7200) in Timeline mode.
.PARAMETER SessionId
    Windows SessionId filter passed to Measure-AvdInputDelayPerfMon.ps1 (-1 for all numeric sessions).
.PARAMETER PerfMonSampleCount
    Number of PerfMon samples collected by Measure-AvdInputDelayPerfMon.ps1.
.PARAMETER PerfMonSampleIntervalMs
    Sampling interval in milliseconds passed to Measure-AvdInputDelayPerfMon.ps1.
.PARAMETER SampleHostsCount
    Number of session hosts exercised in this batch run (banded downstream in C25).
.PARAMETER SampleSessionsCount
    Number of concurrent interactive sessions exercised in this batch run (banded downstream in C25).
.PARAMETER WindowHours
    Measurement window length in hours recorded on the measured artifact.
.PARAMETER TwinVersion
    Version label stamped into extensions.generator.version.
.PARAMETER ManifestCommit
    40-character lowercase hex SHA of the upstream twin reference commit stamped into profile.manifestCommit.
.PARAMETER OutputPath
    Destination file path for the redacted avd-benchmark-measured/v1 JSON artifact.
.PARAMETER CleanupScratch
    Removes the per-session scratch directory (and opt-in FSLogix work directory) in a finally block.
.PARAMETER StepExecutor
    Optional scriptblock accepting ($FilePath, $ArgumentList, $TimeoutSeconds, $WorkingDirectory, $StopFilePath) for offline testing.
.PARAMETER PerfMonSampler
    Optional counter sampler scriptblock forwarded to Measure-AvdInputDelayPerfMon.ps1 -CounterSampler for offline testing.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateSet('multisession-density', 'host-logon-storm')]
    [string]$ProfileId = 'multisession-density',

    [Parameter()]
    [ValidateSet('light', 'medium', 'heavy', 'power')]
    [string]$Persona = 'medium',

    [Parameter()]
    [ValidateSet('OneShot', 'Timeline')]
    [string]$ExecutionMode = 'OneShot',

    [Parameter()]
    [string]$TwinBinaryPath = "$env:ProgramFiles\AvdBenchmark\twin\ghosts.exe",

    [Parameter()]
    [string]$ManifestPath = '',

    [Parameter()]
    [string]$ConfigPath = '',

    [Parameter()]
    [string]$TimelinePath = '',

    [Parameter()]
    [string]$SessionSid = '',

    [Parameter()]
    [string]$ScratchRoot = "$env:SystemDrive\AvdBmTmp",

    [Parameter()]
    [string]$LocalAppDataRoot = $env:LOCALAPPDATA,

    [Parameter()]
    [switch]$EnableFslogixSoak,

    [Parameter()]
    [switch]$AllowBrowserHandlers,

    [Parameter()]
    [switch]$BrowserPreflightPassed,

    [Parameter()]
    [switch]$AllowEmptyInputDelay,

    [Parameter()]
    [ValidateRange(0, 9999)]
    [int]$ExpectedBrowserMajorVersion = 0,

    [Parameter()]
    [ValidateRange(1, 500)]
    [int]$StepCount = 10,

    [Parameter()]
    [int]$Seed = 42,

    [Parameter()]
    [ValidateRange(1, 600)]
    [int]$StepTimeoutSec = 30,

    [Parameter()]
    [ValidateRange(5, 7200)]
    [int]$RunDurationSec = 60,

    [Parameter()]
    [ValidateRange(-1, 2147483647)]
    [int]$SessionId = -1,

    [Parameter()]
    [ValidateRange(1, 3600)]
    [int]$PerfMonSampleCount = 5,

    [Parameter()]
    [ValidateRange(100, 60000)]
    [int]$PerfMonSampleIntervalMs = 1000,

    [Parameter()]
    [ValidateRange(1, 10000)]
    [int]$SampleHostsCount = 1,

    [Parameter()]
    [ValidateRange(1, 100000)]
    [int]$SampleSessionsCount = 1,

    [Parameter()]
    [ValidateRange(0.01, 168)]
    [double]$WindowHours = 1,

    [Parameter()]
    [ValidatePattern('^[A-Za-z0-9._-]{1,32}$')]
    [string]$TwinVersion = '9.9.2',

    [Parameter()]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$ManifestCommit = '5f630d870c1759727d8d20e44ecc7d0e34e9236c',

    [Parameter(Mandatory)]
    [string]$OutputPath,

    [Parameter()]
    [switch]$CleanupScratch,

    [Parameter()]
    [scriptblock]$StepExecutor = $null,

    [Parameter()]
    [scriptblock]$PerfMonSampler = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-NoReparsePoint {
    param([Parameter(Mandatory)][string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Reparse point rejected: $Path"
        }
    }
}

function Test-NonEmptyRegularFile {
    param([Parameter(Mandatory)][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or (-not (Test-Path -LiteralPath $Path -PathType Leaf))) {
        return $false
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return $false
    }
    return ($item.Length -gt 0)
}

function Get-TwinPercentile {
    param(
        [Parameter(Mandatory)][double[]]$Samples,
        [Parameter(Mandatory)][ValidateRange(0, 100)][double]$Percentile,
        [Parameter()][int]$Digits = 1
    )
    $sorted = @($Samples | Sort-Object)
    if ($sorted.Count -eq 1) {
        return [Math]::Round([double]$sorted[0], $Digits)
    }
    $rank = ($Percentile / 100.0) * ($sorted.Count - 1)
    $lo = [int][Math]::Floor($rank)
    $hi = [int][Math]::Ceiling($rank)
    if ($lo -eq $hi) {
        return [Math]::Round([double]$sorted[$lo], $Digits)
    }
    $weight = $rank - $lo
    return [Math]::Round($sorted[$lo] + $weight * ($sorted[$hi] - $sorted[$lo]), $Digits)
}

function Assert-TwinTextNoLeaks {
    param(
        [Parameter(Mandatory)][string]$Text,
        [Parameter()][string]$Label = 'user-twin measured output'
    )
    $leakPatterns = [ordered]@{
        'guid'               = '\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'
        'windows-sid'        = '\bS-1-5-(?:\d+-){2,}\d+\b'
        'email-upn'          = '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
        'ipv4'               = '\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
        'unc-or-share'       = '(\\\\[A-Za-z0-9._-]+\\[^\s"]+|\.file\.core\.windows\.net)'
        'sovereign-endpoint' = '\.(core\.usgovcloudapi\.net|core\.microsoft\.scloud|core\.eaglex\.ic\.gov|vault\.usgovcloudapi\.net|vault\.microsoft\.scloud|vault\.eaglex\.ic\.gov)\b'
        'azure-id'           = '/subscriptions/[0-9a-fA-F-]{36}'
        'bearer-token'       = '(\bBearer\s+[A-Za-z0-9._-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)'
    }
    $hits = [System.Collections.Generic.List[string]]::new()
    foreach ($name in $leakPatterns.Keys) {
        if ($Text -match $leakPatterns[$name]) {
            $hits.Add($name)
        }
    }
    if ($hits.Count -gt 0) {
        throw "Fail-closed leak check rejected $Label (matched: $($hits -join ', '))."
    }
}

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$twinModulePath = Join-Path $PSScriptRoot 'AvdUserTwin.psm1'
$perfMonScript = Join-Path $repoRoot 'scripts' 'probes' 'Measure-AvdInputDelayPerfMon.ps1'

Import-Module $twinModulePath -Force -ErrorAction Stop

if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $repoRoot 'templates' 'user-twin' 'application.offline.json'
}
if ([string]::IsNullOrWhiteSpace($TimelinePath)) {
    $TimelinePath = Join-Path $repoRoot 'templates' 'user-twin' "timeline.$Persona.json"
}

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "Offline application config not found: $ConfigPath"
}
if (-not (Test-Path -LiteralPath $TimelinePath -PathType Leaf)) {
    throw "Persona timeline file not found: $TimelinePath"
}
Assert-NoReparsePoint -Path $ConfigPath
Assert-NoReparsePoint -Path $TimelinePath

$configObj = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
$cfgCheck = Test-AvdUserTwinConfig -Config $configObj
if (-not $cfgCheck.IsValid) {
    throw "Invalid offline twin config: $($cfgCheck.Errors -join '; ')"
}

$timelineObj = Get-Content -LiteralPath $TimelinePath -Raw | ConvertFrom-Json
$tlCheck = Test-AvdUserTwinTimeline -Timeline $timelineObj
if (-not $tlCheck.IsValid) {
    throw "Invalid twin persona timeline: $($tlCheck.Errors -join '; ')"
}
if ([string]$timelineObj.persona -ne $Persona) {
    throw "Timeline persona '$($timelineObj.persona)' does not match requested -Persona '$Persona'."
}

if ($AllowBrowserHandlers -and (-not $BrowserPreflightPassed)) {
    throw 'Browser handlers require -BrowserPreflightPassed confirming Job Object and mock sidecar pre-flight passed.'
}

if ([string]::IsNullOrWhiteSpace($SessionSid)) {
    $SessionSid = "session-$PID"
}

Assert-NoReparsePoint -Path $ScratchRoot
$paths = Resolve-AvdUserTwinPaths `
    -SessionSid $SessionSid `
    -ScratchRoot $ScratchRoot `
    -LocalAppDataRoot $LocalAppDataRoot `
    -EnableFslogixSoak:$EnableFslogixSoak

# Verify binary and MIT-only manifest before executing a real process.
if ($null -eq $StepExecutor) {
    if (-not (Test-Path -LiteralPath $TwinBinaryPath -PathType Leaf)) {
        throw "Twin binary not found: $TwinBinaryPath"
    }
    Assert-NoReparsePoint -Path $TwinBinaryPath
    $binDir = Split-Path -Parent (Resolve-Path -LiteralPath $TwinBinaryPath).Path
    $effectiveManifestPath = if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) {
        $ManifestPath
    } else {
        $sibling = Join-Path $binDir 'manifest.sha256.json'
        if (Test-Path -LiteralPath $sibling -PathType Leaf) { $sibling } else { '' }
    }
    if ($AllowBrowserHandlers -and [string]::IsNullOrWhiteSpace($effectiveManifestPath)) {
        throw 'Browser handlers require a verified manifest.sha256.json pinning ghosts.exe and msedgedriver.exe.'
    }
    if (-not [string]::IsNullOrWhiteSpace($effectiveManifestPath)) {
        if (-not (Test-Path -LiteralPath $effectiveManifestPath -PathType Leaf)) {
            throw "Twin manifest not found: $effectiveManifestPath"
        }
        Assert-NoReparsePoint -Path $effectiveManifestPath
        $manifestObj = Get-Content -LiteralPath $effectiveManifestPath -Raw | ConvertFrom-Json
        $mitCheck = Test-AvdUserTwinManifestMitOnly -Manifest $manifestObj -RequireWebDriver:$AllowBrowserHandlers
        if (-not $mitCheck.IsValid) {
            throw "Twin manifest failed MIT-only validation: $($mitCheck.Errors -join '; ')"
        }
        $manifestRoot = Split-Path -Parent (Resolve-Path -LiteralPath $effectiveManifestPath).Path
        $resolvedBin = (Resolve-Path -LiteralPath $TwinBinaryPath).Path
        $binRel = [System.IO.Path]::GetRelativePath($manifestRoot, $resolvedBin).Replace('\', '/')
        $binEntry = @($manifestObj.files | Where-Object { ([string]$_.path).Replace('\', '/') -ieq $binRel })
        if ($binEntry.Count -eq 0) {
            throw "Twin binary '$binRel' is not listed in manifest: $effectiveManifestPath"
        }
        $actualSha = (Get-FileHash -LiteralPath $resolvedBin -Algorithm SHA256).Hash.ToLowerInvariant()
        $expectedSha = ([string]$binEntry[0].sha256).ToLowerInvariant()
        if ($actualSha -ne $expectedSha) {
            throw "Twin binary SHA-256 mismatch for '$binRel' (expected $expectedSha, got $actualSha)."
        }

        if ($AllowBrowserHandlers) {
            $driverExpectedPath = Join-Path $binDir 'msedgedriver.exe'
            $driverRel = [System.IO.Path]::GetRelativePath($manifestRoot, $driverExpectedPath).Replace('\', '/')
            $driverEntry = @($manifestObj.files | Where-Object { ([string]$_.path).Replace('\', '/') -ieq $driverRel })
            if ($driverEntry.Count -eq 0) {
                throw "Pre-staged WebDriver '$driverRel' is not listed in manifest: $effectiveManifestPath"
            }
            $driverExpectedSha = ([string]$driverEntry[0].sha256).ToLowerInvariant()
            $driverCheck = Test-AvdUserTwinWebDriverStaging `
                -TwinBinaryPath $resolvedBin `
                -DriverFileName 'msedgedriver.exe' `
                -ExpectedSha256 $driverExpectedSha `
                -ExpectedBrowserMajorVersion $ExpectedBrowserMajorVersion
            if (-not $driverCheck.IsValid) {
                throw "Offline WebDriver staging check failed: $($driverCheck.Errors -join '; ')"
            }
        }
    }
}

$browserHandlerNames = @('BrowserEdge', 'BrowserChrome')

try {
    # Note: Upstream GHOSTS ApplicationDetails.cs resolves config/application.json relative to ghosts.exe (InstalledPath),
    # while setting WorkingDirectory to HarnessDir routes nlog.config relative logs/ into per-SID scratch.
    # OneShot mode avoids writing config/logs under %ProgramFiles%.
    $configDir = Split-Path -Parent $paths.ConfigPath
    New-Item -ItemType Directory -Path $configDir -Force | Out-Null
    New-Item -ItemType Directory -Path $paths.LogDir -Force | Out-Null
    Copy-Item -LiteralPath $ConfigPath -Destination $paths.ConfigPath -Force
    Copy-Item -LiteralPath $TimelinePath -Destination $paths.TimelinePath -Force

    if ($null -ne $paths.FslogixWorkDir) {
        New-Item -ItemType Directory -Path $paths.FslogixWorkDir -Force | Out-Null
    }

    if ($ExecutionMode -eq 'Timeline') {
        # Pre-create empty stop.txt so upstream Orchestrator.cs FileSystemWatcher.Changed fires reliably on write.
        Set-Content -LiteralPath $paths.StopFilePath -Value '' -Encoding ascii -NoNewline
    }

    $durations = [System.Collections.Generic.List[double]]::new()
    $attempted = 0
    $succeeded = 0
    $timedOutCount = 0
    $effectiveTimeoutSec = if ($ExecutionMode -eq 'OneShot') { [double]$StepTimeoutSec } else { [double]$RunDurationSec }
    $censoredLowerBoundMs = [Math]::Round($effectiveTimeoutSec * 1000.0, 1)

    if ($ExecutionMode -eq 'OneShot') {
        $eligible = @($timelineObj.handlers | Where-Object {
            $AllowBrowserHandlers -or ($browserHandlerNames -notcontains [string]$_.handler)
        })
        if ($eligible.Count -eq 0) {
            throw 'Zero eligible handlers remain after filtering browser handlers.'
        }

        $totalWeight = 0
        foreach ($h in $eligible) {
            $totalWeight += [int]$h.weightPct
        }
        if ($totalWeight -le 0) {
            throw 'Eligible handler weights must be positive.'
        }

        $rng = [System.Random]::new($Seed)
        for ($i = 0; $i -lt $StepCount; $i++) {
            $pick = $rng.Next(0, $totalWeight)
            $cursor = 0
            $selected = $eligible[0]
            foreach ($h in $eligible) {
                $cursor += [int]$h.weightPct
                if ($pick -lt $cursor) {
                    $selected = $h
                    break
                }
            }

            $handlerName = [string]$selected.handler
            $commands = @($selected.commands)
            $cmdIdx = $rng.Next(0, $commands.Count)
            $command = [string]$commands[$cmdIdx]

            $argList = @('--handle', $handlerName.ToLowerInvariant(), '--command', $command, '--json')
            if ($browserHandlerNames -contains $handlerName -and $selected.PSObject.Properties['mockUrls']) {
                $urls = @($selected.mockUrls)
                if ($urls.Count -gt 0) {
                    $urlIdx = $rng.Next(0, $urls.Count)
                    $argList += @('--arg', [string]$urls[$urlIdx])
                }
            }

            $attempted++
            $stepResult = if ($null -ne $StepExecutor) {
                & $StepExecutor $TwinBinaryPath $argList $StepTimeoutSec $paths.HarnessDir ''
            } else {
                Invoke-AvdUserTwinWatchdog `
                    -FilePath $TwinBinaryPath `
                    -ArgumentList $argList `
                    -TimeoutSeconds $StepTimeoutSec `
                    -WorkingDirectory $paths.HarnessDir
            }

            $isTimedOut = ($null -ne $stepResult -and $stepResult.PSObject.Properties['TimedOut'] -and [bool]$stepResult.TimedOut)
            if ($isTimedOut) {
                $timedOutCount++
                $durations.Add($censoredLowerBoundMs)
                continue
            }

            $exitCode = if ($null -ne $stepResult -and $stepResult.PSObject.Properties['ExitCode']) { [int]$stepResult.ExitCode } else { 1 }
            $rawDur = if ($null -ne $stepResult -and $stepResult.PSObject.Properties['DurationMs']) { [double]$stepResult.DurationMs } else { 0.0 }
            $durations.Add([Math]::Round([Math]::Max(0.0, $rawDur), 1))

            $stepOk = ($exitCode -eq 0)
            if ($stepOk -and $null -ne $stepResult -and $stepResult.PSObject.Properties['Stdout']) {
                $stdoutStr = [string]$stepResult.Stdout
                if (-not [string]::IsNullOrWhiteSpace($stdoutStr)) {
                    $trimmedOut = $stdoutStr.Trim()
                    if ($trimmedOut.StartsWith('{')) {
                        try {
                            $parsedOut = $trimmedOut | ConvertFrom-Json -ErrorAction Stop
                            if ($parsedOut.PSObject.Properties['success'] -and ($parsedOut.success -is [bool]) -and (-not $parsedOut.success)) {
                                $stepOk = $false
                            }
                        } catch {
                            # Ignore non-JSON stdout lines; exit code governs.
                        }
                    }
                }
            }
            if ($stepOk) {
                $succeeded++
            }
        }
    } else {
        $attempted = 1
        $runResult = if ($null -ne $StepExecutor) {
            & $StepExecutor $TwinBinaryPath @() $RunDurationSec $paths.HarnessDir $paths.StopFilePath
        } else {
            Invoke-AvdUserTwinWatchdog `
                -FilePath $TwinBinaryPath `
                -ArgumentList @() `
                -TimeoutSeconds $RunDurationSec `
                -WorkingDirectory $paths.HarnessDir `
                -StopFilePath $paths.StopFilePath
        }

        $isTimedOut = ($null -ne $runResult -and $runResult.PSObject.Properties['TimedOut'] -and [bool]$runResult.TimedOut)
        if ($isTimedOut) {
            $timedOutCount = 1
            $durations.Add($censoredLowerBoundMs)
        } else {
            $exitCode = if ($null -ne $runResult -and $runResult.PSObject.Properties['ExitCode']) { [int]$runResult.ExitCode } else { 1 }
            $rawDur = if ($null -ne $runResult -and $runResult.PSObject.Properties['DurationMs']) { [double]$runResult.DurationMs } else { 0.0 }
            $durations.Add([Math]::Round([Math]::Max(0.0, $rawDur), 1))
            if ($exitCode -eq 0) {
                $succeeded = 1
            } elseif ($exitCode -eq -1) {
                $stopCandidates = [System.Collections.Generic.List[string]]::new()
                if (-not [string]::IsNullOrWhiteSpace($paths.StopFilePath)) {
                    $stopCandidates.Add($paths.StopFilePath)
                }
                if (-not [string]::IsNullOrWhiteSpace($TwinBinaryPath)) {
                    $twinDir = Split-Path -Parent $TwinBinaryPath
                    if (-not [string]::IsNullOrWhiteSpace($twinDir)) {
                        $stopCandidates.Add((Join-Path $twinDir 'config' 'stop.txt'))
                    }
                }
                foreach ($candidate in $stopCandidates) {
                    if (Test-NonEmptyRegularFile -Path $candidate) {
                        $succeeded = 1
                        break
                    }
                }
            }
        }
    }

    $durArray = $durations.ToArray()
    $sortedDur = @($durArray | Sort-Object)
    $actionLatencyDist = [ordered]@{
        n                  = [int]$durArray.Count
        quantileMethod     = 'exact-hf7'
        censoredCount      = [int]$timedOutCount
        censoredLowerBound = $censoredLowerBoundMs
        stepTimeoutSec     = $effectiveTimeoutSec
        p10                = Get-TwinPercentile -Samples $sortedDur -Percentile 10 -Digits 1
        p50                = Get-TwinPercentile -Samples $sortedDur -Percentile 50 -Digits 1
        p90                = Get-TwinPercentile -Samples $sortedDur -Percentile 90 -Digits 1
        p95                = Get-TwinPercentile -Samples $sortedDur -Percentile 95 -Digits 1
        p99                = Get-TwinPercentile -Samples $sortedDur -Percentile 99 -Digits 1
        min                = [Math]::Round([double]$sortedDur[0], 1)
        max                = [Math]::Round([double]$sortedDur[$sortedDur.Count - 1], 1)
    }

    $nonTimeoutFailedCount = $attempted - $succeeded - $timedOutCount
    $successRatePct = [Math]::Round(([double]$succeeded / [double]$attempted) * 100.0, 1)

    $perfParams = @{
        SampleCount      = $PerfMonSampleCount
        SampleIntervalMs = $PerfMonSampleIntervalMs
        SessionId        = $SessionId
    }
    if ($AllowEmptyInputDelay) {
        $perfParams['AllowEmptySampleForTest'] = $true
    }
    if ($null -ne $PerfMonSampler) {
        $perfParams['CounterSampler'] = $PerfMonSampler
    }
    $perf = & $perfMonScript @perfParams

    $metrics = [ordered]@{
        actionLatencyMs    = $actionLatencyDist
        stepSuccessRatePct = $successRatePct
    }
    if ($nonTimeoutFailedCount -eq 0) {
        $metrics['stepTimeoutRatePct'] = [Math]::Round(100.0 - $successRatePct, 1)
    }

    $sessDelay = $perf.sessionMaxInputDelayMs
    if ($null -ne $sessDelay -and [int]$sessDelay.n -ge 1) {
        $metrics['inputDelayMs'] = [ordered]@{
            n              = [int]$sessDelay.n
            quantileMethod = [string]$sessDelay.quantileMethod
            p50            = [double]$sessDelay.p50
            p90            = [double]$sessDelay.p90
            p95            = [double]$sessDelay.p95
            p99            = [double]$sessDelay.p99
        }
    }

    $telemetryIntegrity = [ordered]@{
        dailyCapTruncated      = $false
        ingestionFlushComplete = $true
        allLogsUsed            = $false
    }

    if ($ProfileId -eq 'host-logon-storm') {
        $gate = 'insufficient'
    } else {
        $hasInputDelay = $metrics.Contains('inputDelayMs')
        if ((-not $hasInputDelay) -or ([int]$metrics['inputDelayMs']['n'] -lt 20) -or ($WindowHours -lt 0.25) -or ($null -eq $metrics['inputDelayMs']['p95'])) {
            $gate = 'insufficient'
        } elseif ([double]$metrics['inputDelayMs']['p95'] -gt 100.0) {
            $gate = 'fail'
        } else {
            $gate = 'pass'
        }
    }

    $defaultClaims = if ($ProfileId -eq 'host-logon-storm') {
        @([ordered]@{ claim = 'ref:fslogix-prerequisites#exclusion-scope'; observation = 'obs:fslogix-exclusions-partial'; verdict = 'extends' })
    } else {
        @([ordered]@{ claim = 'ref:session-host-sizing#multisession-vcpu-range'; observation = 'obs:sizing-floor-not-measured'; verdict = 'extends' })
    }

    $measured = [ordered]@{
        schema              = 'avd-benchmark-measured/v1'
        profileId           = $ProfileId
        source              = 'sandbox'
        workloadClass       = $Persona
        manifestCommit      = $ManifestCommit
        sampleHostsCount    = [int]$SampleHostsCount
        sampleSessionsCount = [int]$SampleSessionsCount
        windowHours         = [double]$WindowHours
        gate                = $gate
        extensions          = [ordered]@{
            generator = [ordered]@{
                kind    = 'user-twin'
                version = $TwinVersion
                persona = $Persona
            }
        }
        telemetryIntegrity  = $telemetryIntegrity
        metrics             = $metrics
        claims              = $defaultClaims
    }

    $jsonText = $measured | ConvertTo-Json -Depth 10
    Assert-TwinTextNoLeaks -Text $jsonText -Label 'user-twin measured output'

    $outDir = Split-Path -Parent $OutputPath
    if (-not [string]::IsNullOrWhiteSpace($outDir) -and (-not (Test-Path -LiteralPath $outDir -PathType Container))) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    Set-Content -LiteralPath $OutputPath -Value $jsonText -Encoding utf8NoBOM

    return $measured
} finally {
    if ($CleanupScratch) {
        if (Test-Path -LiteralPath $paths.HarnessDir) {
            Remove-Item -LiteralPath $paths.HarnessDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        if ($null -ne $paths.FslogixWorkDir -and (Test-Path -LiteralPath $paths.FslogixWorkDir)) {
            Remove-Item -LiteralPath $paths.FslogixWorkDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
