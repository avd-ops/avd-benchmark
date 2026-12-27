#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Orchestrates multi-session brokered AVD launches from an isolated driver VM and aggregates C25 v2 results.
.DESCRIPTION
    Driver-VM-only transport bookend for multisession-density and host-logon-storm runs under ADR 0060.
    Refuses execution on SUT session hosts, validates brokered Entra ID RDP files (msrdc + MsRdpEx) or
    cloud-allowlisted AVD Web Client URLs (Playwright), executes each scheduled slot under watchdog
    timeouts, and merges >= MinSessionsRequired per-session avd-benchmark-measured/v1 artifacts into
    one leak-scanned batch aggregate without exposing raw session identifiers.
.PARAMETER ProfileId
    Target C25 benchmark profile identifier (multisession-density or host-logon-storm).
.PARAMETER Transport
    Brokered session launch transport (MsRdpEx or PlaywrightWebClient).
.PARAMETER CloudProfile
    Target cloud environment used to validate AVD Web Client URL allowlists (commercial, usgov, ussec, usnat).
.PARAMETER SessionCount
    Total number of concurrent interactive AVD sessions to launch (1..200).
.PARAMETER MinSessionsRequired
    Minimum number of sessions required for a valid multi-session run (1..200).
.PARAMETER DriverVmCount
    Number of isolated driver VMs assigned to this batch (1..100).
.PARAMETER AllowMultiSessionSingleDriver
    Opt-in override allowing MsRdpEx to schedule more than one session per driver VM.
.PARAMETER MaxContextsPerDriver
    Maximum concurrent Playwright Web Client contexts allowed per driver VM (1..20).
.PARAMETER RampIntervalSec
    Base inter-session stagger interval in seconds (0..600).
.PARAMETER JitterPct
    Symmetric uniform jitter percentage applied to ramp intervals (0..50).
.PARAMETER Seed
    PRNG seed controlling deterministic launch schedule pacing.
.PARAMETER LaunchTimeoutSec
    Per-session launch watchdog timeout in seconds (1..600).
.PARAMETER RdpFilePath
    Path to the brokered AVD .rdp file when Transport is MsRdpEx.
.PARAMETER MsRdpExExecutablePath
    Path to the msrdc/MsRdpEx launcher executable when Transport is MsRdpEx.
.PARAMETER WebClientUrl
    Brokered AVD Web Client HTTPS URL when Transport is PlaywrightWebClient.
.PARAMETER PlaywrightScriptPath
    Path to the driver-VM Playwright launch script when Transport is PlaywrightWebClient.
.PARAMETER SessionResultPaths
    Optional array of per-session avd-benchmark-measured/v1 JSON artifact paths to aggregate after launching.
.PARAMETER SampleHostsCount
    Number of SUT session hosts tested in this batch.
.PARAMETER HostVcpuCount
    vCPUs per SUT session host (when > 0, emits sessionsPerVcpuTested).
.PARAMETER WindowHours
    Measurement window duration in hours recorded on the merged artifact.
.PARAMETER OutputPath
    Destination file path for the merged avd-benchmark-measured/v1 JSON (or launch summary when no session results are supplied).
.PARAMETER LaunchSummaryPath
    Optional separate destination file path for the leak-scanned avd-user-twin-launch/v1 summary JSON.
.PARAMETER DriverVmConfirmed
    Confirms this script is running strictly on an isolated driver VM and never on a SUT session host.
.PARAMETER SkipWait
    Skips inter-session Start-Sleep waits during offline dry-run or unit test execution.
.PARAMETER SessionLauncher
    Optional scriptblock accepting ($Slot, $TimeoutSeconds) for offline unit testing.
.PARAMETER SessionResultCollector
    Optional scriptblock accepting ($LaunchResults) returning per-session avd-benchmark-measured/v1 objects for offline testing.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateSet('multisession-density', 'host-logon-storm')]
    [string]$ProfileId = 'multisession-density',

    [Parameter()]
    [ValidateSet('MsRdpEx', 'PlaywrightWebClient')]
    [string]$Transport = 'MsRdpEx',

    [Parameter()]
    [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
    [string]$CloudProfile = 'commercial',

    [Parameter()]
    [ValidateRange(1, 200)]
    [int]$SessionCount = 2,

    [Parameter()]
    [ValidateRange(1, 200)]
    [int]$MinSessionsRequired = 2,

    [Parameter()]
    [ValidateRange(1, 100)]
    [int]$DriverVmCount = 2,

    [Parameter()]
    [switch]$AllowMultiSessionSingleDriver,

    [Parameter()]
    [ValidateRange(1, 20)]
    [int]$MaxContextsPerDriver = 10,

    [Parameter()]
    [ValidateRange(0, 600)]
    [double]$RampIntervalSec = 5,

    [Parameter()]
    [ValidateRange(0, 50)]
    [int]$JitterPct = 15,

    [Parameter()]
    [int]$Seed = 42,

    [Parameter()]
    [ValidateRange(1, 600)]
    [int]$LaunchTimeoutSec = 120,

    [Parameter()]
    [string]$RdpFilePath = '',

    [Parameter()]
    [string]$MsRdpExExecutablePath = '',

    [Parameter()]
    [string]$WebClientUrl = '',

    [Parameter()]
    [string]$PlaywrightScriptPath = '',

    [Parameter()]
    [string[]]$SessionResultPaths = @(),

    [Parameter()]
    [ValidateRange(1, 10000)]
    [int]$SampleHostsCount = 1,

    [Parameter()]
    [ValidateRange(0, 512)]
    [int]$HostVcpuCount = 0,

    [Parameter()]
    [ValidateRange(0.01, 168)]
    [double]$WindowHours = 1,

    [Parameter(Mandatory)]
    [string]$OutputPath,

    [Parameter()]
    [string]$LaunchSummaryPath = '',

    [Parameter()]
    [switch]$DriverVmConfirmed,

    [Parameter()]
    [switch]$SkipWait,

    [Parameter()]
    [scriptblock]$SessionLauncher = $null,

    [Parameter()]
    [scriptblock]$SessionResultCollector = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-LauncherFileSafe {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($Path) -or (-not (Test-Path -LiteralPath $Path -PathType Leaf))) {
        throw "$Label not found: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Label must not be a reparse point: $Path"
    }
}

function Write-LauncherJsonSafe {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Payload,
        [Parameter(Mandatory)][string]$Label
    )
    $json = $Payload | ConvertTo-Json -Depth 10
    Assert-LauncherNoLeaks -Text $json -Label $Label
    $parentDir = Split-Path -Parent $Path
    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and (-not (Test-Path -LiteralPath $parentDir -PathType Container))) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $json, [System.Text.UTF8Encoding]::new($false))
}

if ($env:AVD_BENCHMARK_HOST_ROLE -ieq 'sut') {
    throw 'Invoke-AvdUserTwinLauncher.ps1 is strictly driver-VM-only and refuses to run on a SUT session host.'
}
if (($null -eq $SessionLauncher) -and (-not $DriverVmConfirmed)) {
    throw 'Real session launches require -DriverVmConfirmed confirming execution on an isolated driver VM.'
}

$twinModulePath = Join-Path $PSScriptRoot 'AvdUserTwin.psm1'
$launcherModulePath = Join-Path $PSScriptRoot 'AvdUserTwinLauncher.psm1'
Import-Module $twinModulePath -Force -ErrorAction Stop
Import-Module $launcherModulePath -Force -ErrorAction Stop

if ($Transport -eq 'MsRdpEx') {
    $rdpCheck = Test-AvdUserTwinRdpFile -RdpFilePath $RdpFilePath
    if (-not $rdpCheck.IsValid) {
        throw "Invalid brokered RDP file: $($rdpCheck.Errors -join '; ')"
    }
    Assert-LauncherFileSafe -Path $MsRdpExExecutablePath -Label 'MsRdpExExecutablePath'
} else {
    $urlCheck = Test-AvdUserTwinWebClientUrl -Url $WebClientUrl -CloudProfile $CloudProfile
    if (-not $urlCheck.IsValid) {
        throw "Invalid AVD Web Client URL: $($urlCheck.Errors -join '; ')"
    }
    Assert-LauncherFileSafe -Path $PlaywrightScriptPath -Label 'PlaywrightScriptPath'
}

$schedule = New-AvdUserTwinLaunchSchedule `
    -SessionCount $SessionCount `
    -MinSessionsRequired $MinSessionsRequired `
    -ProfileId $ProfileId `
    -Transport $Transport `
    -RampIntervalSec $RampIntervalSec `
    -JitterPct $JitterPct `
    -Seed $Seed `
    -DriverVmCount $DriverVmCount `
    -AllowMultiSessionSingleDriver:$AllowMultiSessionSingleDriver `
    -MaxContextsPerDriver $MaxContextsPerDriver

$launchResults = [System.Collections.Generic.List[object]]::new()
$prevDelaySec = 0.0

foreach ($slot in $schedule) {
    $waitSec = [Math]::Max(0.0, [double]$slot.scheduledDelaySec - $prevDelaySec)
    $prevDelaySec = [double]$slot.scheduledDelaySec
    if ((-not $SkipWait) -and ($waitSec -gt 0.0)) {
        Start-Sleep -Milliseconds ([int][Math]::Round($waitSec * 1000.0))
    }

    if ($null -ne $SessionLauncher) {
        $rawRes = & $SessionLauncher $slot $LaunchTimeoutSec
        $succeeded = ($null -ne $rawRes -and $rawRes.PSObject.Properties['Succeeded'] -and [bool]$rawRes.Succeeded)
        $timedOut = ($null -ne $rawRes -and $rawRes.PSObject.Properties['TimedOut'] -and [bool]$rawRes.TimedOut)
        $durMs = if ($null -ne $rawRes -and $rawRes.PSObject.Properties['DurationMs']) { [double]$rawRes.DurationMs } else { 0.0 }
        $exitCode = if ($null -ne $rawRes -and $rawRes.PSObject.Properties['ExitCode']) { [int]$rawRes.ExitCode } else { if ($succeeded) { 0 } else { 1 } }
    } else {
        if ($Transport -eq 'MsRdpEx') {
            $wdResult = Invoke-AvdUserTwinWatchdog `
                -FilePath $MsRdpExExecutablePath `
                -ArgumentList @($RdpFilePath) `
                -TimeoutSeconds ([int][Math]::Ceiling($LaunchTimeoutSec))
        } else {
            $wdResult = Invoke-AvdUserTwinWatchdog `
                -FilePath 'node' `
                -ArgumentList @($PlaywrightScriptPath, '--url', $WebClientUrl, '--slot', [string]$slot.slotIndex) `
                -TimeoutSeconds ([int][Math]::Ceiling($LaunchTimeoutSec))
        }
        $timedOut = [bool]$wdResult.TimedOut
        $exitCode = [int]$wdResult.ExitCode
        $succeeded = ((-not $timedOut) -and ($exitCode -eq 0))
        $durMs = [double]$wdResult.DurationMs
    }

    $launchResults.Add([pscustomobject]@{
        slotIndex         = [int]$slot.slotIndex
        driverIndex       = [int]$slot.driverIndex
        scheduledDelaySec = [double]$slot.scheduledDelaySec
        succeeded         = $succeeded
        timedOut          = $timedOut
        exitCode          = $exitCode
        durationMs        = [Math]::Round([Math]::Max(0.0, $durMs), 1)
    })
}

$launchSummary = [ordered]@{
    schema              = 'avd-user-twin-launch/v1'
    profileId           = $ProfileId
    transport           = $Transport
    cloudProfile        = $CloudProfile
    sessionCount        = [int]$launchResults.Count
    succeededCount      = [int](@($launchResults | Where-Object { $_.succeeded }).Count)
    timedOutCount       = [int](@($launchResults | Where-Object { $_.timedOut }).Count)
    launchTimeoutSec    = [double]$LaunchTimeoutSec
    msRdpExPinnedCommit = 'c487c4d44e2f2001adf9009880dc91a55fc04ee7'
    slots               = $launchResults.ToArray()
}

if (-not [string]::IsNullOrWhiteSpace($LaunchSummaryPath)) {
    Write-LauncherJsonSafe -Path $LaunchSummaryPath -Payload $launchSummary -Label 'user-twin launch summary'
}

$collectedResults = @()
if ($null -ne $SessionResultCollector) {
    $collectedResults = @(& $SessionResultCollector $launchResults.ToArray())
} elseif ($SessionResultPaths.Count -gt 0) {
    $collectedResults = @($SessionResultPaths)
}

if ($collectedResults.Count -gt 0) {
    $merged = Merge-AvdUserTwinSessionResults `
        -SessionResults $collectedResults `
        -MinSessionsRequired $MinSessionsRequired `
        -ProfileId $ProfileId `
        -LaunchResults $launchResults.ToArray() `
        -LaunchTimeoutSec $LaunchTimeoutSec `
        -SampleHostsCount $SampleHostsCount `
        -HostVcpuCount $HostVcpuCount `
        -WindowHours $WindowHours

    Write-LauncherJsonSafe -Path $OutputPath -Payload $merged -Label 'merged user-twin measured output'
    return $merged
}

Write-LauncherJsonSafe -Path $OutputPath -Payload $launchSummary -Label 'user-twin launch summary'
return $launchSummary
