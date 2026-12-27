# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Measures Windows User Input Delay PerfMon counters per session and per process.
.DESCRIPTION
    Windows PowerShell 5.1+ and PowerShell 7.2+ compatible with zero external module dependencies.
    Samples \User Input Delay per Session(*)\Max Input Delay and \User Input Delay per Process(*)\Max Input Delay
    (or invokes an injected CounterSampler scriptblock for offline verification), filters strictly to numeric
    session IDs (excluding Average and Max), keeps session and process distributions strictly separate without
    emitting process names, PIDs, paths, or usernames, and computes exact-hf7 percentiles.
.PARAMETER SampleIntervalMs
    Sampling interval in milliseconds between live Get-Counter calls (100..60000).
.PARAMETER SampleCount
    Number of live Get-Counter sampling iterations to collect (1..3600).
.PARAMETER SessionId
    Optional non-negative numeric session ID filter; -1 collects all numeric sessions.
.PARAMETER OutputPath
    Optional JSON file path where the avdbm-input-delay-perfmon/v1 report is written.
.PARAMETER CounterSampler
    Optional dependency-injected scriptblock returning sample objects with CounterPath, InstanceName, and CookedValue.
.PARAMETER AllowEmptySampleForTest
    Suppresses fail-closed termination when either sample series is empty (n == 0), emitting null percentiles.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateRange(100, 60000)]
    [int]$SampleIntervalMs = 1000,

    [Parameter()]
    [ValidateRange(1, 3600)]
    [int]$SampleCount = 10,

    [Parameter()]
    [ValidateRange(-1, 2147483647)]
    [int]$SessionId = -1,

    [Parameter()]
    [string]$OutputPath = '',

    [Parameter()]
    [scriptblock]$CounterSampler = $null,

    [Parameter()]
    [switch]$AllowEmptySampleForTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-InputDelayReparsePoint {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }
    $item = Get-Item -LiteralPath $Path -Force
    return (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Get-InputDelayField {
    param(
        [Parameter(Mandatory)]$Item,
        [Parameter(Mandatory)][string]$Name
    )
    if ($Item -is [System.Collections.IDictionary]) {
        if ($Item.Contains($Name)) { return $Item[$Name] }
        return $null
    }
    $prop = $Item.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $null
}

function Get-InputDelayPercentile {
    param(
        [Parameter(Mandatory)][double[]]$Samples,
        [Parameter(Mandatory)][double]$Percentile,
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
    $interpolated = $sorted[$lo] + $weight * ($sorted[$hi] - $sorted[$lo])
    return [Math]::Round([double]$interpolated, $Digits)
}

function New-InputDelayDistribution {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][double[]]$Samples,
        [Parameter()][int]$Digits = 1
    )
    if ($null -eq $Samples -or $Samples.Count -eq 0) {
        return [ordered]@{
            n              = 0
            p50            = $null
            p90            = $null
            p95            = $null
            p99            = $null
            quantileMethod = 'exact-hf7'
        }
    }
    $sorted = @($Samples | Sort-Object)
    return [ordered]@{
        n              = [int]$sorted.Count
        p50            = Get-InputDelayPercentile -Samples $sorted -Percentile 50 -Digits $Digits
        p90            = Get-InputDelayPercentile -Samples $sorted -Percentile 90 -Digits $Digits
        p95            = Get-InputDelayPercentile -Samples $sorted -Percentile 95 -Digits $Digits
        p99            = Get-InputDelayPercentile -Samples $sorted -Percentile 99 -Digits $Digits
        quantileMethod = 'exact-hf7'
    }
}

function ConvertTo-InputDelaySamples {
    param($RawOutput)
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($entry in @($RawOutput)) {
        if ($null -eq $entry) { continue }
        $nested = Get-InputDelayField -Item $entry -Name 'CounterSamples'
        if ($null -ne $nested) {
            foreach ($cs in @($nested)) {
                if ($null -ne $cs) { $items.Add($cs) }
            }
        } else {
            $items.Add($entry)
        }
    }
    return $items
}

$sessionSamples = New-Object System.Collections.Generic.List[double]
$processSamples = New-Object System.Collections.Generic.List[double]
$counterRegistered = $true
$activeNonSystemSessionDetected = $false
$rawSamples = New-Object System.Collections.Generic.List[object]

if ($null -ne $CounterSampler) {
    try {
        $sampled = & $CounterSampler
        foreach ($s in (ConvertTo-InputDelaySamples -RawOutput $sampled)) {
            $rawSamples.Add($s)
        }
    } catch {
        if ($_.Exception.Message -match '(?i)CounterNotRegistered') {
            $counterRegistered = $false
        } else {
            throw
        }
    }
} else {
    $sessionCounterPath = if ($SessionId -ge 0) {
        "\User Input Delay per Session($SessionId)\Max Input Delay"
    } else {
        '\User Input Delay per Session(*)\Max Input Delay'
    }
    $processCounterPath = if ($SessionId -ge 0) {
        "\User Input Delay per Process(${SessionId}:*)\Max Input Delay"
    } else {
        '\User Input Delay per Process(*)\Max Input Delay'
    }
    $counterPaths = @($sessionCounterPath, $processCounterPath)

    for ($i = 0; $i -lt $SampleCount; $i++) {
        if ($i -gt 0) {
            Start-Sleep -Milliseconds $SampleIntervalMs
        }
        try {
            $counterResult = Get-Counter -Counter $counterPaths -MaxSamples 1 -ErrorAction Stop
            foreach ($s in (ConvertTo-InputDelaySamples -RawOutput $counterResult)) {
                $rawSamples.Add($s)
            }
        } catch {
            $errId = [string]$_.FullyQualifiedErrorId
            $errMsg = [string]$_.Exception.Message
            if ($errMsg -match '(?i)CounterNotRegistered|0xC0000BB8|specified object was not found') {
                $counterRegistered = $false
                break
            }
            if ($errMsg -match '(?i)0xC0000BB9|instance.*not|specified counter could not be found|no data to return' -or $errId -match 'CounterApiError') {
                # Counter category may be registered with zero active matching instances; check ListSet once
                try {
                    $sets = @(Get-Counter -ListSet 'User Input Delay per Session', 'User Input Delay per Process' -ErrorAction Stop)
                    if ($sets.Count -eq 0) {
                        $counterRegistered = $false
                        break
                    }
                } catch {
                    $counterRegistered = $false
                    break
                }
                continue
            }
            throw
        }
    }
}

foreach ($sample in $rawSamples) {
    $rawPath = [string](Get-InputDelayField -Item $sample -Name 'CounterPath')
    if ([string]::IsNullOrWhiteSpace($rawPath)) {
        $rawPath = [string](Get-InputDelayField -Item $sample -Name 'Path')
    }
    if ([string]::IsNullOrWhiteSpace($rawPath)) {
        continue
    }

    $instObj = Get-InputDelayField -Item $sample -Name 'InstanceName'
    $inst = if ($null -ne $instObj) { ([string]$instObj).Trim() } else { '' }
    if ([string]::IsNullOrEmpty($inst) -and $rawPath -match '\(([^)]+)\)') {
        $inst = $Matches[1].Trim()
    }

    $valObj = Get-InputDelayField -Item $sample -Name 'CookedValue'
    if ($null -eq $valObj) { continue }
    $cooked = 0.0
    if ($valObj -is [double] -or $valObj -is [float] -or $valObj -is [decimal] -or $valObj -is [int] -or $valObj -is [long]) {
        $cooked = [double]$valObj
    } elseif (-not [double]::TryParse([string]$valObj, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$cooked)) {
        continue
    }
    if ([double]::IsNaN($cooked) -or [double]::IsInfinity($cooked) -or $cooked -lt 0.0) {
        continue
    }

    if ($rawPath -match '(?i)\\User Input Delay per Session\b') {
        if ($inst -eq 'Average' -or $inst -eq 'Max' -or $inst -notmatch '^\d+$') {
            continue
        }
        $sid = [int]$inst
        if ($SessionId -ge 0 -and $sid -ne $SessionId) {
            continue
        }
        if ($sid -gt 0) {
            $activeNonSystemSessionDetected = $true
        }
        $sessionSamples.Add($cooked)
    } elseif ($rawPath -match '(?i)\\User Input Delay per Process\b') {
        if ($inst -notmatch '^(?<sid>\d+):') {
            continue
        }
        $sid = [int]$Matches['sid']
        if ($SessionId -ge 0 -and $sid -ne $SessionId) {
            continue
        }
        if ($sid -gt 0) {
            $activeNonSystemSessionDetected = $true
        }
        $processSamples.Add($cooked)
    }
}

$sessionDist = New-InputDelayDistribution -Samples $sessionSamples.ToArray() -Digits 1
$processDist = New-InputDelayDistribution -Samples $processSamples.ToArray() -Digits 1

$report = [ordered]@{
    schema                         = 'avdbm-input-delay-perfmon/v1'
    counterRegistered              = [bool]$counterRegistered
    activeNonSystemSessionDetected = [bool]$activeNonSystemSessionDetected
    sessionMaxInputDelayMs         = $sessionDist
    processMaxInputDelayMs         = $processDist
}

if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    $resolvedOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    $outDir = Split-Path -Parent $resolvedOutputPath
    if (-not [string]::IsNullOrWhiteSpace($outDir)) {
        if (-not (Test-Path -LiteralPath $outDir -PathType Container)) {
            New-Item -ItemType Directory -Path $outDir -Force | Out-Null
        }
        if (Test-InputDelayReparsePoint -Path $outDir) {
            throw "Output parent directory cannot be a reparse point: $outDir"
        }
    }
    if (Test-InputDelayReparsePoint -Path $resolvedOutputPath) {
        throw "OutputPath cannot be a reparse point: $resolvedOutputPath"
    }
    $json = $report | ConvertTo-Json -Depth 6
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($resolvedOutputPath, $json + "`n", $utf8NoBom)
}

if (($sessionDist['n'] -eq 0 -or $processDist['n'] -eq 0) -and -not $AllowEmptySampleForTest) {
    throw "Input delay PerfMon sampling produced empty series (session n=$($sessionDist['n']), process n=$($processDist['n']), counterRegistered=$counterRegistered)."
}

[pscustomobject]$report
