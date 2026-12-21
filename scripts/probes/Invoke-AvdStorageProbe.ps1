# Personal project, not for production, as is; not affiliated with the author's employer, Liquidware or Microsoft. MIT.

<#
.SYNOPSIS
    Runs a verified Microsoft DiskSpd storage probe and emits a redacted avd-benchmark-measured/v1 JSON file.
.DESCRIPTION
    Windows PowerShell 5.1+ and PowerShell 7+ compatible with zero external module dependencies.
    Verifies diskspd.exe SHA-256 against an explicit allowlist, rejects reparse points, runs real
    random 4K mixed I/O iterations against a temporary probe file inside ScratchRoot, deletes the
    probe file unconditionally in finally, optionally reads numeric FSLogix VHDX attach durations
    from Microsoft-FSLogix-Apps/Operational, and writes a strictly redacted avd-benchmark-measured/v1 JSON.
.PARAMETER DiskSpdPath
    Path to the local Microsoft diskspd.exe binary.
.PARAMETER AllowedDiskSpdSha256
    Explicit SHA-256 hex digest allowlist used to verify DiskSpdPath before execution.
.PARAMETER ScratchRoot
    Temporary directory where the probe data file is created and removed. Defaults to %SystemDrive%\AvdBmTmp.
.PARAMETER DurationSeconds
    Measured duration per DiskSpd iteration in seconds (5..300).
.PARAMETER WarmupSeconds
    Warmup duration per DiskSpd iteration in seconds (0..60).
.PARAMETER FileSizeMiB
    Size of the temporary DiskSpd probe file in MiB (16..4096).
.PARAMETER Iterations
    Number of DiskSpd iterations to execute (1..10).
.PARAMETER QueueDepth
    Outstanding I/O queue depth per thread (1..32).
.PARAMETER Threads
    Number of worker threads per test file (1..16).
.PARAMETER IncludeFslogixEvents
    Parse numeric VHDX attach duration values from Microsoft-FSLogix-Apps/Operational on Windows.
.PARAMETER OutputPath
    Destination file path for the redacted avd-benchmark-measured/v1 JSON output.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$DiskSpdPath,

    [Parameter(Mandatory)]
    [string[]]$AllowedDiskSpdSha256,

    [Parameter()]
    [string]$ScratchRoot = "$env:SystemDrive\AvdBmTmp",

    [Parameter()]
    [ValidateRange(5, 300)]
    [int]$DurationSeconds = 15,

    [Parameter()]
    [ValidateRange(0, 60)]
    [int]$WarmupSeconds = 5,

    [Parameter()]
    [ValidateRange(16, 4096)]
    [int]$FileSizeMiB = 256,

    [Parameter()]
    [ValidateRange(1, 10)]
    [int]$Iterations = 3,

    [Parameter()]
    [ValidateRange(1, 32)]
    [int]$QueueDepth = 4,

    [Parameter()]
    [ValidateRange(1, 16)]
    [int]$Threads = 2,

    [Parameter()]
    [switch]$IncludeFslogixEvents,

    [Parameter(Mandatory)]
    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-ProbeReparsePoint {
    param([Parameter(Mandatory)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force
    return (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Get-ProbePercentile {
    param(
        [Parameter(Mandatory)][double[]]$Samples,
        [Parameter(Mandatory)][double]$Percentile,
        [Parameter()][int]$Digits = 1
    )
    $sorted = @($Samples | Sort-Object)
    if ($sorted.Count -eq 1) { return [Math]::Round([double]$sorted[0], $Digits) }
    $rank = ($Percentile / 100.0) * ($sorted.Count - 1)
    $lo = [int][Math]::Floor($rank)
    $hi = [int][Math]::Ceiling($rank)
    if ($lo -eq $hi) { return [Math]::Round([double]$sorted[$lo], $Digits) }
    return [Math]::Round($sorted[$lo] + ($rank - $lo) * ($sorted[$hi] - $sorted[$lo]), $Digits)
}

function New-ProbeDistribution {
    param(
        [Parameter(Mandatory)][double[]]$Samples,
        [Parameter()][int]$Digits = 1
    )
    $sorted = @($Samples | Sort-Object)
    return [ordered]@{
        n   = [int]$sorted.Count
        p10 = Get-ProbePercentile -Samples $sorted -Percentile 10 -Digits $Digits
        p50 = Get-ProbePercentile -Samples $sorted -Percentile 50 -Digits $Digits
        p90 = Get-ProbePercentile -Samples $sorted -Percentile 90 -Digits $Digits
        p95 = Get-ProbePercentile -Samples $sorted -Percentile 95 -Digits $Digits
        p99 = Get-ProbePercentile -Samples $sorted -Percentile 99 -Digits $Digits
        min = [Math]::Round([double]$sorted[0], $Digits)
        max = [Math]::Round([double]$sorted[$sorted.Count - 1], $Digits)
    }
}

if (-not (Test-Path -LiteralPath $DiskSpdPath -PathType Leaf)) {
    throw "DiskSpd binary not found: $DiskSpdPath"
}
if (Test-ProbeReparsePoint -Path $DiskSpdPath) {
    throw 'DiskSpd binary cannot be a reparse point.'
}
if ($null -eq $AllowedDiskSpdSha256 -or $AllowedDiskSpdSha256.Count -eq 0) {
    throw 'AllowedDiskSpdSha256 allowlist must contain at least one SHA-256 digest.'
}
$actualHash = (Get-FileHash -LiteralPath $DiskSpdPath -Algorithm SHA256).Hash.ToLowerInvariant()
$allowSet = @($AllowedDiskSpdSha256 | ForEach-Object { $_.Trim().ToLowerInvariant() })
if ($allowSet -notcontains $actualHash) {
    throw "DiskSpd SHA-256 digest $actualHash is not in AllowedDiskSpdSha256."
}

if (-not (Test-Path -LiteralPath $ScratchRoot -PathType Container)) {
    New-Item -ItemType Directory -Path $ScratchRoot -Force | Out-Null
}
if (Test-ProbeReparsePoint -Path $ScratchRoot) {
    throw 'ScratchRoot cannot be a reparse point.'
}

$probeFile = Join-Path $ScratchRoot ("diskspd-probe-" + [Guid]::NewGuid().ToString('N') + ".dat")
$readIops = New-Object System.Collections.Generic.List[double]
$writeIops = New-Object System.Collections.Generic.List[double]
$readLatByPct = @{ 50 = (New-Object System.Collections.Generic.List[double]); 90 = (New-Object System.Collections.Generic.List[double]); 95 = (New-Object System.Collections.Generic.List[double]); 99 = (New-Object System.Collections.Generic.List[double]) }
$writeLatByPct = @{ 50 = (New-Object System.Collections.Generic.List[double]); 90 = (New-Object System.Collections.Generic.List[double]); 95 = (New-Object System.Collections.Generic.List[double]); 99 = (New-Object System.Collections.Generic.List[double]) }
$readAvg = New-Object System.Collections.Generic.List[double]
$writeAvg = New-Object System.Collections.Generic.List[double]

try {
    for ($i = 0; $i -lt $Iterations; $i++) {
        $xmlLines = & $DiskSpdPath "-b4K" "-d$DurationSeconds" "-W$WarmupSeconds" "-o$QueueDepth" "-t$Threads" "-r" "-w30" "-Sh" "-L" "-Rxml" "-c${FileSizeMiB}M" $probeFile 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "DiskSpd iteration $($i + 1) failed with exit code $LASTEXITCODE."
        }
        [xml]$doc = ($xmlLines -join "`n")
        $ts = $doc.SelectSingleNode('/Results/TimeSpan')
        if ($null -eq $ts) {
            throw "DiskSpd iteration $($i + 1) output missing /Results/TimeSpan."
        }
        $secs = [double]::Parse($ts.SelectSingleNode('TestTimeSeconds').InnerText, [System.Globalization.CultureInfo]::InvariantCulture)
        if ($secs -le 0) { throw "Invalid TestTimeSeconds: $secs" }
        $rOps = 0.0
        $wOps = 0.0
        foreach ($tgt in @($ts.SelectNodes('Thread/Target'))) {
            $rc = $tgt.SelectSingleNode('ReadCount')
            $wc = $tgt.SelectSingleNode('WriteCount')
            if ($null -ne $rc) { $rOps += [double]::Parse($rc.InnerText, [System.Globalization.CultureInfo]::InvariantCulture) }
            if ($null -ne $wc) { $wOps += [double]::Parse($wc.InnerText, [System.Globalization.CultureInfo]::InvariantCulture) }
            $ar = $tgt.SelectSingleNode('AverageReadLatencyMilliseconds')
            $aw = $tgt.SelectSingleNode('AverageWriteLatencyMilliseconds')
            if ($null -ne $ar) {
                $rv = [double]::Parse($ar.InnerText, [System.Globalization.CultureInfo]::InvariantCulture)
                if ($rv -gt 0) { $readAvg.Add($rv) }
            }
            if ($null -ne $aw) {
                $wv = [double]::Parse($aw.InnerText, [System.Globalization.CultureInfo]::InvariantCulture)
                if ($wv -gt 0) { $writeAvg.Add($wv) }
            }
        }
        $readIops.Add([Math]::Round($rOps / $secs, 2))
        $writeIops.Add([Math]::Round($wOps / $secs, 2))
        foreach ($b in @($ts.SelectNodes('Latency/Bucket'))) {
            $pn = $b.SelectSingleNode('Percentile')
            if ($null -eq $pn) { continue }
            $pk = [int][Math]::Round([double]::Parse($pn.InnerText, [System.Globalization.CultureInfo]::InvariantCulture), 0)
            if (@(50, 90, 95, 99) -notcontains $pk) { continue }
            $rm = $b.SelectSingleNode('ReadMilliseconds')
            $wm = $b.SelectSingleNode('WriteMilliseconds')
            if ($null -ne $rm) { $readLatByPct[$pk].Add([double]::Parse($rm.InnerText, [System.Globalization.CultureInfo]::InvariantCulture)) }
            if ($null -ne $wm) { $writeLatByPct[$pk].Add([double]::Parse($wm.InnerText, [System.Globalization.CultureInfo]::InvariantCulture)) }
        }
    }
} finally {
    if (Test-Path -LiteralPath $probeFile) {
        Remove-Item -LiteralPath $probeFile -Force
        if (Test-Path -LiteralPath $probeFile) {
            throw "Failed to delete temporary DiskSpd probe file: $probeFile"
        }
    }
}

$metrics = [ordered]@{
    readIops  = New-ProbeDistribution -Samples $readIops.ToArray() -Digits 0
    writeIops = New-ProbeDistribution -Samples $writeIops.ToArray() -Digits 0
}
if ($readLatByPct[50].Count -gt 0 -and $readLatByPct[95].Count -gt 0) {
    $rd = [ordered]@{ n = [int]$Iterations }
    foreach ($p in @(50, 90, 95, 99)) {
        if ($readLatByPct[$p].Count -gt 0) { $rd["p$p"] = Get-ProbePercentile -Samples $readLatByPct[$p].ToArray() -Percentile 50 -Digits 2 }
    }
    $metrics['readLatencyMs'] = $rd
} elseif ($readAvg.Count -gt 0) {
    $metrics['readLatencyMs'] = New-ProbeDistribution -Samples $readAvg.ToArray() -Digits 2
}

if ($writeLatByPct[50].Count -gt 0 -and $writeLatByPct[95].Count -gt 0) {
    $wd = [ordered]@{ n = [int]$Iterations }
    foreach ($p in @(50, 90, 95, 99)) {
        if ($writeLatByPct[$p].Count -gt 0) { $wd["p$p"] = Get-ProbePercentile -Samples $writeLatByPct[$p].ToArray() -Percentile 50 -Digits 2 }
    }
    $metrics['writeLatencyMs'] = $wd
} elseif ($writeAvg.Count -gt 0) {
    $metrics['writeLatencyMs'] = New-ProbeDistribution -Samples $writeAvg.ToArray() -Digits 2
}

if ($IncludeFslogixEvents) {
    $vhdxSamples = New-Object System.Collections.Generic.List[double]
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-FSLogix-Apps/Operational'; StartTime = (Get-Date).AddHours(-2) } -ErrorAction SilentlyContinue
    foreach ($ev in @($events)) {
        $msg = [string]$ev.Message
        if ($msg -match '(?i)attach.*?(?<ms>\d+)\s*ms') {
            $vhdxSamples.Add([double]$Matches['ms'])
        }
    }
    if ($vhdxSamples.Count -gt 0) {
        $metrics['vhdxAttachMs'] = New-ProbeDistribution -Samples $vhdxSamples.ToArray() -Digits 0
    }
}

$gate = if ($metrics.Contains('readLatencyMs') -and $metrics['readLatencyMs'].Contains('p95') -and $metrics['readLatencyMs']['p95'] -gt 5.0) { 'warn' } else { 'pass' }
$payload = [ordered]@{
    schema        = 'avd-benchmark-measured/v1'
    profileId     = 'storage-fslogix-io'
    measuredAt    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    diskSpdSha256 = $actualHash
    iterations    = [int]$Iterations
    gate          = $gate
    metrics       = $metrics
}

$outDir = Split-Path -Parent $OutputPath
if (-not [string]::IsNullOrWhiteSpace($outDir) -and -not (Test-Path -LiteralPath $outDir -PathType Container)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}
Set-Content -LiteralPath $OutputPath -Value ($payload | ConvertTo-Json -Depth 8) -Encoding ascii
Write-Output $OutputPath
