#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Clears an open hold-<item>.json record only after verifying a newer Local canary or probe pass.

.DESCRIPTION
Enforces the P6/P7 failure-hold recovery invariant: an open hold-<item>.json written after a failed
or interrupted DetachedAci run may be cleared ONLY when an operator-recorded Local attended record
(avd-attended-record/v1) exists that:
  - has executionMode == 'local'
  - has completedAtUtc strictly newer than hold.failedAtUtc
  - matches the exact pinned codeHashes (sourceRepo, sourceSha, runnerScriptSha256, entrypointSha256)
    in both the batch group and the hold record
  - passed (outcome == 'passed' and exitCode == 0), OR when -AllowProbePass is supplied, carries
    probeType == 'G2' and probePassed == true.

If ArchiveDirectory is supplied, moves HoldFile there atomically; otherwise deletes HoldFile.
Fails closed leaving HoldFile intact if any check fails.

.PARAMETER HoldFile
Path to the open hold-<item>.json file to clear.

.PARAMETER AttendedRecordFile
Path to the operator-recorded Local avd-attended-record/v1 JSON file proving recovery.

.PARAMETER BatchFile
Path to the benchmark-batch/v1 JSON manifest.

.PARAMETER GroupId
Group identifier inside BatchFile associated with HoldFile.

.PARAMETER AllowProbePass
Allows clearing a hold using a fault-injection probe pass manifest (probeType == 'G2' and probePassed == true).

.PARAMETER ArchiveDirectory
Optional directory to archive the cleared hold file instead of deleting it.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$HoldFile,

    [Parameter(Mandatory)]
    [string]$AttendedRecordFile,

    [Parameter(Mandatory)]
    [string]$BatchFile,

    [Parameter(Mandatory)]
    [string]$GroupId,

    [Parameter()]
    [switch]$AllowProbePass,

    [Parameter()]
    [string]$ArchiveDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot 'AvdBenchmarkRunner.psm1'
Import-Module -Name $modulePath -Force -ErrorAction Stop

function Get-MapValue {
    param(
        [AllowNull()]$Object,
        [Parameter(Mandatory)][string]$Key,
        [AllowNull()]$Default = $null
    )
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Key)) { return $Object[$Key] }
        return $Default
    }
    $prop = $Object.PSObject.Properties[$Key]
    if ($null -ne $prop) { return $prop.Value }
    return $Default
}

$contractRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$batchSchemaPath = Join-Path $contractRoot 'contracts\benchmark-batch.schema.json'
if (-not (Test-Path -LiteralPath $batchSchemaPath -PathType Leaf)) {
    throw "Missing required contract schema: $batchSchemaPath"
}
$batchSchema = Read-RunnerJsonSafe -Path $batchSchemaPath
$batch = Read-RunnerJsonSafe -Path $BatchFile
[void](Test-RunnerJsonSchema -Data $batch -Schema $batchSchema -RootSchema $batchSchema -ThrowOnError)

$group = @($batch['groups'] | Where-Object { [string](Get-MapValue $_ 'groupId' '') -eq $GroupId }) | Select-Object -First 1
if ($null -eq $group) {
    throw "Group '$GroupId' not found in batch '$($batch['batchId'])'."
}

$hold = Read-RunnerJsonSafe -Path $HoldFile
if ([string](Get-MapValue $hold 'schema' '') -ne 'avd-detached-hold/v1') {
    throw "Invalid hold file schema in '$HoldFile'."
}
$holdGroupId = [string](Get-MapValue $hold 'groupId' '')
if (-not [string]::IsNullOrWhiteSpace($holdGroupId) -and $holdGroupId -ne $GroupId) {
    throw "Hold file groupId '$holdGroupId' does not match requested GroupId '$GroupId'."
}
$holdFailedAt = [DateTimeOffset]::Parse([string]$hold['failedAtUtc'], [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal)

$normAttendedPath = $AttendedRecordFile.Replace('\', '/')
if ($normAttendedPath -match '(?i)records[-/]detached') {
    throw 'AttendedRecordFile cannot originate from records-detached.'
}

$record = Read-RunnerJsonSafe -Path $AttendedRecordFile
if ([string](Get-MapValue $record 'schema' '') -ne 'avd-attended-record/v1') {
    throw "Invalid attended record schema in '$AttendedRecordFile'."
}
if ([string](Get-MapValue $record 'executionMode' '') -ne 'local') {
    throw "Hold clearance requires executionMode == 'local', got '$(Get-MapValue $record 'executionMode' '')'."
}

$recordCompletedAt = [DateTimeOffset]::Parse([string]$record['completedAtUtc'], [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
if ($recordCompletedAt -le $holdFailedAt) {
    throw "Attended record completedAtUtc ($($recordCompletedAt.ToString('o'))) must be strictly newer than hold failedAtUtc ($($holdFailedAt.ToString('o')))."
}

$recHashes = Get-MapValue $record 'codeHashes'
$grpHashes = Get-MapValue $group 'codeHashes'
$holdHashes = Get-MapValue $hold 'codeHashes'

foreach ($hk in @('sourceRepo', 'sourceSha', 'runnerScriptSha256', 'entrypointSha256')) {
    $rv = [string](Get-MapValue $recHashes $hk '')
    $gv = [string](Get-MapValue $grpHashes $hk '')
    $hv = [string](Get-MapValue $holdHashes $hk '')
    if ([string]::IsNullOrWhiteSpace($rv) -or $rv -ne $gv -or ($hv -and $rv -ne $hv)) {
        throw "Code hash mismatch on '$hk': attended='$rv', group='$gv', hold='$hv'."
    }
}
if ([string](Get-MapValue $record 'sourceSha' '') -ne [string](Get-MapValue $grpHashes 'sourceSha' '')) {
    throw 'Attended record top-level sourceSha does not match pinned group codeHashes.sourceSha.'
}

$isCleared = $false
if ($AllowProbePass) {
    $pType = [string](Get-MapValue $record 'probeType' '')
    $pPassed = [bool](Get-MapValue $record 'probePassed' $false)
    if ($pType -eq 'G2' -and $pPassed) {
        $isCleared = $true
    }
    elseif ([string](Get-MapValue $record 'outcome' '') -eq 'passed' -and [int](Get-MapValue $record 'exitCode' -1) -eq 0) {
        $isCleared = $true
    }
}
else {
    if ([string](Get-MapValue $record 'outcome' '') -eq 'passed' -and [int](Get-MapValue $record 'exitCode' -1) -eq 0) {
        $isCleared = $true
    }
}

if (-not $isCleared) {
    throw 'Attended record did not pass verification criteria for hold clearance.'
}

if (-not [string]::IsNullOrWhiteSpace($ArchiveDirectory)) {
    if (-not (Test-Path -LiteralPath $ArchiveDirectory)) {
        [void](New-Item -ItemType Directory -Path $ArchiveDirectory -Force)
    }
    $destName = "$(Split-Path -Leaf $HoldFile).cleared.$([System.Guid]::NewGuid().ToString('N').Substring(0,8))"
    $destPath = Join-Path $ArchiveDirectory $destName
    Move-Item -LiteralPath $HoldFile -Destination $destPath -Force
}
else {
    Remove-Item -LiteralPath $HoldFile -Force
}

exit 0
