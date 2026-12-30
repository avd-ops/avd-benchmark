#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Issues a single-use, operator-bound avd-benchmark-approval/v1 record for a sandbox-queue-batch/v1 manifest.

.DESCRIPTION
Reads and validates a sandbox-queue-batch/v1 manifest against contracts/sandbox-queue-batch.schema.json,
recomputes batchHash and batchEstimateDigest via Get-RunnerQueueBatchDigests to detect tampering,
requires the exact upfront spend phrase formatted to two decimal places ("go batch <batchId> $<totalCeilingUsd>",
rejecting bare "go"), verifies optional ApprovedUsd matches totalCeilingUsd, enforces approval TTL
>= Ceiling(sum(orderedGroups[].plannedCeilingHours) + LaunchGraceHours), emits an append-only single-use
approval.json carrying manifestSchema "sandbox-queue-batch/v1", validates it against
contracts/approval.schema.json, and writes it atomically without BOM.
Always single-quote 'go batch <batchId> $<totalCeilingUsd>' in PowerShell so $<total> is not expanded
as a variable.

.PARAMETER ManifestFile
Path to a validated sandbox-queue-batch/v1 JSON manifest.

.PARAMETER GoBatchRef
Exact operator approval phrase matching 'go batch <batchId> $<totalCeilingUsd>' (single-quote in PowerShell). Bare 'go' is rejected.

.PARAMETER OperatorObjectId
Microsoft Entra object GUID of the approving operator.

.PARAMETER ApprovedUsd
Optional approved USD ceiling amount. Defaults to manifest totalCeilingUsd; if supplied, must exactly match totalCeilingUsd.

.PARAMETER LaunchGraceHours
Launch grace period in hours added to sum(plannedCeilingHours) for minimum TTL calculation (0..24, defaults to 2.0).

.PARAMETER ExpiresInHours
Validity window in hours for the single-use approval record (defaults to Ceiling(sum(plannedCeilingHours) + LaunchGraceHours)).

.PARAMETER ApprovalOutputPath
Target file path or directory for approval.json. Defaults to approval.json beside ManifestFile.

.PARAMETER NowUtc
Reference UTC timestamp for issuedAtUtc and expiresAtUtc calculation. Defaults to current UTC time.

.PARAMETER PassThru
Return the validated approval object to the pipeline.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$ManifestFile,

    [Parameter(Mandatory)]
    [ValidatePattern('\Ago batch b[0-9]{8}-[0-9]{6}-[0-9a-f]{4} \$[0-9]+\.[0-9]{2}\z')]
    [string]$GoBatchRef,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z')]
    [string]$OperatorObjectId,

    [Parameter()]
    [decimal]$ApprovedUsd = 0,

    [Parameter()]
    [ValidateRange(0.0, 24.0)]
    [double]$LaunchGraceHours = 2.0,

    [Parameter()]
    [ValidateRange(1, 720)]
    [int]$ExpiresInHours = 0,

    [Parameter()]
    [string]$ApprovalOutputPath = '',

    [Parameter()]
    [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow,

    [Parameter()]
    [switch]$PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot 'AvdBenchmarkRunner.psm1'
Import-Module -Name $modulePath -Force -ErrorAction Stop

function Write-AtomicUtf8NoBomLfFile {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$Content
    )
    $parent = Split-Path -Parent $FilePath
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
    $dirInfo = Get-Item -LiteralPath $parent -Force
    if ($dirInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to write inside reparse point directory: $parent"
    }
    if (Test-Path -LiteralPath $FilePath) {
        $existing = Get-Item -LiteralPath $FilePath -Force
        if ($existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Refusing to overwrite reparse point file: $FilePath"
        }
    }
    $tmpName = ".approval.$([System.Guid]::NewGuid().ToString('N')).tmp"
    $tmpPath = Join-Path $parent $tmpName
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $normalized = $Content.Replace("`r`n", "`n")
    try {
        [System.IO.File]::WriteAllText($tmpPath, $normalized, $utf8NoBom)
        [System.IO.File]::Move($tmpPath, $FilePath, $true)
    }
    finally {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
    }
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$manifestSchemaPath = Join-Path $repoRoot 'contracts\sandbox-queue-batch.schema.json'
$approvalSchemaPath = Join-Path $repoRoot 'contracts\approval.schema.json'
if (-not (Test-Path -LiteralPath $manifestSchemaPath -PathType Leaf)) {
    throw "Missing required schema contract: $manifestSchemaPath"
}
if (-not (Test-Path -LiteralPath $approvalSchemaPath -PathType Leaf)) {
    throw "Missing required schema contract: $approvalSchemaPath"
}

$manifestSchema = Read-RunnerJsonSafe -Path $manifestSchemaPath
$approvalSchema = Read-RunnerJsonSafe -Path $approvalSchemaPath

$manifest = Read-RunnerJsonSafe -Path $ManifestFile
[void](Test-RunnerJsonSchema -Data $manifest -Schema $manifestSchema -RootSchema $manifestSchema -ThrowOnError)

$orderedGroups = @($manifest['orderedGroups'])
if ($orderedGroups.Count -eq 0) {
    throw 'Cannot approve sandbox-queue-batch/v1 manifest with zero orderedGroups (fail-closed).'
}

$expectedCeiling = [Math]::Round([decimal]$manifest['totalCeilingUsd'], 2, [System.MidpointRounding]::AwayFromZero)
if ($expectedCeiling -le 0) {
    throw "Cannot approve sandbox-queue-batch/v1 manifest with totalCeilingUsd <= 0 (got $expectedCeiling)."
}

$recomputed = Get-RunnerQueueBatchDigests -QueueBatchObject $manifest
$storedEstimateDigest = [string]$manifest['batchEstimateDigest']
if ($storedEstimateDigest -cne [string]$recomputed.BatchEstimateDigest) {
    throw "Manifest batchEstimateDigest ($storedEstimateDigest) does not match recomputed digest ($($recomputed.BatchEstimateDigest))."
}
$storedBatchHash = [string]$manifest['batchHash']
if ($storedBatchHash -cne [string]$recomputed.BatchHash) {
    throw "Manifest batchHash ($storedBatchHash) does not match recomputed digest ($($recomputed.BatchHash))."
}

if ($PSBoundParameters.ContainsKey('ApprovedUsd')) {
    $approvedNorm = [Math]::Round($ApprovedUsd, 2, [System.MidpointRounding]::AwayFromZero)
    if ($approvedNorm -ne $expectedCeiling) {
        throw "ApprovedUsd ($approvedNorm) must exactly equal manifest totalCeilingUsd ($expectedCeiling)."
    }
}
$effectiveApprovedUsd = $expectedCeiling

$batchId = [string]$manifest['batchId']
$expectedCeilingStr = $expectedCeiling.ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture)
$expectedPhrase = "go batch $batchId `$$expectedCeilingStr"
if ($GoBatchRef -cne $expectedPhrase) {
    throw "GoBatchRef '$GoBatchRef' must exactly match '$expectedPhrase' (single-quote 'go batch ...' in PowerShell so `$total is not expanded)."
}

$sumPlannedHours = 0.0
foreach ($grp in $orderedGroups) {
    $sumPlannedHours += [double]$grp['plannedCeilingHours']
}
$requiredMinHours = [int][Math]::Ceiling($sumPlannedHours + $LaunchGraceHours)
if ($requiredMinHours -lt 1) {
    $requiredMinHours = 1
}

$effectiveExpiresHours = if ($PSBoundParameters.ContainsKey('ExpiresInHours')) {
    if ($ExpiresInHours -lt $requiredMinHours) {
        throw "ExpiresInHours ($ExpiresInHours) is below required minimum TTL ($requiredMinHours h = Ceiling($sumPlannedHours + $LaunchGraceHours))."
    }
    $ExpiresInHours
}
else {
    $requiredMinHours
}

$approval = New-RunnerApprovalRecord `
    -BatchConfig $manifest `
    -ManifestSchema 'sandbox-queue-batch/v1' `
    -OperatorObjectId $OperatorObjectId `
    -GoBatchRef $GoBatchRef `
    -ApprovedUsd $effectiveApprovedUsd `
    -ExpiresInHours $effectiveExpiresHours `
    -NowUtc $NowUtc.ToUniversalTime()

[void](Test-RunnerJsonSchema -Data $approval -Schema $approvalSchema -RootSchema $approvalSchema -ThrowOnError)

$resolvedOut = $null
if (-not [string]::IsNullOrWhiteSpace($ApprovalOutputPath)) {
    if ($ApprovalOutputPath.EndsWith('.json', [System.StringComparison]::OrdinalIgnoreCase)) {
        $resolvedOut = $ApprovalOutputPath
    }
    else {
        $resolvedOut = Join-Path $ApprovalOutputPath 'approval.json'
    }
}
else {
    $manifestDir = Split-Path -Parent (Resolve-Path -LiteralPath $ManifestFile).Path
    $resolvedOut = Join-Path $manifestDir 'approval.json'
}

$canonical = ConvertTo-RunnerCanonicalJson -InputObject $approval
Write-AtomicUtf8NoBomLfFile -FilePath $resolvedOut -Content ($canonical + "`n")
Write-Verbose "Issued approval.json for $batchId (single-quote in PowerShell: '$expectedPhrase')."

if ($PassThru) {
    return $approval
}
