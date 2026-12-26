#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Issues a single-use, operator-bound avd-benchmark-approval/v1 record after validating batch digests and phrase.

.DESCRIPTION
Reads and validates a benchmark-batch/v1 file, recomputes batchHash and batchEstimateDigest via
AvdBenchmarkRunner.psm1 to detect tampering, verifies the explicit operator spend phrase
("go batch <id> $<amount>", rejecting bare "go"), confirms ApprovedUsd covers writtenCostEstimate.totalCeilingUsd,
generates an append-only single-use approval.json via New-RunnerApprovalRecord, validates it against
contracts/approval.schema.json, and writes it atomically without BOM.

.PARAMETER BatchFile
Path to a validated benchmark-batch/v1 JSON manifest.

.PARAMETER GoBatchRef
Explicit operator approval phrase matching 'go batch <batchId> $<amount>'. Bare 'go' is rejected.

.PARAMETER OperatorObjectId
Microsoft Entra object GUID of the approving operator.

.PARAMETER ApprovedUsd
Approved USD ceiling amount (must be >= batch writtenCostEstimate.totalCeilingUsd).

.PARAMETER ExpiresInHours
Validity window in hours for the single-use approval record (1..168). Defaults to 24.

.PARAMETER ApprovalOutputPath
Target file path or directory for approval.json. Defaults to approval.json beside BatchFile.

.PARAMETER PassThru
Return the validated approval object to the pipeline.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$BatchFile,

    [Parameter(Mandatory)]
    [ValidatePattern('\Ago batch [A-Za-z0-9._-]+ \$[0-9]+(?:\.[0-9]{1,2})?\z')]
    [string]$GoBatchRef,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z')]
    [string]$OperatorObjectId,

    [Parameter(Mandatory)]
    [decimal]$ApprovedUsd,

    [Parameter()]
    [ValidateRange(1, 168)]
    [int]$ExpiresInHours = 24,

    [Parameter()]
    [string]$ApprovalOutputPath,

    [Parameter()]
    [switch]$PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot 'AvdBenchmarkRunner.psm1'
Import-Module -Name $modulePath -Force -ErrorAction Stop

function Write-AtomicUtf8NoBomFile {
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
$batchSchemaPath = Join-Path $repoRoot 'contracts\benchmark-batch.schema.json'
$approvalSchemaPath = Join-Path $repoRoot 'contracts\approval.schema.json'
if (-not (Test-Path -LiteralPath $batchSchemaPath -PathType Leaf)) {
    throw "Missing required schema contract: $batchSchemaPath"
}
if (-not (Test-Path -LiteralPath $approvalSchemaPath -PathType Leaf)) {
    throw "Missing required schema contract: $approvalSchemaPath"
}

$batchSchema = Read-RunnerJsonSafe -Path $batchSchemaPath
$approvalSchema = Read-RunnerJsonSafe -Path $approvalSchemaPath

$batch = Read-RunnerJsonSafe -Path $BatchFile
[void](Test-RunnerJsonSchema -Data $batch -Schema $batchSchema -RootSchema $batchSchema -ThrowOnError)

$recomputed = Get-RunnerBatchDigests -BatchObject $batch
$storedEstimateDigest = [string]$batch['batchEstimateDigest']
if ($storedEstimateDigest -ne [string]$recomputed.BatchEstimateDigest) {
    throw "Batch file batchEstimateDigest ($storedEstimateDigest) does not match recomputed digest ($($recomputed.BatchEstimateDigest))."
}
if ($batch.Contains('batchHash')) {
    $storedBatchHash = [string]$batch['batchHash']
    if ($storedBatchHash -ne [string]$recomputed.BatchHash) {
        throw "Batch file batchHash ($storedBatchHash) does not match recomputed digest ($($recomputed.BatchHash))."
    }
}

if ($GoBatchRef -notmatch '\Ago batch ([A-Za-z0-9._-]+) \$([0-9]+(?:\.[0-9]{1,2})?)\z') {
    throw "Invalid GoBatchRef '$GoBatchRef'. Expected exact format 'go batch <batchId> `$<amount>'; bare 'go' is rejected."
}
$refBatchId = $Matches[1]
$refAmount = [decimal]::Parse($Matches[2], [System.Globalization.CultureInfo]::InvariantCulture)
$batchId = [string]$batch['batchId']
if ($refBatchId -ne $batchId) {
    throw "GoBatchRef batch id '$refBatchId' does not match manifest batchId '$batchId'."
}

$totalCeilingUsd = [Math]::Round([decimal]$batch['writtenCostEstimate']['totalCeilingUsd'], 2, [System.MidpointRounding]::AwayFromZero)
$approvedUsdNormalized = [Math]::Round([decimal]$ApprovedUsd, 2, [System.MidpointRounding]::AwayFromZero)
$refAmountNormalized = [Math]::Round($refAmount, 2, [System.MidpointRounding]::AwayFromZero)
if ($approvedUsdNormalized -lt $totalCeilingUsd) {
    throw "ApprovedUsd ($approvedUsdNormalized) is less than batch writtenCostEstimate.totalCeilingUsd ($totalCeilingUsd)."
}
if ($refAmountNormalized -lt $totalCeilingUsd) {
    throw "GoBatchRef amount ($refAmountNormalized) is less than batch writtenCostEstimate.totalCeilingUsd ($totalCeilingUsd)."
}

$approval = New-RunnerApprovalRecord `
    -BatchConfig $batch `
    -OperatorObjectId $OperatorObjectId `
    -GoBatchRef $GoBatchRef `
    -ApprovedUsd $approvedUsdNormalized `
    -ExpiresInHours $ExpiresInHours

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
    $batchDir = Split-Path -Parent (Resolve-Path -LiteralPath $BatchFile).Path
    $resolvedOut = Join-Path $batchDir 'approval.json'
}

$canonical = ConvertTo-RunnerCanonicalJson -InputObject $approval
Write-AtomicUtf8NoBomFile -FilePath $resolvedOut -Content ($canonical + "`n")

if ($PassThru) {
    return $approval
}
