#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Executes an approved sandbox-queue-batch/v1 manifest sequentially with per-group isolation, checkpointed resume, and consolidated closeout.

.DESCRIPTION
Validates a sandbox-queue-batch/v1 manifest and its read-only single-use approval.json (never mutating
ApprovalFile), enforces explicit -GuardBackend ('avdbm' or 'avdlz') matching manifest.guardBackend,
refuses local manifests on CI (GITHUB_ACTIONS or ci-unattended), verifies immutable RunnerCommit,
AllowedRepoOwners, ExpectedTargetSandbox, and owner/repo#N PR status, fails closed on missing mandatory
DI safety handlers unless -UseLiveAzureHandlers is set, transitions approval into an immutable single-use
avd-batch-claim/v1 record (or binds to batchClaim on -Resume after checking Test-GuardBackendReaperMutex
and results-<groupId>.json integrity), holds a cross-process targetSandbox lease lock in try/finally,
executes inter-group safety gates (dual-backend zero open runs, bounded Resource Graph retry + ARM fallback,
Entra and soft-deleted Key Vault/HSM residue checks, P9/Automation/Log Analytics/Cost Management budget
checks, and auth refresh), arms/disarms Layer 3 reapers per group, enforces exit codes 0 / 3 (transitive
and unlinked shared-deploymentKey skip) / 4 (pre-claim cap or TTL abort) / 2 (halted-dirty hard-stop),
and emits schema-validated closeout-manifest/v1 plus batch-summary.json and batch-summary.md.

.PARAMETER ManifestFile
Path to the validated sandbox-queue-batch/v1 JSON manifest.

.PARAMETER ApprovalFile
Path to the read-only avd-benchmark-approval/v1 JSON file. Never written or modified by the runner.

.PARAMETER GuardBackend
Explicit guard and run-store backend ('avdbm' or 'avdlz'). Must match manifest.guardBackend.

.PARAMETER ExecutionSurface
Target execution surface ('local' or 'ci-unattended'). Must match manifest.executionSurface. Defaults to 'local'.

.PARAMETER ExecutionMode
Control-plane execution mode ('local' or 'detached-aci'). Defaults to 'detached-aci' on ci-unattended, else 'local'.

.PARAMETER ChainedSubscriptionScope
Switch indicating subscription-scoped chained FederalAVD lifecycle delegation is active.

.PARAMETER RunnerCommit
Optional pinned 40-character commit SHA asserted against manifest.runnerCommit.

.PARAMETER ExpectedTargetSandbox
Optional target sandbox identifier asserted against manifest.targetSandbox.

.PARAMETER AllowedRepoOwners
Optional repository owner allowlist asserted against manifest.allowedRepoOwners and referenced repositories/PRs.

.PARAMETER Resume
Switch resuming an interrupted batch using an existing immutable batch-claim.json and verified results-<groupId>.json checkpoints.

.PARAMETER BatchClaimFile
Optional path to the single-use batch-claim.json file. Defaults to <OutputPath>\batch-claim.json.

.PARAMETER OutputPath
Output directory for batch-claim.json, results-<groupId>.json checkpoints, closeout-manifest.json, and batch summaries.

.PARAMETER LaunchGraceHours
Launch grace period in hours recorded on newly created batch-claim.json records (0..24, defaults to 2.0).

.PARAMETER ResourceGraphRetryCount
Maximum bounded Resource Graph settle wait attempts per inter-group check (1..30, defaults to 3).

.PARAMETER ResourceGraphRetryDelaySeconds
Delay in seconds between Resource Graph retry attempts (0..300, defaults to 10).

.PARAMETER SettledMonthToDateUsd
Optional override for settled month-to-date USD spend. Defaults to manifest.caps.settledMonthToDateUsd.

.PARAMETER UnbilledLast72hUsd
Optional override for unbilled last-72h USD reservations. Defaults to manifest.caps.unbilledLast72hUsd.

.PARAMETER ParityState
Optional dictionary of section 3.3 security parity booleans required when avdlz runs on restricted surfaces.

.PARAMETER ClaimHandler
Optional scriptblock performing atomic conditional claim creation at initial launch.

.PARAMETER SandboxLockAcquirer
Optional scriptblock acquiring a cross-process lease lock on targetSandbox.

.PARAMETER SandboxLockReleaser
Optional scriptblock releasing the cross-process targetSandbox lease lock in finally.

.PARAMETER GroupExecutor
Mandatory scriptblock (unless -UseLiveAzureHandlers) executing a single queued group and returning outcome/teardown metadata.

.PARAMETER AvdbmOpenRunsChecker
Mandatory scriptblock (unless -UseLiveAzureHandlers) proving zero open runs on the avdbm backend.

.PARAMETER AvdlzOpenRunsChecker
Mandatory scriptblock (unless -UseLiveAzureHandlers) proving zero open runs on the avdlz backend.

.PARAMETER ResourceGraphChecker
Mandatory scriptblock (unless -UseLiveAzureHandlers) checking Resource Graph inventory between groups.

.PARAMETER ArmFallbackChecker
Mandatory scriptblock (unless -UseLiveAzureHandlers) checking authoritative ARM resource inventory between groups.

.PARAMETER EntraResidueChecker
Mandatory scriptblock (unless -UseLiveAzureHandlers) checking for Entra avd-bm-test-* and device residue.

.PARAMETER SoftDeleteSlotChecker
Mandatory scriptblock (unless -UseLiveAzureHandlers) checking soft-deleted Key Vault and Managed HSM slot availability.

.PARAMETER QuotaAndBudgetChecker
Mandatory scriptblock (unless -UseLiveAzureHandlers) checking P9 SKU, Automation 500 min/mo, LA 0.05 GB/day DailyCap, and Cost Management throttling.

.PARAMETER AuthRefresher
Mandatory scriptblock (unless -UseLiveAzureHandlers) refreshing Azure/OIDC authentication before each group.

.PARAMETER ReaperArmer
Mandatory scriptblock (unless -UseLiveAzureHandlers) arming the Layer 3 deadline reaper before each group.

.PARAMETER ReaperDisarmer
Mandatory scriptblock (unless -UseLiveAzureHandlers) disarming the Layer 3 deadline reaper after each group.

.PARAMETER ReaperStateReader
Mandatory scriptblock (unless -UseLiveAzureHandlers) reading Layer 3 reaper mutex state on -Resume.

.PARAMETER PrStatusChecker
Scriptblock resolving owner/repo#N PR merge status (mandatory when any orderedGroup declares dependsOnPrs).

.PARAMETER SleepFn
Optional scriptblock overriding Start-Sleep during Resource Graph and throttling backoff waits.

.PARAMETER UseLiveAzureHandlers
Enable live Az.* Azure handler defaults from AvdBenchmarkAzureHandlers.psm1 instead of requiring all DI scriptblocks.

.PARAMETER NowUtc
Reference UTC timestamp used for approval, claim TTL, and closeout timestamps. Defaults to current UTC time.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$ManifestFile,

    [Parameter(Mandatory)]
    [string]$ApprovalFile,

    [Parameter()]
    [AllowEmptyString()]
    [string]$GuardBackend = '',

    [Parameter()]
    [ValidateSet('local', 'ci-unattended')]
    [string]$ExecutionSurface = 'local',

    [Parameter()]
    [ValidateSet('', 'local', 'detached-aci')]
    [string]$ExecutionMode = '',

    [Parameter()]
    [switch]$ChainedSubscriptionScope,

    [Parameter()]
    [string]$RunnerCommit = '',

    [Parameter()]
    [string]$ExpectedTargetSandbox = '',

    [Parameter()]
    [string[]]$AllowedRepoOwners = @(),

    [Parameter()]
    [switch]$Resume,

    [Parameter()]
    [string]$BatchClaimFile = '',

    [Parameter(Mandatory)]
    [string]$OutputPath,

    [Parameter()]
    [ValidateRange(0.0, 24.0)]
    [double]$LaunchGraceHours = 2.0,

    [Parameter()]
    [ValidateRange(1, 30)]
    [int]$ResourceGraphRetryCount = 3,

    [Parameter()]
    [ValidateRange(0, 300)]
    [int]$ResourceGraphRetryDelaySeconds = 10,

    [Parameter()]
    [ValidateRange(0, 100000)]
    [decimal]$SettledMonthToDateUsd = 0,

    [Parameter()]
    [ValidateRange(0, 100000)]
    [decimal]$UnbilledLast72hUsd = 0,

    [Parameter()]
    [System.Collections.IDictionary]$ParityState = $null,

    [Parameter()]
    [scriptblock]$ClaimHandler = $null,

    [Parameter()]
    [scriptblock]$SandboxLockAcquirer = $null,

    [Parameter()]
    [scriptblock]$SandboxLockReleaser = $null,

    [Parameter()]
    [scriptblock]$GroupExecutor = $null,

    [Parameter()]
    [scriptblock]$AvdbmOpenRunsChecker = $null,

    [Parameter()]
    [scriptblock]$AvdlzOpenRunsChecker = $null,

    [Parameter()]
    [scriptblock]$ResourceGraphChecker = $null,

    [Parameter()]
    [scriptblock]$ArmFallbackChecker = $null,

    [Parameter()]
    [scriptblock]$EntraResidueChecker = $null,

    [Parameter()]
    [scriptblock]$SoftDeleteSlotChecker = $null,

    [Parameter()]
    [scriptblock]$QuotaAndBudgetChecker = $null,

    [Parameter()]
    [scriptblock]$AuthRefresher = $null,

    [Parameter()]
    [scriptblock]$ReaperArmer = $null,

    [Parameter()]
    [scriptblock]$ReaperDisarmer = $null,

    [Parameter()]
    [scriptblock]$ReaperStateReader = $null,

    [Parameter()]
    [scriptblock]$PrStatusChecker = $null,

    [Parameter()]
    [scriptblock]$SleepFn = $null,

    [Parameter()]
    [switch]$UseLiveAzureHandlers,

    [Parameter()]
    [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$runnerModulePath = Join-Path $PSScriptRoot 'AvdBenchmarkRunner.psm1'
$adapterModulePath = Join-Path $PSScriptRoot 'GuardBackendAdapter.psm1'
Import-Module -Name $runnerModulePath -Force -ErrorAction Stop
Import-Module -Name $adapterModulePath -Force -ErrorAction Stop

function Get-MapVal {
    param(
        [AllowNull()]$Object,
        [Parameter(Mandatory)][string]$Key,
        [AllowNull()]$Default = $null
    )
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if (([System.Collections.IDictionary]$Object).Contains($Key)) { return $Object[$Key] }
        return $Default
    }
    $prop = $Object.PSObject.Properties[$Key]
    if ($null -ne $prop) { return $prop.Value }
    return $Default
}

function Test-MapHasKey {
    param(
        [AllowNull()]$Object,
        [Parameter(Mandatory)][string]$Key
    )
    if ($null -eq $Object) { return $false }
    if ($Object -is [System.Collections.IDictionary]) {
        return ([System.Collections.IDictionary]$Object).Contains($Key)
    }
    return ($null -ne $Object.PSObject.Properties[$Key])
}

function Write-AtomicUtf8NoBomLfFile {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$Content
    )
    $parent = Split-Path -Parent $FilePath
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
    $parentInfo = Get-Item -LiteralPath $parent -Force
    if ($parentInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to write inside reparse point directory: $parent"
    }
    if (Test-Path -LiteralPath $FilePath) {
        $existing = Get-Item -LiteralPath $FilePath -Force
        if ($existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Refusing to overwrite reparse point file: $FilePath"
        }
    }
    $tmpPath = Join-Path $parent ('.tmp-' + [guid]::NewGuid().ToString('N'))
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

function Invoke-WaitSeconds {
    param([int]$Seconds)
    if ($Seconds -le 0) { return }
    if ($null -ne $SleepFn) {
        $null = & $SleepFn $Seconds
    }
    else {
        Start-Sleep -Seconds $Seconds
    }
}

$AllowedRepoOwners = @(
    $AllowedRepoOwners |
        ForEach-Object { $_ -split ',' } |
        ForEach-Object { $_.Trim() } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        Select-Object -Unique
)

$effectiveExecutionMode = if (-not [string]::IsNullOrWhiteSpace($ExecutionMode)) {
    $ExecutionMode
}
elseif ($ExecutionSurface -ceq 'ci-unattended') {
    'detached-aci'
}
else {
    'local'
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$manifestSchemaPath = Join-Path $repoRoot 'contracts\sandbox-queue-batch.schema.json'
$approvalSchemaPath = Join-Path $repoRoot 'contracts\approval.schema.json'
$closeoutSchemaPath = Join-Path $repoRoot 'contracts\closeout-manifest.schema.json'
foreach ($sp in @($manifestSchemaPath, $approvalSchemaPath, $closeoutSchemaPath)) {
    if (-not (Test-Path -LiteralPath $sp -PathType Leaf)) {
        throw "Missing required schema contract: $sp"
    }
}
$manifestSchema = Read-RunnerJsonSafe -Path $manifestSchemaPath
$approvalSchema = Read-RunnerJsonSafe -Path $approvalSchemaPath
$closeoutSchema = Read-RunnerJsonSafe -Path $closeoutSchemaPath

$manifest = Read-RunnerJsonSafe -Path $ManifestFile
[void](Test-RunnerJsonSchema -Data $manifest -Schema $manifestSchema -RootSchema $manifestSchema -ThrowOnError)

$recomputed = Get-RunnerQueueBatchDigests -QueueBatchObject $manifest
if ([string]$manifest['batchEstimateDigest'] -cne [string]$recomputed.BatchEstimateDigest) {
    throw "Manifest batchEstimateDigest mismatch (expected $($recomputed.BatchEstimateDigest), got $($manifest['batchEstimateDigest']))."
}
if ([string]$manifest['batchHash'] -cne [string]$recomputed.BatchHash) {
    throw "Manifest batchHash mismatch (expected $($recomputed.BatchHash), got $($manifest['batchHash']))."
}

# Explicit -GuardBackend matching manifest.guardBackend (zero silent downgrade)
[void](Assert-GuardBackendSelection `
    -GuardBackend $GuardBackend `
    -ManifestGuardBackend ([string]$manifest['guardBackend']) `
    -ExecutionSurface $ExecutionSurface `
    -ExecutionMode $effectiveExecutionMode `
    -ChainedSubscriptionScope:$ChainedSubscriptionScope `
    -ParityState $ParityState)

$manifestSurface = [string]$manifest['executionSurface']
$isCiEnv = ($env:GITHUB_ACTIONS -eq 'true')
if ($isCiEnv -and ($manifestSurface -ceq 'local' -or $ExecutionSurface -ceq 'local')) {
    throw "Refusing local manifest or local ExecutionSurface inside GitHub Actions CI (fail-closed)."
}
if ($ExecutionSurface -cne $manifestSurface) {
    throw "ExecutionSurface '$ExecutionSurface' mismatches manifest.executionSurface '$manifestSurface'."
}
if ($ExecutionSurface -ceq 'ci-unattended' -and $effectiveExecutionMode -cne 'detached-aci') {
    throw "ci-unattended requires ExecutionMode 'detached-aci' (got '$effectiveExecutionMode')."
}

if (-not [string]::IsNullOrWhiteSpace($RunnerCommit) -and ($RunnerCommit -cne [string]$manifest['runnerCommit'])) {
    throw "RunnerCommit '$RunnerCommit' mismatches manifest.runnerCommit '$($manifest['runnerCommit'])'."
}
$targetSandbox = [string]$manifest['targetSandbox']
if (-not [string]::IsNullOrWhiteSpace($ExpectedTargetSandbox) -and ($ExpectedTargetSandbox -cne $targetSandbox)) {
    throw "ExpectedTargetSandbox '$ExpectedTargetSandbox' mismatches manifest.targetSandbox '$targetSandbox'."
}

$manifestAllowedOwners = @(Get-MapVal $manifest 'allowedRepoOwners' @())
$effectiveOwnerSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
if ($AllowedRepoOwners.Count -gt 0) {
    foreach ($o in $AllowedRepoOwners) { [void]$effectiveOwnerSet.Add($o) }
    foreach ($mo in $manifestAllowedOwners) {
        if (-not $effectiveOwnerSet.Contains([string]$mo)) {
            throw "Manifest allowedRepoOwners entry '$mo' is not permitted by -AllowedRepoOwners."
        }
    }
}
else {
    foreach ($mo in $manifestAllowedOwners) { [void]$effectiveOwnerSet.Add([string]$mo) }
}

$orderedGroups = @($manifest['orderedGroups'])
$hasAnyPrDeps = $false
foreach ($og in $orderedGroups) {
    $prs = @(Get-MapVal $og 'dependsOnPrs' @())
    if ($prs.Count -gt 0) {
        $hasAnyPrDeps = $true
    }
    if ($ExecutionSurface -ceq 'ci-unattended') {
        if (-not [bool]$og['unattended'] -or [string]$og['sequentialMode'] -cne 'auto' -or [string]$og['pricingSource'] -ceq 'manual') {
            throw "Group '$($og['groupId'])' violates ci-unattended eligibility invariants."
        }
    }
    if ($effectiveOwnerSet.Count -gt 0 -or $ExecutionSurface -ceq 'ci-unattended' -or $prs.Count -gt 0) {
        foreach ($it in @($og['items'])) {
            $sOwner = ([string]$it['source']['repo'] -split '/')[0]
            $cOwner = ([string]$it['codeHashes']['sourceRepo'] -split '/')[0]
            if ($effectiveOwnerSet.Count -gt 0) {
                if (-not $effectiveOwnerSet.Contains($sOwner) -or -not $effectiveOwnerSet.Contains($cOwner)) {
                    throw "Group '$($og['groupId'])' item $($it['number']) repo owner is outside AllowedRepoOwners."
                }
            }
        }
        foreach ($prRef in $prs) {
            if ($prRef -cnotmatch '\A([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)#([1-9][0-9]{0,7})\z') {
                throw "Invalid dependsOnPrs entry '$prRef' in group '$($og['groupId'])'."
            }
            $prOwner = $Matches[1]
            if ($effectiveOwnerSet.Count -eq 0 -or -not $effectiveOwnerSet.Contains($prOwner)) {
                throw "Group '$($og['groupId'])' PR dependency '$prRef' owner '$prOwner' is outside AllowedRepoOwners."
            }
        }
    }
}

# Fail closed on missing mandatory DI handlers when -UseLiveAzureHandlers is omitted
if (-not $UseLiveAzureHandlers) {
    $mandatoryHandlers = [ordered]@{
        GroupExecutor         = $GroupExecutor
        AvdbmOpenRunsChecker  = $AvdbmOpenRunsChecker
        AvdlzOpenRunsChecker  = $AvdlzOpenRunsChecker
        ResourceGraphChecker  = $ResourceGraphChecker
        ArmFallbackChecker    = $ArmFallbackChecker
        EntraResidueChecker   = $EntraResidueChecker
        SoftDeleteSlotChecker = $SoftDeleteSlotChecker
        QuotaAndBudgetChecker = $QuotaAndBudgetChecker
        AuthRefresher         = $AuthRefresher
        ReaperArmer           = $ReaperArmer
        ReaperDisarmer        = $ReaperDisarmer
        ReaperStateReader     = $ReaperStateReader
    }
    foreach ($hKey in $mandatoryHandlers.Keys) {
        if ($null -eq $mandatoryHandlers[$hKey]) {
            throw "Mandatory safety handler '-$hKey' is required when -UseLiveAzureHandlers is omitted (fail-closed)."
        }
    }
    if ($hasAnyPrDeps -and $null -eq $PrStatusChecker) {
        throw "Mandatory handler '-PrStatusChecker' is required when orderedGroups declare dependsOnPrs (fail-closed)."
    }
}
else {
    if ($hasAnyPrDeps -and $null -eq $PrStatusChecker) {
        throw "Mandatory handler '-PrStatusChecker' is required when orderedGroups declare dependsOnPrs (fail-closed)."
    }
    $handlersModulePath = Join-Path $PSScriptRoot 'AvdBenchmarkAzureHandlers.psm1'
    if (-not (Test-Path -LiteralPath $handlersModulePath -PathType Leaf)) {
        throw "UseLiveAzureHandlers requires missing module: $handlersModulePath"
    }
    Import-Module -Name $handlersModulePath -Force -ErrorAction Stop
    $liveAzCtx = Assert-AvdAzureLiveContext `
        -ExpectedTenantId ([string]$manifest['tenantId']) `
        -ExpectedSubscriptionId ([string]$manifest['targetSubscriptionId']) `
        -CloudProfile ([string]$manifest['cloudProfile']) `
        -RepoRoot $repoRoot

    if ($null -eq $GroupExecutor) {
        throw "GroupExecutor is required even with -UseLiveAzureHandlers (fail-closed)."
    }
    if ($null -eq $ResourceGraphChecker) {
        $subId = [string]$manifest['targetSubscriptionId']
        $bIdLocal = [string]$manifest['batchId']
        $preBase = Invoke-AvdAzureResourceGraphDiff -Phase 'PreRun' -SubscriptionIds @($subId) -BatchId $bIdLocal -Context $liveAzCtx
        $ResourceGraphChecker = {
            param($ctxArg)
            return Invoke-AvdAzureResourceGraphDiff -Phase 'PostRun' -SubscriptionIds @($subId) -BatchId $bIdLocal -BaselineSnapshot $preBase -Context $liveAzCtx
        }
    }
    if ($null -eq $ArmFallbackChecker) {
        $ArmFallbackChecker = {
            param($ctxArg)
            $rgs = @(Get-AzResourceGroup -ErrorAction Stop | Where-Object { $_.ResourceGroupName -like "avd-bm-batch-$($ctxArg['batchId'])*" })
            return @{ leftovers = @($rgs | ForEach-Object { $_.ResourceId }) }
        }
    }
    if ($null -eq $AuthRefresher) {
        $AuthRefresher = {
            param($ctxArg)
            $c = Assert-AvdAzureLiveContext -ExpectedTenantId ([string]$manifest['tenantId']) -ExpectedSubscriptionId ([string]$manifest['targetSubscriptionId']) -CloudProfile ([string]$manifest['cloudProfile']) -RepoRoot $repoRoot
            return ($null -ne $c)
        }
    }
    if ($null -eq $AvdbmOpenRunsChecker -or $null -eq $AvdlzOpenRunsChecker -or
        $null -eq $EntraResidueChecker -or $null -eq $SoftDeleteSlotChecker -or
        $null -eq $QuotaAndBudgetChecker -or $null -eq $ReaperStateReader) {
        throw 'Live defaults for AvdbmOpenRunsChecker, AvdlzOpenRunsChecker, EntraResidueChecker, SoftDeleteSlotChecker, QuotaAndBudgetChecker, and ReaperStateReader must be supplied when not running full guard store.'
    }
}

# Re-verify owner/repo#N PR dependencies before claiming
if ($hasAnyPrDeps) {
    $checkedPrs = @{}
    foreach ($og in $orderedGroups) {
        foreach ($prRef in @(Get-MapVal $og 'dependsOnPrs' @())) {
            if ($checkedPrs.ContainsKey($prRef)) { continue }
            $null = $prRef -cmatch '\A([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)#([1-9][0-9]{0,7})\z'
            $prArg = [psobject]::new($prRef)
            $prArg | Add-Member -NotePropertyName 'pr' -NotePropertyValue $prRef -Force
            $prArg | Add-Member -NotePropertyName 'owner' -NotePropertyValue $Matches[1] -Force
            $prArg | Add-Member -NotePropertyName 'repo' -NotePropertyValue $Matches[2] -Force
            $prArg | Add-Member -NotePropertyName 'number' -NotePropertyValue ([int]$Matches[3]) -Force
            $prRes = & $PrStatusChecker $prArg
            $merged = $false
            if ($prRes -is [bool]) {
                $merged = [bool]$prRes
            }
            elseif ($null -ne $prRes) {
                $mVal = Get-MapVal $prRes 'merged' $null
                if ($null -ne $mVal) { $merged = [bool]$mVal }
                else { $merged = ([string](Get-MapVal $prRes 'state' '') -ieq 'merged') }
            }
            if (-not $merged) {
                throw "PR dependency '$prRef' is not merged at invoke time (fail-closed)."
            }
            $checkedPrs[$prRef] = $true
        }
    }
}

if (-not (Test-Path -LiteralPath $OutputPath)) {
    [void](New-Item -ItemType Directory -Path $OutputPath -Force)
}
$outputDirInfo = Get-Item -LiteralPath $OutputPath -Force
if ($outputDirInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    throw "Refusing OutputPath reparse point: '$OutputPath'."
}

$batchId = [string]$manifest['batchId']
$resolvedClaimPath = if (-not [string]::IsNullOrWhiteSpace($BatchClaimFile)) {
    $BatchClaimFile
}
else {
    Join-Path $OutputPath 'batch-claim.json'
}

# Read-only $ApprovalFile (never write or mutate)
$approval = Read-RunnerJsonSafe -Path $ApprovalFile
[void](Test-RunnerJsonSchema -Data $approval -Schema $approvalSchema -RootSchema $approvalSchema -ThrowOnError)

$nowUtcExplicit = $PSBoundParameters.ContainsKey('NowUtc')
$effectiveNowUtc = $NowUtc.ToUniversalTime()
$getNowUtc = {
    if ($nowUtcExplicit) { return $effectiveNowUtc }
    return [DateTimeOffset]::UtcNow
}

$caps = $manifest['caps']
$monthlyCapUsd = [decimal]$caps['monthlyCapUsd']
$settledUsd = if ($PSBoundParameters.ContainsKey('SettledMonthToDateUsd')) { $SettledMonthToDateUsd } else { [decimal]$caps['settledMonthToDateUsd'] }
$unbilledUsd = if ($PSBoundParameters.ContainsKey('UnbilledLast72hUsd')) { $UnbilledLast72hUsd } else { [decimal]$caps['unbilledLast72hUsd'] }
$inSessionExecutedGroupCeilingsIncludingExit3 = [decimal]0

$reaperArmedUntilUtc = $null
$leftoverResourceIds = [System.Collections.Generic.List[string]]::new()
$closeoutItemsByKey = @{}
$groupOutcomes = @{}
$groupRecords = [System.Collections.Generic.List[object]]::new()
$failedDeploymentKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$hasExit3 = $false

$sanitizeSpendRunId = {
    param([AllowEmptyString()][string]$RawId)
    if ([string]::IsNullOrWhiteSpace($RawId)) { return '' }
    if ($RawId -cmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z') {
        return $RawId
    }
    return ''
}

$sanitizeRecordRef = {
    param([AllowEmptyString()][string]$RawRef)
    if ([string]::IsNullOrWhiteSpace($RawRef)) { return '' }
    $cleanRef = Protect-RunnerRedactedText -Text $RawRef -RepoRoot $repoRoot
    $cleanRef = $cleanRef -replace '(?i)[A-Za-z][A-Za-z0-9+.-]*://', ''
    $cleanRef = $cleanRef -replace '(?i)(?:\?|&|%3f|%26|%2526).*$', ''
    $cleanRef = $cleanRef.Trim()
    if ($cleanRef.Length -gt 256) {
        $cleanRef = $cleanRef.Substring(0, 256)
    }
    if ($cleanRef -match '(?i)(?:(?:\?|&|%26)(?:sig|se|sv)(?:=|%3d)|://)') {
        return ''
    }
    return $cleanRef
}

$newCloseoutItem = {
    param(
        [int]$Number,
        [string]$GroupId,
        [string]$Outcome,
        [int]$ExitCode,
        [string]$SpendRunId,
        [string]$RecordRef,
        [double]$GroupActualHours,
        [double]$EstimatedAccruedUsd,
        [double]$ApprovedCeilingUsd,
        [bool]$TeardownVerified,
        [AllowNull()][string]$RedactedArtifactSha256,
        [string]$RawSummary
    )
    $safeLine = Format-RunnerCloseoutResultLine -Text $RawSummary -RepoRoot $repoRoot
    $safeSpendRunId = if ($Outcome -ceq 'passed') { $SpendRunId } else { & $sanitizeSpendRunId $SpendRunId }
    $safeRecordRef = & $sanitizeRecordRef $RecordRef
    $safeSha = if (-not [string]::IsNullOrWhiteSpace($RedactedArtifactSha256) -and $RedactedArtifactSha256 -cmatch '\A[0-9a-f]{64}\z') {
        $RedactedArtifactSha256
    }
    else {
        $null
    }
    $itemObj = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $itemObj['number'] = $Number
    $itemObj['groupId'] = $GroupId
    $itemObj['outcome'] = $Outcome
    $itemObj['exitCode'] = $ExitCode
    $itemObj['spendRunId'] = $safeSpendRunId
    $itemObj['recordRef'] = $safeRecordRef
    $itemObj['groupActualHours'] = [double][Math]::Round([Math]::Max(0.0, $GroupActualHours), 4)
    $itemObj['estimatedAccruedUsd'] = [double][Math]::Round([Math]::Max(0.0, $EstimatedAccruedUsd), 2, [System.MidpointRounding]::AwayFromZero)
    $itemObj['approvedCeilingUsd'] = [double][Math]::Round([Math]::Max(0.0, $ApprovedCeilingUsd), 2, [System.MidpointRounding]::AwayFromZero)
    $itemObj['teardownVerified'] = $TeardownVerified
    $itemObj['redactedArtifactSha256'] = $safeSha
    $itemObj['resultLine'] = $safeLine
    return $itemObj
}

$emitCloseoutAndSummary = {
    param(
        [Parameter(Mandatory)][string]$SummaryOutcome,
        [Parameter(Mandatory)][int]$FinalExitCode
    )

    # Fill any unpopulated items from orderedGroups in exact order (bijection guarantee)
    $orderedCloseoutItems = [System.Collections.Generic.List[object]]::new()
    $defaultUnrunOutcome = if ($FinalExitCode -eq 4) { 'skipped-cap' } else { 'not-run' }
    foreach ($og in $orderedGroups) {
        $gid = [string]$og['groupId']
        foreach ($it in @($og['items'])) {
            $num = [int]$it['number']
            $k = "$gid|$num"
            if ($closeoutItemsByKey.ContainsKey($k)) {
                $orderedCloseoutItems.Add($closeoutItemsByKey[$k])
            }
            else {
                $fallback = & $newCloseoutItem `
                    $num `
                    $gid `
                    $defaultUnrunOutcome `
                    $FinalExitCode `
                    '' `
                    '' `
                    0 `
                    0 `
                    ([double]$og['approvedCeilingUsd']) `
                    $false `
                    $null `
                    "$gid item $num $defaultUnrunOutcome"
                $orderedCloseoutItems.Add($fallback)
            }
        }
    }

    $completedTs = (& $getNowUtc).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $closeout = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $closeout['schema'] = 'closeout-manifest/v1'
    $closeout['batchId'] = $batchId
    $closeout['completedAtUtc'] = $completedTs
    $closeout['summaryOutcome'] = $SummaryOutcome
    $closeout['leftoverResourceIds'] = @($leftoverResourceIds.ToArray() | Select-Object -Unique)
    $closeout['reaperArmedUntilUtc'] = $reaperArmedUntilUtc
    $closeout['targetSandbox'] = $targetSandbox
    $closeout['guardBackend'] = $GuardBackend
    $closeout['exitCode'] = $FinalExitCode
    $closeout['items'] = @($orderedCloseoutItems.ToArray())

    [void](Test-RunnerJsonSchema -Data $closeout -Schema $closeoutSchema -RootSchema $closeoutSchema -ThrowOnError)

    $closeoutPath = Join-Path $OutputPath 'closeout-manifest.json'
    Write-AtomicUtf8NoBomLfFile -FilePath $closeoutPath -Content ((ConvertTo-RunnerCanonicalJson -InputObject $closeout) + "`n")

    $summaryObj = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $summaryObj['schema'] = 'avd-queue-batch-summary/v1'
    $summaryObj['batchId'] = $batchId
    $summaryObj['targetSandbox'] = $targetSandbox
    $summaryObj['executionSurface'] = $ExecutionSurface
    $summaryObj['guardBackend'] = $GuardBackend
    $summaryObj['summaryOutcome'] = $SummaryOutcome
    $summaryObj['exitCode'] = $FinalExitCode
    $summaryObj['completedAtUtc'] = $completedTs
    $summaryObj['totalCeilingUsd'] = [double]$manifest['totalCeilingUsd']
    $summaryObj['inSessionExecutedCeilingsUsd'] = [double][Math]::Round($inSessionExecutedGroupCeilingsIncludingExit3, 2, [System.MidpointRounding]::AwayFromZero)
    $summaryObj['groups'] = @($groupRecords.ToArray())
    $summaryJsonPath = Join-Path $OutputPath 'batch-summary.json'
    Write-AtomicUtf8NoBomLfFile -FilePath $summaryJsonPath -Content ((ConvertTo-RunnerCanonicalJson -InputObject $summaryObj) + "`n")

    $mdLines = [System.Collections.Generic.List[string]]::new()
    $mdLines.Add("# Batch Closeout $batchId")
    $mdLines.Add('')
    $mdLines.Add("- Outcome: ``$SummaryOutcome`` (exit ``$FinalExitCode``)")
    $mdLines.Add("- Target sandbox: ``$targetSandbox`` (backend: ``$GuardBackend``)")
    $mdLines.Add("- Completed at: ``$completedTs``")
    $mdLines.Add('')
    $mdLines.Add('| Group | Item | Outcome | Exit | SpendRunId | Result |')
    $mdLines.Add('| --- | ---: | --- | ---: | --- | --- |')
    foreach ($ci in $orderedCloseoutItems) {
        $mdLines.Add("| $($ci['groupId']) | $($ci['number']) | $($ci['outcome']) | $($ci['exitCode']) | $($ci['spendRunId']) | $($ci['resultLine']) |")
    }
    $mdLines.Add('')
    $summaryMdPath = Join-Path $OutputPath 'batch-summary.md'
    Write-AtomicUtf8NoBomLfFile -FilePath $summaryMdPath -Content (($mdLines -join "`n") + "`n")
}

$batchClaim = $null
if (-not $Resume) {
    [void](Test-RunnerApprovalRecord -Approval $approval -BatchConfig $manifest -NowUtc (& $getNowUtc))
    if ([string](Get-MapVal $approval 'manifestSchema' '') -cne 'sandbox-queue-batch/v1') {
        throw "Approval manifestSchema must be 'sandbox-queue-batch/v1'."
    }

    $batchClaim = New-RunnerQueueBatchClaim -Approval $approval -QueueBatchConfig $manifest -LaunchGraceHours $LaunchGraceHours -NowUtc (& $getNowUtc)
    if ($null -ne $ClaimHandler) {
        $claimRes = & $ClaimHandler $batchClaim
        $claimed = if ($claimRes -is [bool]) { [bool]$claimRes } elseif ($null -ne $claimRes) { [bool](Get-MapVal $claimRes 'claimed' $true) } else { $false }
        if (-not $claimed) {
            throw "Duplicate execution blocked: ClaimHandler rejected claim for batch '$batchId'."
        }
    }
    elseif ($UseLiveAzureHandlers) {
        $liveStorage = if (-not [string]::IsNullOrWhiteSpace($env:AVDBM_STORAGE_ACCOUNT)) { $env:AVDBM_STORAGE_ACCOUNT } else { 'stavdbmguard' }
        $claimed = Invoke-AvdAzureClaim `
            -StorageAccountName $liveStorage `
            -ContainerName 'records' `
            -BlobName "detached/$batchId/batch-claim.json" `
            -ClaimPayload $batchClaim `
            -CloudProfile ([string]$manifest['cloudProfile']) `
            -Context $liveAzCtx
        if (-not $claimed) {
            throw "Duplicate execution blocked: Azure conditional claim rejected for batch '$batchId'."
        }
    }

    # Exclusive CreateNew local batch-claim.json persistence
    $claimParent = Split-Path -Parent $resolvedClaimPath
    if (-not [string]::IsNullOrWhiteSpace($claimParent) -and -not (Test-Path -LiteralPath $claimParent)) {
        [void](New-Item -ItemType Directory -Path $claimParent -Force)
    }
    if (Test-Path -LiteralPath $resolvedClaimPath) {
        throw "Duplicate execution blocked: batch claim already exists at '$resolvedClaimPath'."
    }
    $claimBytes = [System.Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-RunnerCanonicalJson -InputObject $batchClaim) + "`n")
    try {
        $fsClaim = [System.IO.File]::Open($resolvedClaimPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $fsClaim.Write($claimBytes, 0, $claimBytes.Length)
        }
        finally {
            $fsClaim.Dispose()
        }
    }
    catch [System.IO.IOException] {
        throw "Duplicate execution blocked: batch claim already exists at '$resolvedClaimPath'."
    }
}
else {
    if (-not (Test-Path -LiteralPath $resolvedClaimPath -PathType Leaf)) {
        throw "Cannot -Resume: batch-claim.json not found at '$resolvedClaimPath'."
    }
    $batchClaim = Read-RunnerJsonSafe -Path $resolvedClaimPath
    try {
        [void](Test-RunnerQueueBatchClaim -BatchClaim $batchClaim -QueueBatchConfig $manifest -NowUtc (& $getNowUtc))
    }
    catch {
        if ($_.Exception.Message -match 'BATCH_CLAIM_EXPIRED') {
            & $emitCloseoutAndSummary 'partial-clean' 4
            Write-Error $_.Exception.Message -ErrorAction Continue
            exit 4
        }
        throw
    }

    if ([string]$approval['batchId'] -cne $batchId -or
        [string]$approval['batchHash'] -cne [string]$manifest['batchHash'] -or
        [string]$approval['nonce'] -cne [string]$batchClaim['nonce']) {
        throw "Resume mismatch: ApprovalFile does not match batchClaim nonce/batchHash for '$batchId'."
    }

    try {
        [void](Test-GuardBackendReaperMutex -GuardBackend $GuardBackend -BatchId $batchId -StateReader $ReaperStateReader)
    }
    catch {
        & $emitCloseoutAndSummary 'halted-dirty' 2
        Write-Error $_.Exception.Message -ErrorAction Continue
        exit 2
    }

    # Verify existing results-<groupId>.json checkpoints and carry forward cleanly closed groups
    foreach ($og in $orderedGroups) {
        $gid = [string]$og['groupId']
        $resFile = Join-Path $OutputPath "results-$gid.json"
        if (-not (Test-Path -LiteralPath $resFile -PathType Leaf)) {
            continue
        }
        $resObj = $null
        try {
            $resObj = Read-RunnerJsonSafe -Path $resFile
        }
        catch {
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Corrupt checkpoint '$resFile': $($_.Exception.Message)" -ErrorAction Continue
            exit 2
        }

        $resSchema = [string](Get-MapVal $resObj 'schema' '')
        $resBatchId = [string](Get-MapVal $resObj 'batchId' '')
        $resGroupId = [string](Get-MapVal $resObj 'groupId' '')
        $resBatchHash = [string](Get-MapVal $resObj 'batchHash' '')
        $resClaimNonce = [string](Get-MapVal $resObj 'claimNonce' '')
        $resOutcome = [string](Get-MapVal $resObj 'groupOutcome' '')
        $resTeardown = [bool](Get-MapVal $resObj 'teardownVerified' $false)
        $resRedactedSha = Get-MapVal $resObj 'redactedArtifactSha256' $null

        if ($resSchema -cne 'avd-queue-group-result/v1' -or
            $resBatchId -cne $batchId -or
            $resGroupId -cne $gid -or
            $resBatchHash -cne [string]$manifest['batchHash'] -or
            $resClaimNonce -cne [string]$batchClaim['nonce']) {
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Checkpoint integrity/provenance mismatch in '$resFile' (halted-dirty)." -ErrorAction Continue
            exit 2
        }

        if ($resOutcome -in @('passed', 'failed-clean')) {
            if (-not $resTeardown) {
                & $emitCloseoutAndSummary 'halted-dirty' 2
                Write-Error "Checkpoint '$resFile' has teardownVerified=false (halted-dirty)." -ErrorAction Continue
                exit 2
            }
            $hasKeep = (@($og['items'] | Where-Object { @(Get-MapVal $_ 'keep' @()).Count -gt 0 }).Count -gt 0)
            if ($hasKeep -and ([string]$resRedactedSha -cnotmatch '\A[0-9a-f]{64}\z')) {
                & $emitCloseoutAndSummary 'halted-dirty' 2
                Write-Error "Checkpoint '$resFile' missing redactedArtifactSha256 for item with keep paths (halted-dirty)." -ErrorAction Continue
                exit 2
            }
            if ($resOutcome -ceq 'failed-clean') {
                $hasExit3 = $true
                [void]$failedDeploymentKeys.Add([string]$og['deploymentKey'])
            }
            if (-not $PSBoundParameters.ContainsKey('UnbilledLast72hUsd')) {
                $inSessionExecutedGroupCeilingsIncludingExit3 += [decimal]$og['approvedCeilingUsd']
            }
        }
        elseif ($resOutcome -ceq 'skipped-dependency') {
            $hasExit3 = $true
        }
        else {
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Checkpoint '$resFile' has non-clean outcome '$resOutcome' (halted-dirty)." -ErrorAction Continue
            exit 2
        }

        $groupOutcomes[$gid] = $resOutcome
        $resItems = @(Get-MapVal $resObj 'items' @())
        $resItemsByNum = @{}
        foreach ($ri in $resItems) {
            if ($null -eq $ri -or -not (Test-MapHasKey $ri 'number')) {
                & $emitCloseoutAndSummary 'halted-dirty' 2
                Write-Error "Checkpoint '$resFile' contains an item without a number (halted-dirty)." -ErrorAction Continue
                exit 2
            }
            $riNum = [int]$ri['number']
            if ($resItemsByNum.ContainsKey($riNum)) {
                & $emitCloseoutAndSummary 'halted-dirty' 2
                Write-Error "Checkpoint '$resFile' contains duplicate item number $riNum (halted-dirty)." -ErrorAction Continue
                exit 2
            }
            $resItemsByNum[$riNum] = $ri
        }
        if ($resItemsByNum.Count -ne @($og['items']).Count) {
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Checkpoint '$resFile' item count ($($resItemsByNum.Count)) mismatches manifest group '$gid' ($(@($og['items']).Count)) (halted-dirty)." -ErrorAction Continue
            exit 2
        }
        foreach ($ogIt in @($og['items'])) {
            $num = [int]$ogIt['number']
            if (-not $resItemsByNum.ContainsKey($num)) {
                & $emitCloseoutAndSummary 'halted-dirty' 2
                Write-Error "Checkpoint '$resFile' missing item $num (halted-dirty)." -ErrorAction Continue
                exit 2
            }
            $ri = $resItemsByNum[$num]
            $riGroupId = [string](Get-MapVal $ri 'groupId' '')
            $riOutcome = [string](Get-MapVal $ri 'outcome' '')
            $riExitCode = if (Test-MapHasKey $ri 'exitCode') { [int](Get-MapVal $ri 'exitCode' -1) } else { -1 }
            $riSpendRunId = [string](Get-MapVal $ri 'spendRunId' '')
            $riTeardown = (Test-MapHasKey $ri 'teardownVerified') -and ([bool](Get-MapVal $ri 'teardownVerified' $false))
            $riSha = Get-MapVal $ri 'redactedArtifactSha256' $null

            if ($riGroupId -cne $gid -or $riOutcome -cne $resOutcome -or $riOutcome -cnotin @('passed', 'failed-clean', 'skipped-dependency')) {
                & $emitCloseoutAndSummary 'halted-dirty' 2
                Write-Error "Checkpoint '$resFile' item $num has invalid groupId '$riGroupId' or outcome '$riOutcome' (expected '$resOutcome') (halted-dirty)." -ErrorAction Continue
                exit 2
            }
            if ($riOutcome -ceq 'passed') {
                if (-not $riTeardown -or $riExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($riSpendRunId) -or ($riSpendRunId -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z')) {
                    & $emitCloseoutAndSummary 'halted-dirty' 2
                    Write-Error "Checkpoint '$resFile' passed item $num failed integrity invariants (teardownVerified=$riTeardown, exitCode=$riExitCode, spendRunId='$riSpendRunId') (halted-dirty)." -ErrorAction Continue
                    exit 2
                }
                $itemHasKeep = (@(Get-MapVal $ogIt 'keep' @()).Count -gt 0)
                if ($itemHasKeep -and ([string]$riSha -cnotmatch '\A[0-9a-f]{64}\z')) {
                    & $emitCloseoutAndSummary 'halted-dirty' 2
                    Write-Error "Checkpoint '$resFile' passed item $num with keep paths is missing valid redactedArtifactSha256 (halted-dirty)." -ErrorAction Continue
                    exit 2
                }
            }
            elseif ($riOutcome -ceq 'failed-clean') {
                if (-not $riTeardown -or $riExitCode -ne 3) {
                    & $emitCloseoutAndSummary 'halted-dirty' 2
                    Write-Error "Checkpoint '$resFile' failed-clean item $num failed integrity invariants (teardownVerified=$riTeardown, exitCode=$riExitCode) (halted-dirty)." -ErrorAction Continue
                    exit 2
                }
            }
            elseif ($riExitCode -lt 0 -or $riExitCode -gt 255) {
                & $emitCloseoutAndSummary 'halted-dirty' 2
                Write-Error "Checkpoint '$resFile' item $num has out-of-range exitCode $riExitCode (halted-dirty)." -ErrorAction Continue
                exit 2
            }

            $ci = & $newCloseoutItem `
                $num `
                $gid `
                $riOutcome `
                $riExitCode `
                $riSpendRunId `
                ([string](Get-MapVal $ri 'recordRef' '')) `
                ([double](Get-MapVal $ri 'groupActualHours' 0)) `
                ([double](Get-MapVal $ri 'estimatedAccruedUsd' 0)) `
                ([double](Get-MapVal $ri 'approvedCeilingUsd' ([double]$og['approvedCeilingUsd']))) `
                $riTeardown `
                $riSha `
                ([string](Get-MapVal $ri 'resultLine' "$gid item $num $resOutcome"))
            $closeoutItemsByKey["$gid|$num"] = $ci
        }
        $groupRecords.Add($resObj)
    }
}

$claimExpiresTs = (Test-RunnerQueueBatchClaim -BatchClaim $batchClaim -QueueBatchConfig $manifest -NowUtc (& $getNowUtc)).ExpiresAtUtc
$lockFilePath = Join-Path $OutputPath ".sandbox-$targetSandbox.lock"

foreach ($og in $orderedGroups) {
    $gid = [string]$og['groupId']
    if ($groupOutcomes.ContainsKey($gid)) {
        continue
    }

    # Check transitive dependency skips from prior failed-clean or skipped-dependency groups
    $depFailed = $false
    $failedDepGid = ''
    foreach ($depGid in @($og['dependsOnGroups'])) {
        if ($groupOutcomes.ContainsKey($depGid) -and $groupOutcomes[$depGid] -in @('failed-clean', 'skipped-dependency')) {
            $depFailed = $true
            $failedDepGid = $depGid
            break
        }
    }
    if ($depFailed) {
        $hasExit3 = $true
        $groupOutcomes[$gid] = 'skipped-dependency'
        $skipItems = [System.Collections.Generic.List[object]]::new()
        foreach ($ogIt in @($og['items'])) {
            $num = [int]$ogIt['number']
            $ci = & $newCloseoutItem $num $gid 'skipped-dependency' 3 '' '' 0 0 ([double]$og['approvedCeilingUsd']) $false $null "$gid skipped-dependency (upstream $failedDepGid)"
            $closeoutItemsByKey["$gid|$num"] = $ci
            $skipItems.Add($ci)
        }
        $skipRec = [ordered]@{
            schema                 = 'avd-queue-group-result/v1'
            batchId                = $batchId
            groupId                = $gid
            batchHash              = [string]$manifest['batchHash']
            claimNonce             = [string]$batchClaim['nonce']
            groupOutcome           = 'skipped-dependency'
            exitCode               = 3
            spendRunId             = ''
            recordRef              = ''
            groupActualHours       = 0
            estimatedAccruedUsd    = 0
            approvedCeilingUsd     = [double]$og['approvedCeilingUsd']
            teardownVerified       = $false
            redactedArtifactSha256 = $null
            items                  = @($skipItems.ToArray())
        }
        Write-AtomicUtf8NoBomLfFile -FilePath (Join-Path $OutputPath "results-$gid.json") -Content ((ConvertTo-RunnerCanonicalJson -InputObject $skipRec) + "`n")
        $groupRecords.Add($skipRec)
        continue
    }

    # Pre-claim cap and TTL checks (exit 4 on exhaustion or expiry before claiming group)
    $monthlyRemainingUsd = [Math]::Round($monthlyCapUsd - ($settledUsd + $unbilledUsd + $inSessionExecutedGroupCeilingsIncludingExit3), 2, [System.MidpointRounding]::AwayFromZero)
    $curNow = & $getNowUtc
    if ($monthlyRemainingUsd -lt [decimal]$og['approvedCeilingUsd'] -or $curNow -ge $claimExpiresTs) {
        $reasonText = if ($curNow -ge $claimExpiresTs) { 'claim TTL expired' } else { 'monthlyRemainingUsd exhausted' }
        & $emitCloseoutAndSummary 'partial-clean' 4
        Write-Warning "Pre-claim abort before group '$gid' ($reasonText); exiting 4 cleanly."
        exit 4
    }

    # Acquire cross-process targetSandbox lease lock, always released in finally
    $lockHandle = $null
    $lockStream = $null
    $lockAcquired = $false
    try {
        if ($null -ne $SandboxLockAcquirer) {
            $lockHandle = & $SandboxLockAcquirer ([ordered]@{
                targetSandbox = $targetSandbox
                batchId       = $batchId
                groupId       = $gid
            })
            if ($null -eq $lockHandle) {
                throw "Failed to acquire targetSandbox lock for '$targetSandbox' (returned null)."
            }
            if ($lockHandle -is [bool] -and -not [bool]$lockHandle) {
                throw "Failed to acquire targetSandbox lock for '$targetSandbox' (returned false)."
            }
            if (($lockHandle -is [System.Collections.IDictionary] -or $lockHandle -is [psobject]) -and (Test-MapHasKey $lockHandle 'acquired') -and -not [bool](Get-MapVal $lockHandle 'acquired' $false)) {
                throw "Failed to acquire targetSandbox lock for '$targetSandbox' (acquired=false)."
            }
            $lockAcquired = $true
        }
        else {
            $lockStream = [System.IO.File]::Open($lockFilePath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
            $lockAcquired = $true
        }

        # Inter-group safety gates
        try {
            [void](Assert-GuardBackendZeroOpenRuns `
                -TargetSandbox $targetSandbox `
                -GuardBackend $GuardBackend `
                -AvdbmOpenRunsChecker $AvdbmOpenRunsChecker `
                -AvdlzOpenRunsChecker $AvdlzOpenRunsChecker)
        }
        catch {
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Inter-group zero-open-runs check failed before '$gid': $($_.Exception.Message)" -ErrorAction Continue
            exit 2
        }

        # Bounded Resource Graph settle wait/retry + authoritative ARM fallback
        $rgLeftovers = @()
        $rgIndependentlyVerified = $false
        $armIndependentlyVerified = $false
        for ($attempt = 1; $attempt -le $ResourceGraphRetryCount; $attempt++) {
            $rgRes = & $ResourceGraphChecker ([ordered]@{
                targetSandbox = $targetSandbox
                batchId       = $batchId
                groupId       = $gid
                attempt       = $attempt
            })
            if ($null -eq $rgRes) {
                $rgLeftovers = @('resource-graph-returned-null')
            }
            else {
                $lo = @(Get-MapVal $rgRes 'leftovers' @(Get-MapVal $rgRes 'leftoverResourceIds' @()) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
                $sd = @(Get-MapVal $rgRes 'softDeletedLeftovers' @() | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
                $rgLeftovers = @(@($lo) + @($sd))
                if ([string](Get-MapVal $rgRes 'inventoryOutcome' '') -ieq 'leftovers' -and $rgLeftovers.Count -eq 0) {
                    $rgLeftovers = @('resource-graph-reported-leftovers')
                }
                if ((Get-MapVal $rgRes 'independentlyVerified' $false) -or (Get-MapVal $rgRes 'cleanTeardownVerified' $false)) {
                    $rgIndependentlyVerified = $true
                }
            }
            if ($rgLeftovers.Count -eq 0) { break }
            if ($attempt -lt $ResourceGraphRetryCount) {
                Invoke-WaitSeconds -Seconds $ResourceGraphRetryDelaySeconds
            }
        }

        $armRes = & $ArmFallbackChecker ([ordered]@{
            targetSandbox = $targetSandbox
            batchId       = $batchId
            groupId       = $gid
        })
        $armLeftovers = @()
        if ($null -eq $armRes) {
            $armLeftovers = @('arm-fallback-returned-null')
        }
        else {
            $armLeftovers = @(Get-MapVal $armRes 'leftovers' @(Get-MapVal $armRes 'leftoverResourceIds' @()) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
            if ((Get-MapVal $armRes 'independentlyVerified' $false) -or (Get-MapVal $armRes 'cleanTeardownVerified' $false)) {
                $armIndependentlyVerified = $true
            }
        }

        $combinedGateLeftovers = @(@($rgLeftovers) + @($armLeftovers) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        if ($combinedGateLeftovers.Count -gt 0) {
            foreach ($loId in $combinedGateLeftovers) { $leftoverResourceIds.Add([string]$loId) }
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Leftover resources detected before '$gid': $($combinedGateLeftovers -join ', ')" -ErrorAction Continue
            exit 2
        }

        # Entra avd-bm-test-* / device residue check
        $entraRes = & $EntraResidueChecker ([ordered]@{
            targetSandbox = $targetSandbox
            batchId       = $batchId
            groupId       = $gid
        })
        $entraOk = $false
        if ($entraRes -is [bool]) {
            $entraOk = [bool]$entraRes
        }
        elseif ($null -ne $entraRes) {
            $resCount = [int](Get-MapVal $entraRes 'residueCount' 0)
            $resIds = @(Get-MapVal $entraRes 'residueIds' @() | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
            $hasClean = Test-MapHasKey $entraRes 'clean'
            $entraOk = ($resCount -eq 0 -and $resIds.Count -eq 0 -and (-not $hasClean -or [bool](Get-MapVal $entraRes 'clean' $false)))
        }
        if (-not $entraOk) {
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Entra residue check failed before '$gid'." -ErrorAction Continue
            exit 2
        }

        # Soft-deleted Key Vault / Managed HSM slot check
        $sdRes = & $SoftDeleteSlotChecker ([ordered]@{
            targetSandbox = $targetSandbox
            batchId       = $batchId
            groupId       = $gid
        })
        $sdOk = $false
        if ($sdRes -is [bool]) {
            $sdOk = [bool]$sdRes
        }
        elseif ($null -ne $sdRes) {
            $sdLo = @(Get-MapVal $sdRes 'leftovers' @(Get-MapVal $sdRes 'softDeletedLeftovers' @()) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
            $hasClean = Test-MapHasKey $sdRes 'clean'
            $hasQuotaOk = Test-MapHasKey $sdRes 'quotaOk'
            $sdOk = ($sdLo.Count -eq 0 -and (-not $hasClean -or [bool](Get-MapVal $sdRes 'clean' $false)) -and (-not $hasQuotaOk -or [bool](Get-MapVal $sdRes 'quotaOk' $false)))
        }
        if (-not $sdOk) {
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Soft-deleted Key Vault / Managed HSM check failed before '$gid'." -ErrorAction Continue
            exit 2
        }

        # P9 regional SKU + Automation 500 min/mo + LA 0.05 GB/day DailyCap + Cost Management throttling backoff
        $qbOk = $false
        for ($qbAttempt = 1; $qbAttempt -le 3; $qbAttempt++) {
            $qbRes = & $QuotaAndBudgetChecker ([ordered]@{
                targetSandbox       = $targetSandbox
                batchId             = $batchId
                groupId             = $gid
                region              = [string]$og['region']
                plannedCeilingHours = [double]$og['plannedCeilingHours']
                utcDate             = (& $getNowUtc).ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
                attempt             = $qbAttempt
            })
            if ($qbRes -is [bool]) {
                $qbOk = [bool]$qbRes
                break
            }
            elseif ($null -ne $qbRes) {
                $throttled = [bool](Get-MapVal $qbRes 'throttled' $false)
                if ($throttled -and $qbAttempt -lt 3) {
                    $backoffSec = [int](Get-MapVal $qbRes 'retryAfterSeconds' (5 * $qbAttempt))
                    Invoke-WaitSeconds -Seconds $backoffSec
                    continue
                }
                $dailyCapExceeded = [bool](Get-MapVal $qbRes 'dailyCapExceeded' $false)
                $hasOk = Test-MapHasKey $qbRes 'ok'
                $hasPassed = Test-MapHasKey $qbRes 'passed'
                $qbOk = (-not $throttled -and -not $dailyCapExceeded -and (-not $hasOk -or [bool](Get-MapVal $qbRes 'ok' $false)) -and (-not $hasPassed -or [bool](Get-MapVal $qbRes 'passed' $false)))
                break
            }
            break
        }
        if (-not $qbOk) {
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Quota/budget/DailyCap check failed before '$gid'." -ErrorAction Continue
            exit 2
        }

        # Auth/OIDC refresh
        try {
            $authRes = & $AuthRefresher ([ordered]@{
                targetSandbox = $targetSandbox
                batchId       = $batchId
                groupId       = $gid
            })
            $authOk = if ($authRes -is [bool]) {
                [bool]$authRes
            }
            elseif ($null -ne $authRes) {
                $rFlag = Get-MapVal $authRes 'refreshed' (Get-MapVal $authRes 'authenticated' (Get-MapVal $authRes 'ok' $true))
                [bool]$rFlag
            }
            else {
                $false
            }
            if (-not $authOk) {
                throw 'AuthRefresher returned false.'
            }
        }
        catch {
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Azure/OIDC auth refresh failed before '$gid': $($_.Exception.Message)" -ErrorAction Continue
            exit 2
        }

        # Unlinked shared-deploymentKey skip after prior failed-clean unless independently verified
        $depKey = [string]$og['deploymentKey']
        $cleanIndependentlyVerified = ($rgIndependentlyVerified -or $armIndependentlyVerified)
        if ($failedDeploymentKeys.Contains($depKey) -and -not $cleanIndependentlyVerified) {
            $hasExit3 = $true
            $groupOutcomes[$gid] = 'skipped-dependency'
            $skipItems = [System.Collections.Generic.List[object]]::new()
            foreach ($ogIt in @($og['items'])) {
                $num = [int]$ogIt['number']
                $ci = & $newCloseoutItem $num $gid 'skipped-dependency' 3 '' '' 0 0 ([double]$og['approvedCeilingUsd']) $false $null "$gid skipped-dependency (shared deploymentKey $depKey after exit 3)"
                $closeoutItemsByKey["$gid|$num"] = $ci
                $skipItems.Add($ci)
            }
            $skipRec = [ordered]@{
                schema                 = 'avd-queue-group-result/v1'
                batchId                = $batchId
                groupId                = $gid
                batchHash              = [string]$manifest['batchHash']
                claimNonce             = [string]$batchClaim['nonce']
                groupOutcome           = 'skipped-dependency'
                exitCode               = 3
                spendRunId             = ''
                recordRef              = ''
                groupActualHours       = 0
                estimatedAccruedUsd    = 0
                approvedCeilingUsd     = [double]$og['approvedCeilingUsd']
                teardownVerified       = $false
                redactedArtifactSha256 = $null
                items                  = @($skipItems.ToArray())
            }
            Write-AtomicUtf8NoBomLfFile -FilePath (Join-Path $OutputPath "results-$gid.json") -Content ((ConvertTo-RunnerCanonicalJson -InputObject $skipRec) + "`n")
            $groupRecords.Add($skipRec)
            continue
        }

        # Arm Layer 3 reaper for group
        $sched = Get-RunnerCascadeSchedule -LaunchTimeUtc (& $getNowUtc) -EstimatedHours ([double]$og['groupEstimatedHours'])
        $fireAtUtc = $sched.Layer3FireUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        $targetSubId = [string]$manifest['targetSubscriptionId']
        $defaultGroupRgId = "/subscriptions/$targetSubId/resourceGroups/avd-bm-batch-$batchId-$gid"
        $armReaperArgs = @{
            GuardBackend               = $GuardBackend
            BatchId                    = $batchId
            GroupId                    = $gid
            RegisteredResourceGroupIds = @($defaultGroupRgId)
            FireAtUtc                  = $fireAtUtc
        }
        if ($null -ne $ReaperArmer) {
            $armReaperArgs['ArmHandler'] = $ReaperArmer
        }
        else {
            $armReaperArgs['GuardSubscriptionId'] = [string]$manifest['guardSubscriptionId']
            $armReaperArgs['TargetSubscriptionId'] = $targetSubId
            $armReaperArgs['AutomationLocation'] = [string]$og['region']
            $armReaperArgs['CloudProfile'] = [string]$manifest['cloudProfile']
            $armReaperArgs['Context'] = $liveAzCtx
        }

        $reaperScheduleName = ''
        try {
            $armRes = Invoke-GuardBackendArmReaper @armReaperArgs
            $reaperArmedUntilUtc = [string]$armRes['reaperArmedUntilUtc']
            $reaperScheduleName = [string]$armRes['scheduleName']
        }
        catch {
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Layer 3 reaper arming failed for '$gid': $($_.Exception.Message)" -ErrorAction Continue
            exit 2
        }

        # Execute group
        $execRes = $null
        $execThrew = $false
        $execErr = ''
        try {
            $execRes = & $GroupExecutor ([ordered]@{
                batchId              = $batchId
                groupId              = $gid
                group                = $og
                targetSandbox        = $targetSandbox
                executionSurface     = $ExecutionSurface
                executionMode        = $effectiveExecutionMode
                guardBackend         = $GuardBackend
                cloudProfile         = [string]$manifest['cloudProfile']
                tenantId             = [string]$manifest['tenantId']
                guardSubscriptionId  = [string]$manifest['guardSubscriptionId']
                targetSubscriptionId = $targetSubId
                runnerCommit         = [string]$manifest['runnerCommit']
                outputPath           = $OutputPath
                claimNonce           = [string]$batchClaim['nonce']
                schedule             = $sched
            })
        }
        catch {
            $execThrew = $true
            $execErr = $_.Exception.Message
        }

        if ($execThrew) {
            $failItems = [System.Collections.Generic.List[object]]::new()
            foreach ($ogIt in @($og['items'])) {
                $num = [int]$ogIt['number']
                $ci = & $newCloseoutItem $num $gid 'halted-dirty' 2 '' '' 0 0 ([double]$og['approvedCeilingUsd']) $false $null "$gid halted-dirty: $execErr"
                $closeoutItemsByKey["$gid|$num"] = $ci
                $failItems.Add($ci)
            }
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "GroupExecutor threw on '$gid': $execErr" -ErrorAction Continue
            exit 2
        }

        $gExitCode = if (Test-MapHasKey $execRes 'exitCode') {
            [int](Get-MapVal $execRes 'exitCode' 2)
        }
        elseif ((Test-MapHasKey $execRes 'success') -and [bool](Get-MapVal $execRes 'success' $false)) {
            0
        }
        else {
            2
        }

        $gSpendRunId = if (Test-MapHasKey $execRes 'spendRunId') {
            [string](Get-MapVal $execRes 'spendRunId' '')
        }
        else {
            "$batchId-$gid"
        }
        $gRecordRef = if (Test-MapHasKey $execRes 'recordRef') {
            [string](Get-MapVal $execRes 'recordRef' '')
        }
        else {
            "records/detached/$batchId/$gid/result.json"
        }
        $gActualHours = if (Test-MapHasKey $execRes 'groupActualHours') {
            [double](Get-MapVal $execRes 'groupActualHours' 0)
        }
        else {
            [double]$og['groupEstimatedHours']
        }
        $gAccruedUsd = if (Test-MapHasKey $execRes 'estimatedAccruedUsd') {
            [double](Get-MapVal $execRes 'estimatedAccruedUsd' 0)
        }
        elseif ($gExitCode -in @(0, 3)) {
            [double]$og['estimateUsd']
        }
        else {
            [double]$og['approvedCeilingUsd']
        }
        $gRedactedSha = Get-MapVal $execRes 'redactedArtifactSha256' $null
        $gSummary = [string](Get-MapVal $execRes 'resultSummary' (Get-MapVal $execRes 'resultLine' (Get-MapVal $execRes 'message' "$gid exit $gExitCode")))
        $gLeftovers = @(Get-MapVal $execRes 'leftoverResourceIds' @(Get-MapVal $execRes 'leftovers' @()) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        $gRgId = [string](Get-MapVal $execRes 'resourceGroupId' $defaultGroupRgId)
        $gTeardownVerified = if (Test-MapHasKey $execRes 'teardownVerified') {
            [bool](Get-MapVal $execRes 'teardownVerified' $false)
        }
        else {
            ($gExitCode -in @(0, 3) -and $gLeftovers.Count -eq 0)
        }
        $gRunClosed = if (Test-MapHasKey $execRes 'runClosed') {
            [bool](Get-MapVal $execRes 'runClosed' $false)
        }
        else {
            ($gExitCode -in @(0, 3))
        }

        if ($nowUtcExplicit -and (Test-MapHasKey $execRes 'completedAtUtc')) {
            $parsedComp = [DateTimeOffset]::MinValue
            if ([DateTimeOffset]::TryParse([string](Get-MapVal $execRes 'completedAtUtc' ''), [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsedComp)) {
                if ($parsedComp.ToUniversalTime() -gt $effectiveNowUtc) {
                    $effectiveNowUtc = $parsedComp.ToUniversalTime()
                }
            }
        }

        if ($gExitCode -notin @(0, 3) -or $gLeftovers.Count -gt 0) {
            foreach ($lo in $gLeftovers) { $leftoverResourceIds.Add([string]$lo) }
            $dirtyItems = [System.Collections.Generic.List[object]]::new()
            foreach ($ogIt in @($og['items'])) {
                $num = [int]$ogIt['number']
                $ci = & $newCloseoutItem $num $gid 'halted-dirty' 2 $gSpendRunId $gRecordRef $gActualHours $gAccruedUsd ([double]$og['approvedCeilingUsd']) $false $(if ($null -ne $gRedactedSha) { [string]$gRedactedSha } else { $null }) "$gid halted-dirty: $gSummary"
                $closeoutItemsByKey["$gid|$num"] = $ci
                $dirtyItems.Add($ci)
            }
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Group '$gid' halted dirty (exitCode=$gExitCode, leftovers=$($gLeftovers.Count))." -ErrorAction Continue
            exit 2
        }

        # Disarm Layer 3 reaper; failure -> exit 2 keeping reaperArmedUntilUtc populated
        $disarmArgs = @{
            GuardBackend = $GuardBackend
            BatchId      = $batchId
            GroupId      = $gid
            ScheduleName = $reaperScheduleName
        }
        if ($null -ne $ReaperDisarmer) {
            $disarmArgs['DisarmHandler'] = $ReaperDisarmer
        }
        else {
            $disarmArgs['GuardSubscriptionId'] = [string]$manifest['guardSubscriptionId']
            $disarmArgs['Context'] = $liveAzCtx
        }
        try {
            [void](Invoke-GuardBackendDisarmReaper @disarmArgs)
            $reaperArmedUntilUtc = $null
        }
        catch {
            $dirtyItems = [System.Collections.Generic.List[object]]::new()
            foreach ($ogIt in @($og['items'])) {
                $num = [int]$ogIt['number']
                $ci = & $newCloseoutItem $num $gid 'halted-dirty' 2 $gSpendRunId $gRecordRef $gActualHours $gAccruedUsd ([double]$og['approvedCeilingUsd']) $false $(if ($null -ne $gRedactedSha) { [string]$gRedactedSha } else { $null }) "$gid reaper disarm failed"
                $closeoutItemsByKey["$gid|$num"] = $ci
                $dirtyItems.Add($ci)
            }
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Layer 3 reaper disarm failed for '$gid': $($_.Exception.Message)" -ErrorAction Continue
            exit 2
        }

        # Verify clean close on active guard backend
        try {
            [void](Assert-GuardBackendCleanClose `
                -GuardBackend $GuardBackend `
                -BatchId $batchId `
                -GroupId $gid `
                -SpendRunId $gSpendRunId `
                -CloseEvidence ([ordered]@{
                    leftoverCount       = $gLeftovers.Count
                    leftoverResourceIds = @($gLeftovers)
                    resourceGroupId     = $gRgId
                    teardownVerified    = $gTeardownVerified
                    runClosed           = $gRunClosed
                    spendRunId          = $gSpendRunId
                }))
        }
        catch {
            $dirtyItems = [System.Collections.Generic.List[object]]::new()
            foreach ($ogIt in @($og['items'])) {
                $num = [int]$ogIt['number']
                $ci = & $newCloseoutItem $num $gid 'halted-dirty' 2 $gSpendRunId $gRecordRef $gActualHours $gAccruedUsd ([double]$og['approvedCeilingUsd']) $false $(if ($null -ne $gRedactedSha) { [string]$gRedactedSha } else { $null }) "$gid clean close failed"
                $closeoutItemsByKey["$gid|$num"] = $ci
                $dirtyItems.Add($ci)
            }
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Clean close verification failed for '$gid': $($_.Exception.Message)" -ErrorAction Continue
            exit 2
        }

        # Verify redactedArtifactSha256 when any item declares keep paths
        $requiresKeepSha = (@($og['items'] | Where-Object { @(Get-MapVal $_ 'keep' @()).Count -gt 0 }).Count -gt 0)
        if ($requiresKeepSha -and ([string]$gRedactedSha -cnotmatch '\A[0-9a-f]{64}\z')) {
            $dirtyItems = [System.Collections.Generic.List[object]]::new()
            foreach ($ogIt in @($og['items'])) {
                $num = [int]$ogIt['number']
                $ci = & $newCloseoutItem $num $gid 'halted-dirty' 2 $gSpendRunId $gRecordRef $gActualHours $gAccruedUsd ([double]$og['approvedCeilingUsd']) $true $null "$gid missing redactedArtifactSha256"
                $closeoutItemsByKey["$gid|$num"] = $ci
                $dirtyItems.Add($ci)
            }
            & $emitCloseoutAndSummary 'halted-dirty' 2
            Write-Error "Group '$gid' has keep paths but missing valid redactedArtifactSha256 (halted-dirty)." -ErrorAction Continue
            exit 2
        }

        $gOutcomeStr = if ($gExitCode -eq 0) { 'passed' } else { 'failed-clean' }
        if ($gExitCode -eq 3) {
            $hasExit3 = $true
            [void]$failedDeploymentKeys.Add($depKey)
        }
        $inSessionExecutedGroupCeilingsIncludingExit3 += [decimal]$og['approvedCeilingUsd']
        $groupOutcomes[$gid] = $gOutcomeStr

        $groupCloseItems = [System.Collections.Generic.List[object]]::new()
        foreach ($ogIt in @($og['items'])) {
            $num = [int]$ogIt['number']
            $ci = & $newCloseoutItem `
                $num `
                $gid `
                $gOutcomeStr `
                $gExitCode `
                $gSpendRunId `
                $gRecordRef `
                $gActualHours `
                $gAccruedUsd `
                ([double]$og['approvedCeilingUsd']) `
                $gTeardownVerified `
                $(if ($null -ne $gRedactedSha) { [string]$gRedactedSha } else { $null }) `
                $gSummary
            $closeoutItemsByKey["$gid|$num"] = $ci
            $groupCloseItems.Add($ci)
        }

        $grpResultObj = [ordered]@{
            schema                 = 'avd-queue-group-result/v1'
            batchId                = $batchId
            groupId                = $gid
            batchHash              = [string]$manifest['batchHash']
            claimNonce             = [string]$batchClaim['nonce']
            groupOutcome           = $gOutcomeStr
            exitCode               = $gExitCode
            spendRunId             = $gSpendRunId
            recordRef              = $gRecordRef
            groupActualHours       = [double][Math]::Round($gActualHours, 4)
            estimatedAccruedUsd    = [double][Math]::Round($gAccruedUsd, 2, [System.MidpointRounding]::AwayFromZero)
            approvedCeilingUsd     = [double]$og['approvedCeilingUsd']
            teardownVerified       = $gTeardownVerified
            redactedArtifactSha256 = $(if ($null -ne $gRedactedSha) { [string]$gRedactedSha } else { $null })
            items                  = @($groupCloseItems.ToArray())
        }
        Write-AtomicUtf8NoBomLfFile -FilePath (Join-Path $OutputPath "results-$gid.json") -Content ((ConvertTo-RunnerCanonicalJson -InputObject $grpResultObj) + "`n")
        $groupRecords.Add($grpResultObj)
    }
    finally {
        if ($lockAcquired) {
            if ($null -ne $SandboxLockReleaser) {
                $null = & $SandboxLockReleaser $lockHandle
            }
            if ($null -ne $lockStream) {
                $lockStream.Dispose()
                if (Test-Path -LiteralPath $lockFilePath) {
                    Remove-Item -LiteralPath $lockFilePath -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
}

$finalSummaryOutcome = if ($hasExit3) { 'partial-clean' } else { 'all-passed' }
$finalBatchExitCode = if ($hasExit3) { 3 } else { 0 }

& $emitCloseoutAndSummary $finalSummaryOutcome $finalBatchExitCode
exit $finalBatchExitCode
