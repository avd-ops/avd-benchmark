#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Builds a topologically ordered, approval-ready sandbox-queue-batch/v1 manifest from queued sandbox-run/v1 items.

.DESCRIPTION
Scans QueueItemsPath for sandbox-run/v1 JSON items (and optional DoneItemsPath for satisfied numeric
dependencies), defaults omitted sequentialMode fail-closed to 'interactive', groups items by
deploymentKey using a strictest-value lattice (unattended = all, sequentialMode = soak > interactive > auto,
pricingSource = manual if any), resolves meters and detached runnerMaxUsd via Get-RunnerPrices, computes
section 3.4 cascade ceilings, detects dependency cycles fail-closed by aborting without emitting cycles
into excludedGroups, enforces owner/repo#N PR allowlists and PrStatusChecker, packs feasible groups
under RunCapUsd, SessionCapUsd, monthlyRemainingUsd, MaxSessionHours, and MaxGroups (supporting
dependency-aware -CheapestFirst closure packing), requires explicit -GuardBackend ('avdbm' or 'avdlz'),
and validates output against contracts/sandbox-queue-batch.schema.json.

.PARAMETER QueueItemsPath
Path to a directory containing queued sandbox-run/v1 JSON files (or a single sandbox-run/v1 JSON file).

.PARAMETER DoneItemsPath
Optional path to a directory of completed sandbox-run/v1 JSON files satisfying numeric dependsOn entries.

.PARAMETER TargetSandbox
Target sandbox identifier matching ^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$ enforced across the batch.

.PARAMETER ExecutionSurface
Target execution surface ('local' or 'ci-unattended'). Defaults to 'local'.

.PARAMETER ExecutionMode
Control-plane execution mode ('local' or 'detached-aci'). Defaults to 'detached-aci' on ci-unattended, else 'local'.

.PARAMETER GuardBackend
Explicit guard and run-store backend ('avdbm' or 'avdlz'). No implicit default is permitted.

.PARAMETER ChainedSubscriptionScope
Switch indicating subscription-scoped chained FederalAVD lifecycle delegation is requested.

.PARAMETER ParityState
Optional dictionary of section 3.3 security parity booleans required when avdlz runs on restricted surfaces.

.PARAMETER CloudProfile
Target Azure cloud profile ('commercial', 'usgov', 'ussec', or 'usnat'). Defaults to 'commercial'.

.PARAMETER GuardTopology
Guard/recorder placement topology ('single-sub' or 'two-sub'). Defaults to 'two-sub'.

.PARAMETER TenantId
Microsoft Entra tenant GUID bound to the manifest.

.PARAMETER GuardSubscriptionId
Standing guard subscription GUID hosting the guard and recorder scope.

.PARAMETER TargetSubscriptionId
Target lab subscription GUID hosting sandbox workload resource groups.

.PARAMETER RunnerCommit
Exact pinned 40-character lowercase hexadecimal commit SHA of avd-benchmark.

.PARAMETER ContainerImageDigest
Digest-pinned runner container image reference (@sha256:...), mandatory when ExecutionSurface is 'ci-unattended'.

.PARAMETER AllowedRepoOwners
Allowlist of trusted GitHub repository owners/organizations permitted in source.repo and owner/repo#N PR dependencies.

.PARAMETER AirGapProfilePath
Path to an air-gapped cloud endpoint profile JSON file (mandatory for ussec and usnat cloud profiles).

.PARAMETER SnapshotPath
Optional override path to contracts/runner-retail-prices.snapshot.json.

.PARAMETER LivePricing
Opt-in switch to query the live Commercial Azure Retail Prices API via Get-RunnerPrices.

.PARAMETER RunCapUsd
Maximum per-group approvedCeilingUsd permitted (defaults to 10 USD).

.PARAMETER SessionCapUsd
Maximum totalCeilingUsd for the batch session (defaults to monthlyRemainingUsd).

.PARAMETER MonthlyCapUsd
Monthly sandbox spend cap in USD used to compute monthlyRemainingUsd.

.PARAMETER SettledMonthToDateUsd
Settled month-to-date Azure spend in USD subtracted from MonthlyCapUsd. Defaults to 0.

.PARAMETER UnbilledLast72hUsd
Unbilled T+3d run-store reservations in USD from the last 72 hours subtracted from MonthlyCapUsd. Defaults to 0.

.PARAMETER MaxSessionHours
Maximum cumulative plannedCeilingHours packed into one batch (defaults to 4 on ci-unattended, 24 on local).

.PARAMETER MaxGroups
Maximum number of groups packed into one batch (defaults to 6 on ci-unattended, 50 on local).

.PARAMETER Items
Optional explicit list of queue item numbers to pack (cannot bypass cycles, unmerged PRs, unmet dependsOn, or CI rules).

.PARAMETER IncludeInteractive
Local-only opt-in switch allowing sequentialMode 'interactive' groups to be packed.

.PARAMETER IncludeSoak
Local-only opt-in switch allowing sequentialMode 'soak' groups to be packed.

.PARAMETER CheapestFirst
Switch enabling dependency-aware topological closure cost ordering when packing eligible groups.

.PARAMETER PrStatusChecker
Optional scriptblock resolving owner/repo#N PR merge status (mandatory whenever any active item declares a PR dependency).

.PARAMETER ApprovalsDirectory
Optional approvals directory checked via Test-GuardBackendBatchIdAvailable for batchId collisions.

.PARAMETER RunStoreDirectory
Optional backend run-store directory checked via Test-GuardBackendBatchIdAvailable for batchId collisions.

.PARAMETER BatchId
Optional explicit batch identifier matching ^b[0-9]{8}-[0-9]{6}-[0-9a-f]{4}$. Auto-generated in UTC if omitted.

.PARAMETER OutputPath
Output file path or directory where the sandbox-queue-batch/v1 JSON and Markdown summary are written.

.PARAMETER NowUtc
Reference UTC timestamp used for batchId generation and createdAtUtc. Defaults to current UTC time.

.PARAMETER PassThru
Return the validated sandbox-queue-batch/v1 manifest object to the pipeline.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$QueueItemsPath,

    [Parameter()]
    [string]$DoneItemsPath = '',

    [Parameter(Mandatory)]
    [ValidatePattern('\A[a-z0-9][a-z0-9-]{1,38}[a-z0-9]\z')]
    [string]$TargetSandbox,

    [Parameter()]
    [ValidateSet('local', 'ci-unattended')]
    [string]$ExecutionSurface = 'local',

    [Parameter()]
    [ValidateSet('', 'local', 'detached-aci')]
    [string]$ExecutionMode = '',

    [Parameter()]
    [AllowEmptyString()]
    [string]$GuardBackend = '',

    [Parameter()]
    [switch]$ChainedSubscriptionScope,

    [Parameter()]
    [System.Collections.IDictionary]$ParityState = $null,

    [Parameter()]
    [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
    [string]$CloudProfile = 'commercial',

    [Parameter()]
    [ValidateSet('single-sub', 'two-sub')]
    [string]$GuardTopology = 'two-sub',

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z')]
    [string]$TenantId,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z')]
    [string]$GuardSubscriptionId,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z')]
    [string]$TargetSubscriptionId,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-f]{40}\z')]
    [string]$RunnerCommit,

    [Parameter()]
    [string]$ContainerImageDigest = '',

    [Parameter()]
    [string[]]$AllowedRepoOwners = @(),

    [Parameter()]
    [string]$AirGapProfilePath = '',

    [Parameter()]
    [string]$SnapshotPath = '',

    [Parameter()]
    [switch]$LivePricing,

    [Parameter()]
    [ValidateRange(0.01, 100000)]
    [decimal]$RunCapUsd = 10,

    [Parameter()]
    [ValidateRange(0.01, 100000)]
    [decimal]$SessionCapUsd = 0,

    [Parameter(Mandatory)]
    [ValidateRange(0.01, 100000)]
    [decimal]$MonthlyCapUsd,

    [Parameter()]
    [ValidateRange(0, 100000)]
    [decimal]$SettledMonthToDateUsd = 0,

    [Parameter()]
    [ValidateRange(0, 100000)]
    [decimal]$UnbilledLast72hUsd = 0,

    [Parameter()]
    [ValidateRange(0.01, 168)]
    [double]$MaxSessionHours = 0,

    [Parameter()]
    [ValidateRange(1, 100)]
    [int]$MaxGroups = 0,

    [Parameter()]
    [int[]]$Items = @(),

    [Parameter()]
    [switch]$IncludeInteractive,

    [Parameter()]
    [switch]$IncludeSoak,

    [Parameter()]
    [switch]$CheapestFirst,

    [Parameter()]
    [scriptblock]$PrStatusChecker = $null,

    [Parameter()]
    [string]$ApprovalsDirectory = '',

    [Parameter()]
    [string]$RunStoreDirectory = '',

    [Parameter()]
    [string]$BatchId = '',

    [Parameter()]
    [string]$OutputPath = '',

    [Parameter()]
    [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow,

    [Parameter()]
    [switch]$PassThru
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

function ConvertTo-OrderedCopyLocal {
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Collections.IDictionary]) {
        $dict = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        foreach ($k in $Value.Keys) {
            $dict[[string]$k] = ConvertTo-OrderedCopyLocal -Value $Value[$k]
        }
        return $dict
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($el in $Value) {
            $list.Add((ConvertTo-OrderedCopyLocal -Value $el))
        }
        return ,([object[]]$list.ToArray())
    }
    return $Value
}

function Write-Utf8NoBomLfFile {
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

$AllowedRepoOwners = @(
    $AllowedRepoOwners |
        ForEach-Object { $_ -split ',' } |
        ForEach-Object { $_.Trim() } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        Select-Object -Unique
)
foreach ($ownerEntry in $AllowedRepoOwners) {
    if ($ownerEntry -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9-]{0,38}\z') {
        throw "Invalid AllowedRepoOwners entry '$ownerEntry'."
    }
}
$allowedOwnerSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($ownerEntry in $AllowedRepoOwners) {
    [void]$allowedOwnerSet.Add($ownerEntry)
}

$effectiveExecutionMode = if (-not [string]::IsNullOrWhiteSpace($ExecutionMode)) {
    $ExecutionMode
}
elseif ($ExecutionSurface -ceq 'ci-unattended') {
    'detached-aci'
}
else {
    'local'
}

$effectiveMaxSessionHours = if ($PSBoundParameters.ContainsKey('MaxSessionHours')) {
    $MaxSessionHours
}
elseif ($ExecutionSurface -ceq 'ci-unattended') {
    4.0
}
else {
    24.0
}

$effectiveMaxGroups = if ($PSBoundParameters.ContainsKey('MaxGroups')) {
    $MaxGroups
}
elseif ($ExecutionSurface -ceq 'ci-unattended') {
    6
}
else {
    50
}

# Explicit -GuardBackend enforcement (no implicit default, blocks avdlz on restricted surfaces without ParityState)
[void](Assert-GuardBackendSelection `
    -GuardBackend $GuardBackend `
    -ExecutionSurface $ExecutionSurface `
    -ExecutionMode $effectiveExecutionMode `
    -ChainedSubscriptionScope:$ChainedSubscriptionScope `
    -ParityState $ParityState)

if ($GuardTopology -ceq 'two-sub' -and $GuardSubscriptionId.Equals($TargetSubscriptionId, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'two-sub guardTopology requires GuardSubscriptionId to differ from TargetSubscriptionId.'
}

if ($ExecutionSurface -ceq 'ci-unattended') {
    if ($IncludeInteractive) {
        throw '-IncludeInteractive is forbidden on ExecutionSurface ci-unattended (fail-closed).'
    }
    if ($IncludeSoak) {
        throw '-IncludeSoak is forbidden on ExecutionSurface ci-unattended (fail-closed).'
    }
    if ([string]::IsNullOrWhiteSpace($ContainerImageDigest)) {
        throw 'ContainerImageDigest is required when ExecutionSurface is ci-unattended.'
    }
    if ($AllowedRepoOwners.Count -eq 0) {
        throw 'Non-empty AllowedRepoOwners is required when ExecutionSurface is ci-unattended.'
    }
}
if ($effectiveExecutionMode -ceq 'detached-aci' -and [string]::IsNullOrWhiteSpace($ContainerImageDigest)) {
    throw 'ContainerImageDigest is required when ExecutionMode is detached-aci.'
}
if (-not [string]::IsNullOrWhiteSpace($ContainerImageDigest)) {
    if ($ContainerImageDigest -cnotmatch '\A[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}\z') {
        throw "ContainerImageDigest must be digest-pinned (@sha256:<64-hex>): '$ContainerImageDigest'."
    }
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$runSchemaPath = Join-Path $repoRoot 'contracts\sandbox-run.schema.json'
$batchSchemaPath = Join-Path $repoRoot 'contracts\sandbox-queue-batch.schema.json'
if (-not (Test-Path -LiteralPath $runSchemaPath -PathType Leaf)) {
    throw "Missing required schema contract: $runSchemaPath"
}
if (-not (Test-Path -LiteralPath $batchSchemaPath -PathType Leaf)) {
    throw "Missing required schema contract: $batchSchemaPath"
}
$runSchema = Read-RunnerJsonSafe -Path $runSchemaPath
$batchSchema = Read-RunnerJsonSafe -Path $batchSchemaPath

$airGapProfile = $null
if ($CloudProfile -in @('ussec', 'usnat')) {
    if ([string]::IsNullOrWhiteSpace($AirGapProfilePath)) {
        throw "AirGapProfilePath is required for air-gapped cloud profile '$CloudProfile'."
    }
    $airGapProfile = Read-RunnerJsonSafe -Path $AirGapProfilePath
}
elseif (-not [string]::IsNullOrWhiteSpace($AirGapProfilePath)) {
    $airGapProfile = Read-RunnerJsonSafe -Path $AirGapProfilePath
}

$cloudProfileParams = @{
    CloudProfile = $CloudProfile
    RepoRoot     = $repoRoot
}
if ($null -ne $airGapProfile) {
    $cloudProfileParams['AirGapProfile'] = $airGapProfile
}
[void](Get-RunnerCloudProfile @cloudProfileParams)

$nowUtcNorm = $NowUtc.ToUniversalTime()
$effectiveBatchId = if ([string]::IsNullOrWhiteSpace($BatchId)) {
    $randBytes = [System.Security.Cryptography.RandomNumberGenerator]::GetBytes(2)
    $hex4 = [System.Convert]::ToHexString($randBytes).ToLowerInvariant()
    "b$($nowUtcNorm.ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture))-$hex4"
}
else {
    $BatchId
}
if ($effectiveBatchId -cnotmatch '\Ab[0-9]{8}-[0-9]{6}-[0-9a-f]{4}\z') {
    throw "BatchId '$effectiveBatchId' must match ^b[0-9]{8}-[0-9]{6}-[0-9a-f]{4}$."
}

[void](Test-GuardBackendBatchIdAvailable `
    -BatchId $effectiveBatchId `
    -GuardBackend $GuardBackend `
    -ApprovalsDirectory $ApprovalsDirectory `
    -RunStoreDirectory $RunStoreDirectory)

$resolvedSnapshotPath = if ([string]::IsNullOrWhiteSpace($SnapshotPath)) {
    Join-Path $repoRoot 'contracts\runner-retail-prices.snapshot.json'
}
else {
    $SnapshotPath
}

$monthlyRemainingUsd = [Math]::Round($MonthlyCapUsd - ($SettledMonthToDateUsd + $UnbilledLast72hUsd), 2, [System.MidpointRounding]::AwayFromZero)
if ($monthlyRemainingUsd -lt 0) {
    $monthlyRemainingUsd = [decimal]0
}
$effectiveSessionCapUsd = if ($PSBoundParameters.ContainsKey('SessionCapUsd')) {
    [Math]::Round($SessionCapUsd, 2, [System.MidpointRounding]::AwayFromZero)
}
elseif ($monthlyRemainingUsd -le 0) {
    [Math]::Round($MonthlyCapUsd, 2, [System.MidpointRounding]::AwayFromZero)
}
else {
    $monthlyRemainingUsd
}

# Load DoneItemsPath satisfied item numbers
$doneItemNumbers = [System.Collections.Generic.HashSet[int]]::new()
if (-not [string]::IsNullOrWhiteSpace($DoneItemsPath)) {
    if (Test-Path -LiteralPath $DoneItemsPath -PathType Container) {
        $doneFiles = @(Get-ChildItem -LiteralPath $DoneItemsPath -Filter '*.json' -File | Sort-Object Name)
        foreach ($df in $doneFiles) {
            $dObj = Read-RunnerJsonSafe -Path $df.FullName
            [void](Test-RunnerJsonSchema -Data $dObj -Schema $runSchema -RootSchema $runSchema -ThrowOnError)
            [void]$doneItemNumbers.Add([int]$dObj['number'])
        }
    }
    elseif (Test-Path -LiteralPath $DoneItemsPath -PathType Leaf) {
        $dObj = Read-RunnerJsonSafe -Path $DoneItemsPath
        [void](Test-RunnerJsonSchema -Data $dObj -Schema $runSchema -RootSchema $runSchema -ThrowOnError)
        [void]$doneItemNumbers.Add([int]$dObj['number'])
    }
    else {
        throw "DoneItemsPath does not exist: '$DoneItemsPath'."
    }
}

# Load active QueueItemsPath sandbox-run/v1 items
$queueFiles = @()
if (Test-Path -LiteralPath $QueueItemsPath -PathType Container) {
    $queueFiles = @(Get-ChildItem -LiteralPath $QueueItemsPath -Filter '*.json' -File | Sort-Object Name)
}
elseif (Test-Path -LiteralPath $QueueItemsPath -PathType Leaf) {
    $queueFiles = @(Get-Item -LiteralPath $QueueItemsPath)
}
else {
    throw "QueueItemsPath does not exist: '$QueueItemsPath'."
}

$activeItems = [System.Collections.Generic.List[object]]::new()
$activeByNumber = @{}
foreach ($qf in $queueFiles) {
    $itemObj = Read-RunnerJsonSafe -Path $qf.FullName
    [void](Test-RunnerJsonSchema -Data $itemObj -Schema $runSchema -RootSchema $runSchema -ThrowOnError)

    $num = [int]$itemObj['number']
    if ($activeByNumber.ContainsKey($num)) {
        throw "Duplicate active queue item number '$num' found in '$($qf.Name)'."
    }
    if ($doneItemNumbers.Contains($num)) {
        throw "Active queue item number '$num' in '$($qf.Name)' collides with DoneItemsPath."
    }

    # Omitted sequentialMode fails closed to 'interactive'
    $seqMode = [string](Get-MapVal $itemObj 'sequentialMode' '')
    if ([string]::IsNullOrWhiteSpace($seqMode)) {
        $seqMode = 'interactive'
    }

    $depItems = [System.Collections.Generic.List[int]]::new()
    $depPrs = [System.Collections.Generic.List[string]]::new()
    foreach ($dep in @(Get-MapVal $itemObj 'dependsOn' @())) {
        if ($dep -is [string]) {
            [void]$depPrs.Add([string]$dep)
        }
        else {
            [void]$depItems.Add([int]$dep)
        }
    }

    $entry = [ordered]@{
        number                         = $num
        deploymentKey                  = [string]$itemObj['deploymentKey']
        region                         = [string]$itemObj['region']
        unattended                     = [bool]$itemObj['unattended']
        sequentialMode                 = $seqMode
        intraGroupSequential           = [bool](Get-MapVal $itemObj 'intraGroupSequential' $false)
        pricingSource                  = [string]$itemObj['pricingSource']
        estimatedHours                 = [double]$itemObj['estimatedHours']
        hourlyRateUsd                  = [decimal](Get-MapVal $itemObj 'hourlyRateUsd' 0)
        fixedCostUsd                   = [decimal](Get-MapVal $itemObj 'fixedCostUsd' 0)
        standingAndMonitoringOverrunUsd = [decimal](Get-MapVal $itemObj 'standingAndMonitoringOverrunUsd' 0)
        runnerMaxUsd                   = $(if ($itemObj.Contains('runnerMaxUsd') -and $null -ne $itemObj['runnerMaxUsd']) { [decimal]$itemObj['runnerMaxUsd'] } else { $null })
        meters                         = @(Get-MapVal $itemObj 'meters' @())
        depItems                       = @($depItems.ToArray())
        depPrs                         = @($depPrs.ToArray())
        source                         = ConvertTo-OrderedCopyLocal -Value $itemObj['source']
        codeHashes                     = ConvertTo-OrderedCopyLocal -Value $itemObj['codeHashes']
        keep                           = @(Get-MapVal $itemObj 'keep' @())
        probeType                      = $(if ($itemObj.Contains('probeType') -and -not [string]::IsNullOrWhiteSpace([string]$itemObj['probeType'])) { [string]$itemObj['probeType'] } else { $null })
    }
    $activeByNumber[$num] = $entry
    $activeItems.Add($entry)
}

# Validate -Items numbers exist in active queue
$requestedItemSet = [System.Collections.Generic.HashSet[int]]::new()
foreach ($reqNum in @($Items)) {
    if (-not $activeByNumber.ContainsKey([int]$reqNum)) {
        throw "Requested -Items entry '$reqNum' was not found in QueueItemsPath."
    }
    [void]$requestedItemSet.Add([int]$reqNum)
}

# Validate repo owner allowlist on ci-unattended for source.repo and codeHashes.sourceRepo
if ($ExecutionSurface -ceq 'ci-unattended') {
    foreach ($it in $activeItems) {
        $srcRepo = [string]$it['source']['repo']
        $srcOwner = ($srcRepo -split '/')[0]
        if (-not $allowedOwnerSet.Contains($srcOwner)) {
            throw "Item $($it['number']) source.repo '$srcRepo' owner '$srcOwner' is not in AllowedRepoOwners."
        }
        $chRepo = [string]$it['codeHashes']['sourceRepo']
        $chOwner = ($chRepo -split '/')[0]
        if (-not $allowedOwnerSet.Contains($chOwner)) {
            throw "Item $($it['number']) codeHashes.sourceRepo '$chRepo' owner '$chOwner' is not in AllowedRepoOwners."
        }
    }
}

# Cycle detection on active item-level numeric dependsOn graph (aborts immediately; never in excludedGroups)
$itemColor = @{}
foreach ($it in $activeItems) {
    $itemColor[[int]$it['number']] = 0
}
$visitItemDfs = {
    param([int]$Node, [scriptblock]$Self)
    $itemColor[$Node] = 1
    $curItem = $activeByNumber[$Node]
    foreach ($depN in @($curItem['depItems'])) {
        if (-not $activeByNumber.ContainsKey($depN)) { continue }
        $c = $itemColor[$depN]
        if ($c -eq 1) {
            throw "Dependency cycle detected involving queue item $Node -> $depN (fail-closed abort)."
        }
        if ($c -eq 0) {
            & $Self $depN $Self
        }
    }
    $itemColor[$Node] = 2
}
foreach ($it in $activeItems) {
    $n = [int]$it['number']
    if ($itemColor[$n] -eq 0) {
        & $visitItemDfs $n $visitItemDfs
    }
}

# Check owner/repo#N PR dependencies (owner allowlist + fail-closed if PrStatusChecker is null)
$prStatusCache = @{}
foreach ($it in $activeItems) {
    foreach ($prRef in @($it['depPrs'])) {
        if ($prRef -cnotmatch '\A([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)#([1-9][0-9]{0,7})\z') {
            throw "Invalid PR dependency reference '$prRef' on item $($it['number'])."
        }
        $prOwner = $Matches[1]
        $prRepo = $Matches[2]
        $prNum = [int]$Matches[3]
        if ($allowedOwnerSet.Count -eq 0 -or -not $allowedOwnerSet.Contains($prOwner)) {
            throw "PR dependency '$prRef' owner '$prOwner' is not in AllowedRepoOwners (fail-closed)."
        }
        if ($null -eq $PrStatusChecker) {
            throw "Item $($it['number']) declares PR dependency '$prRef' but -PrStatusChecker was omitted (fail-closed; never assume merged)."
        }
        if (-not $prStatusCache.ContainsKey($prRef)) {
            $prArg = [psobject]::new($prRef)
            $prArg | Add-Member -NotePropertyName 'pr' -NotePropertyValue $prRef -Force
            $prArg | Add-Member -NotePropertyName 'owner' -NotePropertyValue $prOwner -Force
            $prArg | Add-Member -NotePropertyName 'repo' -NotePropertyValue $prRepo -Force
            $prArg | Add-Member -NotePropertyName 'number' -NotePropertyValue $prNum -Force
            $res = & $PrStatusChecker $prArg
            $isMerged = $false
            if ($res -is [bool]) {
                $isMerged = [bool]$res
            }
            elseif ($null -ne $res) {
                $mVal = Get-MapVal $res 'merged' $null
                if ($null -ne $mVal) {
                    $isMerged = [bool]$mVal
                }
                else {
                    $stateVal = [string](Get-MapVal $res 'state' '')
                    $isMerged = ($stateVal -ieq 'merged')
                }
            }
            $prStatusCache[$prRef] = $isMerged
        }
    }
}

# Group active items by deploymentKey
$itemsByKey = @{}
foreach ($it in ($activeItems | Sort-Object { [int]$_['number'] })) {
    $dk = [string]$it['deploymentKey']
    if (-not $itemsByKey.ContainsKey($dk)) {
        $itemsByKey[$dk] = [System.Collections.Generic.List[object]]::new()
    }
    $itemsByKey[$dk].Add($it)
}

# Sort groups deterministically by (min item number, deploymentKey) and assign G1..Gn
$rawGroupsList = [System.Collections.Generic.List[object]]::new()
foreach ($dk in $itemsByKey.Keys) {
    $grpItems = @($itemsByKey[$dk] | Sort-Object { [int]$_['number'] })
    $minNum = [int]$grpItems[0]['number']
    $rawGroupsList.Add([pscustomobject]@{
        DeploymentKey = $dk
        MinNumber     = $minNum
        Items         = $grpItems
    })
}
$sortedRawGroups = @($rawGroupsList | Sort-Object MinNumber, DeploymentKey)

$seqRank = @{ 'auto' = 0; 'interactive' = 1; 'soak' = 2 }
$seqByRank = @{ 0 = 'auto'; 1 = 'interactive'; 2 = 'soak' }
$priceRank = @{ 'snapshot' = 0; 'live' = 1; 'override' = 2; 'manual' = 3 }
$priceByRank = @{ 0 = 'snapshot'; 1 = 'live'; 2 = 'override'; 3 = 'manual' }
$isDetachedRunner = ($ExecutionSurface -ceq 'ci-unattended' -or $effectiveExecutionMode -ceq 'detached-aci')
$section4Meters = @(
    'natGateway:Standard',
    'natGateway:DataProcessed',
    'privateEndpoint:Standard',
    'privateEndpoint:DataProcessed',
    'privateDnsZone:Zone',
    'privateDns:Queries',
    'acr:StandardDaily',
    'acr:DataTransferGb',
    'automation:JobMinuteOverage',
    'storage:StandardLrsGbMonth',
    'storage:BlobWriteOps10k',
    'logAnalytics:PerGB2018'
)

$priceCacheByRegion = @{}
$resolveRegionPrices = {
    param([string]$TargetRegion, [string[]]$MetersNeeded)
    $cacheKey = "$CloudProfile|$TargetRegion|$($MetersNeeded -join ',')"
    if (-not $priceCacheByRegion.ContainsKey($cacheKey)) {
        $pArgs = @{
            CloudProfile   = $CloudProfile
            Region         = $TargetRegion
            RequiredMeters = @($MetersNeeded)
            SnapshotPath   = $resolvedSnapshotPath
            NowUtc         = $nowUtcNorm
        }
        if ($LivePricing) {
            $pArgs['LivePricing'] = $true
        }
        $priceCacheByRegion[$cacheKey] = Get-RunnerPrices @pArgs
    }
    return $priceCacheByRegion[$cacheKey]
}

$groupsById = @{}
$groupOrderedBuildList = [System.Collections.Generic.List[object]]::new()
$itemToGroupId = @{}
$gIndex = 0

foreach ($rg in $sortedRawGroups) {
    $gIndex++
    $gid = "G$gIndex"
    $grpItems = $rg.Items

    $firstRegion = [string]$grpItems[0]['region']
    $allUnattended = $true
    $maxSeqRank = 0
    $maxPriceRank = 0
    $anyIntraSeq = $false
    $sumEstHours = 0.0
    $maxEstHours = 0.0
    $depItemsSet = [System.Collections.Generic.HashSet[int]]::new()
    $depPrsSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

    foreach ($it in $grpItems) {
        if ([string]$it['region'] -cne $firstRegion) {
            throw "deploymentKey '$($rg.DeploymentKey)' mixes regions ('$firstRegion' vs '$($it['region'])') (fail-closed)."
        }
        $itemToGroupId[[int]$it['number']] = $gid
        if (-not [bool]$it['unattended']) { $allUnattended = $false }
        $sr = $seqRank[[string]$it['sequentialMode']]
        if ($sr -gt $maxSeqRank) { $maxSeqRank = $sr }
        $pr = $priceRank[[string]$it['pricingSource']]
        if ($pr -gt $maxPriceRank) { $maxPriceRank = $pr }
        if ([bool]$it['intraGroupSequential']) { $anyIntraSeq = $true }
        $eh = [double]$it['estimatedHours']
        $sumEstHours += $eh
        if ($eh -gt $maxEstHours) { $maxEstHours = $eh }
        foreach ($dNum in @($it['depItems'])) { [void]$depItemsSet.Add([int]$dNum) }
        foreach ($dPr in @($it['depPrs'])) { [void]$depPrsSet.Add([string]$dPr) }
    }

    $groupSeqMode = $seqByRank[$maxSeqRank]
    $groupPriceSource = $priceByRank[$maxPriceRank]
    $groupEstHours = if ($anyIntraSeq) { [Math]::Round($sumEstHours, 4) } else { [Math]::Round($maxEstHours, 4) }
    $sched = Get-RunnerCascadeSchedule -LaunchTimeUtc $nowUtcNorm -EstimatedHours $groupEstHours
    $deadlineHours = [double]$sched.DeadlineHours
    $plannedCeilingHours = [double]$sched.PlannedCeilingHours

    # Resolve item meters[] and effective rates
    $maxEffectiveHourly = [decimal]0
    $sumEffectiveFixed = [decimal]0
    $sumStandingOverrun = [decimal]0
    $coveredMeterKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $allHaveExplicitRunnerMax = $true
    $maxExplicitRunnerMax = [decimal]0

    foreach ($it in $grpItems) {
        if ($null -eq $it['runnerMaxUsd']) {
            $allHaveExplicitRunnerMax = $false
        }
        elseif ([decimal]$it['runnerMaxUsd'] -gt $maxExplicitRunnerMax) {
            $maxExplicitRunnerMax = [decimal]$it['runnerMaxUsd']
        }

        $meterHourlySum = [decimal]0
        $meterFixedSum = [decimal]0
        $metersNeedingLookup = [System.Collections.Generic.List[string]]::new()
        $meterEntries = @($it['meters'])
        foreach ($m in $meterEntries) {
            $mk = [string]$m['meterKey']
            [void]$coveredMeterKeys.Add($mk)
            $hasExplicitHourly = ($m.Contains('hourlyRateUsd') -and $null -ne $m['hourlyRateUsd'])
            $hasExplicitFixed = ($m.Contains('fixedCostUsd') -and $null -ne $m['fixedCostUsd'])
            if (-not $hasExplicitHourly -and -not $hasExplicitFixed) {
                if (-not $metersNeedingLookup.Contains($mk)) {
                    $metersNeedingLookup.Add($mk)
                }
            }
        }

        $resolvedMeterPrices = $null
        if ($metersNeedingLookup.Count -gt 0) {
            try {
                $resolvedMeterPrices = & $resolveRegionPrices $firstRegion @($metersNeedingLookup.ToArray())
            }
            catch {
                if ($it['pricingSource'] -cne 'manual') {
                    throw
                }
                $resolvedMeterPrices = $null
            }
        }

        foreach ($m in $meterEntries) {
            $mk = [string]$m['meterKey']
            $qty = if ($m.Contains('quantity') -and $null -ne $m['quantity']) { [decimal]$m['quantity'] } else { [decimal]1 }
            $hasExplicitHourly = ($m.Contains('hourlyRateUsd') -and $null -ne $m['hourlyRateUsd'])
            $hasExplicitFixed = ($m.Contains('fixedCostUsd') -and $null -ne $m['fixedCostUsd'])
            if ($hasExplicitHourly -or $hasExplicitFixed) {
                if ($hasExplicitHourly) {
                    $meterHourlySum += ($qty * [decimal]$m['hourlyRateUsd'])
                }
                if ($hasExplicitFixed) {
                    $meterFixedSum += ($qty * [decimal]$m['fixedCostUsd'])
                }
            }
            elseif ($null -ne $resolvedMeterPrices -and $resolvedMeterPrices.Items.Contains($mk)) {
                $pItem = $resolvedMeterPrices.Items[$mk]
                $rp = [decimal]$pItem['retailPrice']
                $pUnit = [string]$pItem['unit']
                if ($pUnit -ieq '1/Month' -or $pUnit -ieq '1 GB/Month') {
                    $meterHourlySum += ($qty * ($rp / [decimal]744))
                }
                elseif ($pUnit -ieq '1/Day') {
                    $meterHourlySum += ($qty * ($rp / [decimal]24))
                }
                elseif ($pUnit -ieq '1 Hour') {
                    $meterHourlySum += ($qty * $rp)
                }
                else {
                    $meterFixedSum += ($qty * $rp)
                }
            }
        }

        $effHourly = if ([decimal]$it['hourlyRateUsd'] -gt 0) { [decimal]$it['hourlyRateUsd'] } else { $meterHourlySum }
        $effFixed = [decimal]$it['fixedCostUsd'] + $meterFixedSum
        if ($effHourly -gt $maxEffectiveHourly) {
            $maxEffectiveHourly = $effHourly
        }
        $sumEffectiveFixed += $effFixed
        $sumStandingOverrun += [decimal]$it['standingAndMonitoringOverrunUsd']
    }

    # Resolve runnerMaxUsd & section 4 runner/networking/automation meters on detached / ci-unattended
    $groupRunnerMaxUsd = [decimal]0
    if ($isDetachedRunner) {
        if ($allHaveExplicitRunnerMax) {
            $groupRunnerMaxUsd = [Math]::Round($maxExplicitRunnerMax, 2, [System.MidpointRounding]::AwayFromZero)
        }
        else {
            $neededRunnerMeters = [System.Collections.Generic.List[string]]::new()
            $neededRunnerMeters.Add('aci:vCpuHour')
            $neededRunnerMeters.Add('aci:MemoryGiBHour')
            foreach ($s4 in $section4Meters) {
                if (-not $coveredMeterKeys.Contains($s4)) {
                    $neededRunnerMeters.Add($s4)
                }
            }
            $runnerPrices = & $resolveRegionPrices $firstRegion @($neededRunnerMeters.ToArray())
            $aciCpuRate = [decimal]$runnerPrices.Items['aci:vCpuHour']['retailPrice']
            $aciMemRate = [decimal]$runnerPrices.Items['aci:MemoryGiBHour']['retailPrice']
            $computedRunnerMax = [Math]::Round(([decimal]$plannedCeilingHours) * ($aciCpuRate + ([decimal]2 * $aciMemRate)), 2, [System.MidpointRounding]::AwayFromZero)
            $groupRunnerMaxUsd = [Math]::Max($computedRunnerMax, $maxExplicitRunnerMax)

            $pHoursDec = [decimal]$plannedCeilingHours
            $s4Overrun = [decimal]0
            if (-not $coveredMeterKeys.Contains('natGateway:Standard')) {
                $s4Overrun += $pHoursDec * [decimal]$runnerPrices.Items['natGateway:Standard']['retailPrice']
            }
            if (-not $coveredMeterKeys.Contains('natGateway:DataProcessed')) {
                $s4Overrun += [decimal]1 * [decimal]$runnerPrices.Items['natGateway:DataProcessed']['retailPrice']
            }
            if (-not $coveredMeterKeys.Contains('privateEndpoint:Standard')) {
                $s4Overrun += [decimal]2 * $pHoursDec * [decimal]$runnerPrices.Items['privateEndpoint:Standard']['retailPrice']
            }
            if (-not $coveredMeterKeys.Contains('privateEndpoint:DataProcessed')) {
                $s4Overrun += [decimal]1 * [decimal]$runnerPrices.Items['privateEndpoint:DataProcessed']['retailPrice']
            }
            if (-not $coveredMeterKeys.Contains('privateDnsZone:Zone')) {
                $s4Overrun += ([Math]::Max([decimal]1, $pHoursDec / [decimal]24) / [decimal]31) * [decimal]$runnerPrices.Items['privateDnsZone:Zone']['retailPrice']
            }
            if (-not $coveredMeterKeys.Contains('privateDns:Queries')) {
                $s4Overrun += [decimal]0.1 * [decimal]$runnerPrices.Items['privateDns:Queries']['retailPrice']
            }
            if (-not $coveredMeterKeys.Contains('acr:StandardDaily')) {
                $acrDays = [decimal][Math]::Max(1, [Math]::Ceiling($plannedCeilingHours / 24.0))
                $s4Overrun += $acrDays * [decimal]$runnerPrices.Items['acr:StandardDaily']['retailPrice']
            }
            if (-not $coveredMeterKeys.Contains('acr:DataTransferGb')) {
                $s4Overrun += [decimal]1 * [decimal]$runnerPrices.Items['acr:DataTransferGb']['retailPrice']
            }
            if (-not $coveredMeterKeys.Contains('automation:JobMinuteOverage')) {
                $s4Overrun += [decimal]10 * [decimal]$runnerPrices.Items['automation:JobMinuteOverage']['retailPrice']
            }
            if (-not $coveredMeterKeys.Contains('storage:StandardLrsGbMonth')) {
                $guardHours = [Math]::Max($pHoursDec, [decimal]2160)
                $s4Overrun += [decimal]12 * ($guardHours / [decimal]744) * [decimal]$runnerPrices.Items['storage:StandardLrsGbMonth']['retailPrice']
            }
            if (-not $coveredMeterKeys.Contains('storage:BlobWriteOps10k')) {
                $s4Overrun += [decimal]2 * [decimal]$runnerPrices.Items['storage:BlobWriteOps10k']['retailPrice']
            }
            if (-not $coveredMeterKeys.Contains('logAnalytics:PerGB2018')) {
                $s4Overrun += [decimal]0.05 * [decimal]$runnerPrices.Items['logAnalytics:PerGB2018']['retailPrice']
            }
            $sumStandingOverrun += $s4Overrun
        }
    }
    elseif ($allHaveExplicitRunnerMax) {
        $groupRunnerMaxUsd = [Math]::Round($maxExplicitRunnerMax, 2, [System.MidpointRounding]::AwayFromZero)
    }

    $estimateUsd = [Math]::Round(($maxEffectiveHourly * [decimal]$groupEstHours) + $sumEffectiveFixed, 2, [System.MidpointRounding]::AwayFromZero)
    $approvedCeilingUsd = [Math]::Round(($maxEffectiveHourly * [decimal]$plannedCeilingHours) + $sumEffectiveFixed + $groupRunnerMaxUsd + $sumStandingOverrun, 2, [System.MidpointRounding]::AwayFromZero)

    $itemRefs = [System.Collections.Generic.List[object]]::new()
    foreach ($it in $grpItems) {
        $ref = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $ref['number'] = [int]$it['number']
        $ref['source'] = ConvertTo-OrderedCopyLocal -Value $it['source']
        $ref['codeHashes'] = ConvertTo-OrderedCopyLocal -Value $it['codeHashes']
        $ref['estimatedHours'] = [double]$it['estimatedHours']
        if (@($it['keep']).Count -gt 0) {
            $ref['keep'] = [string[]]@($it['keep'])
        }
        if ($null -ne $it['probeType']) {
            $ref['probeType'] = [string]$it['probeType']
        }
        $itemRefs.Add($ref)
    }

    $sortedDepItems = @($depItemsSet | Sort-Object)
    $sortedDepPrs = @($depPrsSet | Sort-Object)

    $grpState = [ordered]@{
        groupId              = $gid
        deploymentKey        = $rg.DeploymentKey
        minItemNumber        = $rg.MinNumber
        items                = @($itemRefs.ToArray())
        rawItems             = $grpItems
        region               = $firstRegion
        unattended           = $allUnattended
        sequentialMode       = $groupSeqMode
        pricingSource        = $groupPriceSource
        intraGroupSequential = $anyIntraSeq
        dependsOnItems       = @($sortedDepItems)
        dependsOnGroups      = @()
        dependsOnPrs         = @($sortedDepPrs)
        groupEstimatedHours  = $groupEstHours
        deadlineHours        = $deadlineHours
        plannedCeilingHours  = $plannedCeilingHours
        estimateUsd          = [double]$estimateUsd
        runnerMaxUsd         = [double]$groupRunnerMaxUsd
        approvedCeilingUsd   = [double]$approvedCeilingUsd
        hasUnmetDep          = $false
        hasUnmergedPr        = $false
        excludedReasons      = [System.Collections.Generic.List[string]]::new()
    }
    $groupsById[$gid] = $grpState
    $groupOrderedBuildList.Add($grpState)
}

# Resolve dependsOnGroups and check unmet / unmerged PR dependencies
foreach ($g in $groupOrderedBuildList) {
    $depGrpSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($dNum in @($g['dependsOnItems'])) {
        if ($doneItemNumbers.Contains($dNum)) {
            continue
        }
        if ($itemToGroupId.ContainsKey($dNum)) {
            $targetGid = $itemToGroupId[$dNum]
            if ($targetGid -cne $g['groupId']) {
                [void]$depGrpSet.Add($targetGid)
            }
        }
        else {
            $g['hasUnmetDep'] = $true
        }
    }
    $g['dependsOnGroups'] = @($depGrpSet | Sort-Object)

    foreach ($prRef in @($g['dependsOnPrs'])) {
        if (-not [bool]$prStatusCache[$prRef]) {
            $g['hasUnmergedPr'] = $true
        }
    }
}

# Cycle detection on group-level dependsOnGroups graph (fail-closed abort; never emit cycles into excludedGroups)
$grpColor = @{}
foreach ($g in $groupOrderedBuildList) {
    $grpColor[$g['groupId']] = 0
}
$visitGrpDfs = {
    param([string]$Gid, [scriptblock]$Self)
    $grpColor[$Gid] = 1
    $curG = $groupsById[$Gid]
    foreach ($depGid in @($curG['dependsOnGroups'])) {
        $c = $grpColor[$depGid]
        if ($c -eq 1) {
            throw "Cross-group dependency cycle detected involving group '$Gid' -> '$depGid' (fail-closed abort)."
        }
        if ($c -eq 0) {
            & $Self $depGid $Self
        }
    }
    $grpColor[$Gid] = 2
}
foreach ($g in $groupOrderedBuildList) {
    $gid = $g['groupId']
    if ($grpColor[$gid] -eq 0) {
        & $visitGrpDfs $gid $visitGrpDfs
    }
}

# Enforce -Items rules: cannot bypass unmerged PRs, unmet dependsOn, or ci-unattended eligibility rules
if ($requestedItemSet.Count -gt 0) {
    foreach ($g in $groupOrderedBuildList) {
        $pickedHere = (@($g['rawItems'] | Where-Object { $requestedItemSet.Contains([int]$_['number']) }).Count -gt 0)
        if (-not $pickedHere) { continue }

        if ($g['hasUnmetDep']) {
            throw "-Items cannot bypass unmet dependsOn on group '$($g['groupId'])'."
        }
        if ($g['hasUnmergedPr']) {
            throw "-Items cannot bypass unmerged PR dependency on group '$($g['groupId'])'."
        }
        foreach ($dNum in @($g['dependsOnItems'])) {
            if (-not $doneItemNumbers.Contains($dNum) -and -not $requestedItemSet.Contains($dNum)) {
                throw "-Items cannot bypass unmet dependsOn item $dNum required by group '$($g['groupId'])'."
            }
        }
        if ($ExecutionSurface -ceq 'ci-unattended') {
            if (-not [bool]$g['unattended']) {
                throw "-Items cannot include non-unattended group '$($g['groupId'])' on ci-unattended."
            }
            if ($g['sequentialMode'] -cne 'auto') {
                throw "-Items cannot include sequentialMode '$($g['sequentialMode'])' group '$($g['groupId'])' on ci-unattended."
            }
            if ($g['pricingSource'] -ceq 'manual') {
                throw "-Items cannot include manual-priced group '$($g['groupId'])' on ci-unattended."
            }
        }
    }
}

# Apply initial eligibility + RunCapUsd filters
$eligibleGroups = [System.Collections.Generic.List[object]]::new()
$excludedMap = @{}

$addExcludeReason = {
    param($Grp, [string]$Reason)
    if (-not $Grp['excludedReasons'].Contains($Reason)) {
        [void]$Grp['excludedReasons'].Add($Reason)
    }
    $excludedMap[$Grp['groupId']] = $Grp
}

foreach ($g in $groupOrderedBuildList) {
    $pickedByItems = ($requestedItemSet.Count -gt 0 -and @($g['rawItems'] | Where-Object { $requestedItemSet.Contains([int]$_['number']) }).Count -gt 0)
    if ($requestedItemSet.Count -gt 0 -and -not $pickedByItems) {
        & $addExcludeReason $g 'not-selected-in-items'
        continue
    }

    if ($ExecutionSurface -ceq 'ci-unattended') {
        if (-not [bool]$g['unattended']) { & $addExcludeReason $g 'not-unattended' }
        if ($g['sequentialMode'] -ceq 'interactive') { & $addExcludeReason $g 'non-auto-interactive' }
        if ($g['sequentialMode'] -ceq 'soak') { & $addExcludeReason $g 'non-auto-soak' }
        if ($g['pricingSource'] -ceq 'manual') { & $addExcludeReason $g 'manual-pricing-ci-forbidden' }
    }
    else {
        if ($g['sequentialMode'] -ceq 'interactive' -and -not $IncludeInteractive -and -not $pickedByItems) {
            & $addExcludeReason $g 'non-auto-interactive'
        }
        if ($g['sequentialMode'] -ceq 'soak' -and -not $IncludeSoak -and -not $pickedByItems) {
            & $addExcludeReason $g 'non-auto-soak'
        }
    }

    if ($g['hasUnmergedPr']) { & $addExcludeReason $g 'unmerged-pr-dependency' }
    if ($g['hasUnmetDep']) { & $addExcludeReason $g 'unmet-dependency' }
    if ([decimal]$g['approvedCeilingUsd'] -gt $RunCapUsd) { & $addExcludeReason $g 'exceeds-run-cap' }

    if ($g['excludedReasons'].Count -eq 0) {
        $eligibleGroups.Add($g)
    }
}

# Propagate excluded-dependency iteratively to fixed point
$propagateExcluded = {
    $changed = $true
    while ($changed) {
        $changed = $false
        $nextEligible = [System.Collections.Generic.List[object]]::new()
        foreach ($eg in $eligibleGroups) {
            $hasExcludedDep = $false
            foreach ($depGid in @($eg['dependsOnGroups'])) {
                if ($excludedMap.ContainsKey($depGid)) {
                    $hasExcludedDep = $true
                    break
                }
            }
            if ($hasExcludedDep) {
                & $addExcludeReason $eg 'excluded-dependency'
                $changed = $true
            }
            else {
                $nextEligible.Add($eg)
            }
        }
        $eligibleGroups.Clear()
        foreach ($ne in $nextEligible) { $eligibleGroups.Add($ne) }
    }
}
& $propagateExcluded

# Topological packing under min(sessionCapUsd, monthlyRemainingUsd), MaxSessionHours, and MaxGroups
$effectiveBudgetUsd = [Math]::Min($effectiveSessionCapUsd, $monthlyRemainingUsd)
$packedGroups = [System.Collections.Generic.List[object]]::new()
$packedIdSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
$remainingPool = [System.Collections.Generic.List[object]]::new()
foreach ($eg in $eligibleGroups) { $remainingPool.Add($eg) }

$usedUsd = [decimal]0
$usedHours = 0.0

while ($remainingPool.Count -gt 0) {
    if ($packedGroups.Count -ge $effectiveMaxGroups) {
        break
    }

    if ($CheapestFirst) {
        $bestCandidate = $null
        $bestClosure = $null
        $bestClosureCost = [decimal]::MaxValue
        $bestClosureHours = [double]::MaxValue

        foreach ($cand in $remainingPool) {
            # Collect unscheduled topological closure of $cand inside $remainingPool
            $closureSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $closureList = [System.Collections.Generic.List[object]]::new()
            $collectAncestors = {
                param([string]$TargetId, [scriptblock]$Self)
                if ($packedIdSet.Contains($TargetId) -or $closureSet.Contains($TargetId)) { return }
                $node = $groupsById[$TargetId]
                foreach ($depId in @($node['dependsOnGroups'])) {
                    & $Self $depId $Self
                }
                [void]$closureSet.Add($TargetId)
                $closureList.Add($node)
            }
            & $collectAncestors $cand['groupId'] $collectAncestors

            $closureUsd = [decimal]0
            $closureHours = 0.0
            foreach ($cn in $closureList) {
                $closureUsd += [decimal]$cn['approvedCeilingUsd']
                $closureHours += [double]$cn['plannedCeilingHours']
            }

            $fitsCount = (($packedGroups.Count + $closureList.Count) -le $effectiveMaxGroups)
            $fitsUsd = (($usedUsd + $closureUsd) -le $effectiveBudgetUsd)
            $fitsHours = (($usedHours + $closureHours) -le $effectiveMaxSessionHours)
            if (-not ($fitsCount -and $fitsUsd -and $fitsHours)) {
                continue
            }

            $isBetter = $false
            if ($null -eq $bestCandidate) {
                $isBetter = $true
            }
            elseif ($closureUsd -lt $bestClosureCost) {
                $isBetter = $true
            }
            elseif ($closureUsd -eq $bestClosureCost) {
                if ($closureHours -lt $bestClosureHours) {
                    $isBetter = $true
                }
                elseif ($closureHours -eq $bestClosureHours -and [int]$cand['minItemNumber'] -lt [int]$bestCandidate['minItemNumber']) {
                    $isBetter = $true
                }
            }

            if ($isBetter) {
                $bestCandidate = $cand
                $bestClosure = $closureList
                $bestClosureCost = $closureUsd
                $bestClosureHours = $closureHours
            }
        }

        if ($null -eq $bestCandidate) {
            break
        }

        foreach ($cn in $bestClosure) {
            $packedGroups.Add($cn)
            [void]$packedIdSet.Add($cn['groupId'])
            $usedUsd += [decimal]$cn['approvedCeilingUsd']
            $usedHours += [double]$cn['plannedCeilingHours']
        }
        $nextPool = [System.Collections.Generic.List[object]]::new()
        foreach ($rp in $remainingPool) {
            if (-not $packedIdSet.Contains($rp['groupId'])) {
                $nextPool.Add($rp)
            }
        }
        $remainingPool = $nextPool
    }
    else {
        $readyList = @(
            $remainingPool |
                Where-Object {
                    $allDepsPacked = $true
                    foreach ($depGid in @($_['dependsOnGroups'])) {
                        if (-not $packedIdSet.Contains($depGid)) {
                            $allDepsPacked = $false
                            break
                        }
                    }
                    return $allDepsPacked
                } |
                Sort-Object { [int]$_['minItemNumber'] }, { [string]$_['groupId'] }
        )

        if ($readyList.Count -eq 0) {
            break
        }

        $picked = $null
        foreach ($cand in $readyList) {
            $fitsUsd = (($usedUsd + [decimal]$cand['approvedCeilingUsd']) -le $effectiveBudgetUsd)
            $fitsHours = (($usedHours + [double]$cand['plannedCeilingHours']) -le $effectiveMaxSessionHours)
            if ($fitsUsd -and $fitsHours) {
                $picked = $cand
                break
            }
        }

        if ($null -eq $picked) {
            break
        }

        $packedGroups.Add($picked)
        [void]$packedIdSet.Add($picked['groupId'])
        $usedUsd += [decimal]$picked['approvedCeilingUsd']
        $usedHours += [double]$picked['plannedCeilingHours']

        $nextPool = [System.Collections.Generic.List[object]]::new()
        foreach ($rp in $remainingPool) {
            if (-not $packedIdSet.Contains($rp['groupId'])) {
                $nextPool.Add($rp)
            }
        }
        $remainingPool = $nextPool
    }
}

# Classify unpacked remainingPool items into excludedGroups with explicit reasons
$capChanged = $true
while ($capChanged) {
    $capChanged = $false
    $stillLeft = [System.Collections.Generic.List[object]]::new()
    foreach ($rem in $remainingPool) {
        $hasExclDep = $false
        foreach ($depGid in @($rem['dependsOnGroups'])) {
            if ($excludedMap.ContainsKey($depGid)) {
                $hasExclDep = $true
                break
            }
        }
        if ($hasExclDep) {
            & $addExcludeReason $rem 'excluded-dependency'
            $capChanged = $true
        }
        else {
            $stillLeft.Add($rem)
        }
    }
    $remainingPool = $stillLeft
}

foreach ($rem in $remainingPool) {
    $hasExclDep = $false
    foreach ($depGid in @($rem['dependsOnGroups'])) {
        if ($excludedMap.ContainsKey($depGid)) {
            $hasExclDep = $true
            break
        }
    }
    if ($hasExclDep) {
        & $addExcludeReason $rem 'excluded-dependency'
    }
    elseif ($packedGroups.Count -ge $effectiveMaxGroups) {
        & $addExcludeReason $rem 'exceeds-max-groups'
    }
    elseif (($usedHours + [double]$rem['plannedCeilingHours']) -gt $effectiveMaxSessionHours) {
        & $addExcludeReason $rem 'exceeds-max-session-hours'
    }
    elseif (($usedUsd + [decimal]$rem['approvedCeilingUsd']) -gt $monthlyRemainingUsd) {
        & $addExcludeReason $rem 'exceeds-monthly-remaining'
    }
    elseif (($usedUsd + [decimal]$rem['approvedCeilingUsd']) -gt $effectiveSessionCapUsd) {
        & $addExcludeReason $rem 'exceeds-session-cap'
    }
    else {
        & $addExcludeReason $rem 'excluded-dependency'
    }
}

# Final transitive excluded-dependency pass in case a cap exclusion blocked a downstream group
$finalExclPass = $true
while ($finalExclPass) {
    $finalExclPass = $false
    foreach ($g in $groupOrderedBuildList) {
        if (-not $excludedMap.ContainsKey($g['groupId'])) { continue }
        foreach ($depGid in @($g['dependsOnGroups'])) {
            if ($excludedMap.ContainsKey($depGid) -and -not $g['excludedReasons'].Contains('excluded-dependency') -and -not $g['excludedReasons'].Contains('exceeds-run-cap')) {
                if ($g['excludedReasons'].Count -eq 1 -and $g['excludedReasons'][0] -in @('exceeds-session-cap', 'exceeds-monthly-remaining', 'exceeds-max-session-hours', 'exceeds-max-groups')) {
                    $g['excludedReasons'].Clear()
                    [void]$g['excludedReasons'].Add('excluded-dependency')
                    $finalExclPass = $true
                }
            }
        }
    }
}

$orderedGroupOutputs = [System.Collections.Generic.List[object]]::new()
$totalEstimateDec = [decimal]0
$totalCeilingDec = [decimal]0

foreach ($pg in $packedGroups) {
    $gOut = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $gOut['groupId'] = [string]$pg['groupId']
    $gOut['items'] = @($pg['items'])
    $gOut['deploymentKey'] = [string]$pg['deploymentKey']
    $gOut['region'] = [string]$pg['region']
    $gOut['unattended'] = [bool]$pg['unattended']
    $gOut['sequentialMode'] = [string]$pg['sequentialMode']
    $gOut['pricingSource'] = [string]$pg['pricingSource']
    $gOut['dependsOnItems'] = @($pg['dependsOnItems'])
    $gOut['dependsOnGroups'] = @($pg['dependsOnGroups'])
    if (@($pg['dependsOnPrs']).Count -gt 0) {
        $gOut['dependsOnPrs'] = @($pg['dependsOnPrs'])
    }
    if ([bool]$pg['intraGroupSequential']) {
        $gOut['intraGroupSequential'] = $true
    }
    $gOut['groupEstimatedHours'] = [double]$pg['groupEstimatedHours']
    $gOut['deadlineHours'] = [double]$pg['deadlineHours']
    $gOut['plannedCeilingHours'] = [double]$pg['plannedCeilingHours']
    $gOut['estimateUsd'] = [double]$pg['estimateUsd']
    $gOut['runnerMaxUsd'] = [double]$pg['runnerMaxUsd']
    $gOut['approvedCeilingUsd'] = [double]$pg['approvedCeilingUsd']
    $orderedGroupOutputs.Add($gOut)

    $totalEstimateDec += [decimal]$pg['estimateUsd']
    $totalCeilingDec += [decimal]$pg['approvedCeilingUsd']
}

$excludedGroupOutputs = [System.Collections.Generic.List[object]]::new()
foreach ($g in $groupOrderedBuildList) {
    if (-not $excludedMap.ContainsKey($g['groupId'])) { continue }
    $exOut = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $exOut['groupId'] = [string]$g['groupId']
    $exOut['deploymentKey'] = [string]$g['deploymentKey']
    $exOut['items'] = @($g['items'])
    $exOut['approvedCeilingUsd'] = [double]$g['approvedCeilingUsd']
    $exOut['reasons'] = @($g['excludedReasons'].ToArray())
    $excludedGroupOutputs.Add($exOut)
}

$capsObj = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$capsObj['runCapUsd'] = [double][Math]::Round($RunCapUsd, 2, [System.MidpointRounding]::AwayFromZero)
$capsObj['sessionCapUsd'] = [double]$effectiveSessionCapUsd
$capsObj['monthlyCapUsd'] = [double][Math]::Round($MonthlyCapUsd, 2, [System.MidpointRounding]::AwayFromZero)
$capsObj['settledMonthToDateUsd'] = [double][Math]::Round($SettledMonthToDateUsd, 2, [System.MidpointRounding]::AwayFromZero)
$capsObj['unbilledLast72hUsd'] = [double][Math]::Round($UnbilledLast72hUsd, 2, [System.MidpointRounding]::AwayFromZero)
$capsObj['monthlyRemainingUsd'] = [double]$monthlyRemainingUsd

$manifest = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$manifest['schema'] = 'sandbox-queue-batch/v1'
$manifest['batchId'] = $effectiveBatchId
$manifest['targetSandbox'] = $TargetSandbox
$manifest['executionSurface'] = $ExecutionSurface
$manifest['guardBackend'] = $GuardBackend
$manifest['cloudProfile'] = $CloudProfile
$manifest['guardTopology'] = $GuardTopology
$manifest['tenantId'] = $TenantId.ToLowerInvariant()
$manifest['guardSubscriptionId'] = $GuardSubscriptionId.ToLowerInvariant()
$manifest['targetSubscriptionId'] = $TargetSubscriptionId.ToLowerInvariant()
$manifest['runnerCommit'] = $RunnerCommit
if (-not [string]::IsNullOrWhiteSpace($ContainerImageDigest)) {
    $manifest['containerImageDigest'] = $ContainerImageDigest
}
if ($AllowedRepoOwners.Count -gt 0) {
    $manifest['allowedRepoOwners'] = @($AllowedRepoOwners)
}
if ($null -ne $airGapProfile) {
    $manifest['airGapProfile'] = ConvertTo-OrderedCopyLocal -Value $airGapProfile
}
$manifest['maxSessionHours'] = [double]$effectiveMaxSessionHours
$manifest['maxGroups'] = [int]$effectiveMaxGroups
$manifest['caps'] = $capsObj
$manifest['orderedGroups'] = @($orderedGroupOutputs.ToArray())
$manifest['excludedGroups'] = @($excludedGroupOutputs.ToArray())
$manifest['totalEstimateUsd'] = [double][Math]::Round($totalEstimateDec, 2, [System.MidpointRounding]::AwayFromZero)
$manifest['totalCeilingUsd'] = [double][Math]::Round($totalCeilingDec, 2, [System.MidpointRounding]::AwayFromZero)
$manifest['createdAtUtc'] = $nowUtcNorm.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)

$digests = Get-RunnerQueueBatchDigests -QueueBatchObject $manifest
$manifest['batchEstimateDigest'] = [string]$digests.BatchEstimateDigest
$manifest['batchHash'] = [string]$digests.BatchHash

[void](Test-RunnerJsonSchema -Data $manifest -Schema $batchSchema -RootSchema $batchSchema -ThrowOnError)

$resolvedOutFile = $null
if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    if ($OutputPath.EndsWith('.json', [System.StringComparison]::OrdinalIgnoreCase)) {
        $resolvedOutFile = $OutputPath
    }
    else {
        $resolvedOutFile = Join-Path $OutputPath "$effectiveBatchId.queue-batch.json"
    }
}
elseif (-not $PassThru) {
    $resolvedOutFile = Join-Path (Get-Location).Path "$effectiveBatchId.queue-batch.json"
}

if (-not [string]::IsNullOrWhiteSpace($resolvedOutFile)) {
    $canonical = ConvertTo-RunnerCanonicalJson -InputObject $manifest
    Write-Utf8NoBomLfFile -FilePath $resolvedOutFile -Content ($canonical + "`n")

    $mdPath = [System.IO.Path]::ChangeExtension($resolvedOutFile, '.md')
    $totalCeilingStr = ([decimal]$manifest['totalCeilingUsd']).ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture)
    $mdLines = [System.Collections.Generic.List[string]]::new()
    $mdLines.Add("# Sandbox Queue Batch $effectiveBatchId")
    $mdLines.Add('')
    $mdLines.Add("- Target sandbox: ``$TargetSandbox``")
    $mdLines.Add("- Surface: ``$ExecutionSurface`` (backend: ``$GuardBackend``, cloud: ``$CloudProfile``)")
    $mdLines.Add("- Ordered groups: $($orderedGroupOutputs.Count) / Excluded groups: $($excludedGroupOutputs.Count)")
    $mdLines.Add("- Total estimate (informational): `$$(([decimal]$manifest['totalEstimateUsd']).ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture))")
    $mdLines.Add("- Total ceiling (go batch bound): ``go batch $effectiveBatchId `$$totalCeilingStr`` (single-quote in PowerShell)")
    $mdLines.Add('')
    if ($orderedGroupOutputs.Count -gt 0) {
        $mdLines.Add('| Group | DeploymentKey | Mode | Pricing | Ceiling Hours | Ceiling USD |')
        $mdLines.Add('| --- | --- | --- | --- | ---: | ---: |')
        foreach ($og in $orderedGroupOutputs) {
            $mdLines.Add("| $($og['groupId']) | $($og['deploymentKey']) | $($og['sequentialMode']) | $($og['pricingSource']) | $($og['plannedCeilingHours']) | `$$(([decimal]$og['approvedCeilingUsd']).ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture)) |")
        }
        $mdLines.Add('')
    }
    if ($excludedGroupOutputs.Count -gt 0) {
        $mdLines.Add('## Excluded Groups')
        $mdLines.Add('')
        foreach ($eg in $excludedGroupOutputs) {
            $mdLines.Add("- $($eg['groupId']) ($($eg['deploymentKey'])): $($eg['reasons'] -join ', ')")
        }
        $mdLines.Add('')
    }
    Write-Utf8NoBomLfFile -FilePath $mdPath -Content (($mdLines -join "`n") + "`n")
}

if ($PassThru) {
    return $manifest
}
