#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Creates a validated benchmark-batch/v1 manifest with separate batch and SUT estimate digests.

.DESCRIPTION
Builds a benchmark-batch/v1 batch manifest from group definitions, prices all required Wave 1/2
runner and fleet meters using the pinned Azure Retail Prices snapshot (or opt-in -LivePricing on
Commercial clouds), computes the 4-layer cascade schedule, sets per-group runnerMaxUsd strictly for
detached-aci groups (omitting it for local groups), keeps sutEstimateDigest separate from
batchEstimateDigest, and writes UTF-8 no-BOM JSON validated against contracts/benchmark-batch.schema.json.

.PARAMETER BatchId
Immutable batch identifier matching ^b[0-9]{8}-[0-9]{4}(?:-[a-z0-9._-]{1,24})?$.

.PARAMETER ExecutionMode
Control-plane execution mode ('local' or 'detached-aci'). Defaults to 'local'.

.PARAMETER GuardTopology
Guard/recorder placement topology ('single-sub' or 'two-sub'). Defaults to 'two-sub'.

.PARAMETER AllowSingleSubSubscriptionScope
Opt-in allowing subscription-scope chained FederalAVD execution in single-sub mode (requires Policy Deny in P8).

.PARAMETER CloudProfile
Target Azure cloud profile ('commercial', 'usgov', 'ussec', or 'usnat'). Defaults to 'commercial'.

.PARAMETER GuardSubscriptionId
Standing guard subscription GUID hosting rg-avdbm-guard.

.PARAMETER TargetSubscriptionId
Target lab subscription GUID hosting avd-bm-batch-* and lab resources.

.PARAMETER RunnerCommit
Exact pinned 40-character lowercase hexadecimal commit SHA of avd-benchmark.

.PARAMETER ContainerImageDigest
Digest-pinned ACI container image reference (required when ExecutionMode is 'detached-aci').

.PARAMETER MaxDriverVms
Maximum concurrent Driver VMs allowed for the batch (1..100). Defaults to 4.

.PARAMETER GroupsJsonPath
Path to a JSON file containing the batch group array (or an object with a 'groups' property).

.PARAMETER AllowedRepoOwners
Optional allowlist of trusted repository owners/organizations referenced in codeHashes.sourceRepo.

.PARAMETER AirGapProfilePath
Path to an air-gapped cloud endpoint profile JSON file (mandatory for ussec and usnat).

.PARAMETER HandoffPath
Optional path to a federalavd-handoff/v1 JSON file whose SHA-256 is recorded in handoffRef.

.PARAMETER LifecycleChainPath
Optional path to a lifecycleChain JSON object for chained Invoke-FederalAvdDeploy.ps1 execution.

.PARAMETER SutConfigPath
Optional path to a resolved FederalAVD deploy-config/v1 or deploy-config/v2 JSON used to compute sutEstimateDigest.

.PARAMETER SutWrittenCostEstimatePath
Optional path to a FederalAVD written-cost-estimate/v2 JSON used to compute sutEstimateDigest and sutEstimateUsd.

.PARAMETER LivePricing
Opt-in flag to query live Azure Retail Prices API (permitted strictly on commercial clouds).

.PARAMETER SnapshotPath
Optional override path to runner-retail-prices.snapshot.json.

.PARAMETER ExternalPricingSidecarPath
Optional path to an external pricing sidecar JSON file recorded as additive audit metadata.

.PARAMETER OutputPath
Output file path (or directory) where the benchmark-batch/v1 JSON is written.

.PARAMETER PassThru
Return the validated batch manifest object to the pipeline.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('\Ab[0-9]{8}-[0-9]{4}(?:-[a-z0-9._-]{1,24})?\z')]
    [string]$BatchId,

    [Parameter()]
    [ValidateSet('local', 'detached-aci')]
    [string]$ExecutionMode = 'local',

    [Parameter()]
    [ValidateSet('single-sub', 'two-sub')]
    [string]$GuardTopology = 'two-sub',

    [Parameter()]
    [switch]$AllowSingleSubSubscriptionScope,

    [Parameter()]
    [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
    [string]$CloudProfile = 'commercial',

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
    [string]$ContainerImageDigest,

    [Parameter()]
    [ValidateRange(1, 100)]
    [int]$MaxDriverVms = 4,

    [Parameter(Mandatory)]
    [string]$GroupsJsonPath,

    [Parameter()]
    [string[]]$AllowedRepoOwners = @(),

    [Parameter()]
    [string]$AirGapProfilePath,

    [Parameter()]
    [string]$HandoffPath,

    [Parameter()]
    [string]$LifecycleChainPath,

    [Parameter()]
    [string]$SutConfigPath,

    [Parameter()]
    [string]$SutWrittenCostEstimatePath,

    [Parameter()]
    [switch]$LivePricing,

    [Parameter()]
    [string]$SnapshotPath,

    [Parameter()]
    [string]$ExternalPricingSidecarPath,

    [Parameter()]
    [string]$OutputPath,

    [Parameter()]
    [switch]$PassThru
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

function ConvertTo-OrderedCopy {
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Collections.IDictionary]) {
        $dict = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        foreach ($k in $Value.Keys) {
            $val = $Value[$k]
            if ($val -is [System.Collections.IEnumerable] -and $val -isnot [string] -and $val -isnot [System.Collections.IDictionary]) {
                $arrList = [System.Collections.Generic.List[object]]::new()
                foreach ($el in $val) {
                    $arrList.Add((ConvertTo-OrderedCopy -Value $el))
                }
                $dict["$k"] = $arrList.ToArray()
            }
            else {
                $dict["$k"] = ConvertTo-OrderedCopy -Value $val
            }
        }
        return $dict
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) {
            $list.Add((ConvertTo-OrderedCopy -Value $item))
        }
        return ,([object[]]$list.ToArray())
    }
    return $Value
}

function Write-Utf8NoBomFile {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$Content
    )
    $parent = Split-Path -Parent $FilePath
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
    $item = Get-Item -LiteralPath $parent -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to write inside reparse point directory: $parent"
    }
    if (Test-Path -LiteralPath $FilePath) {
        $existing = Get-Item -LiteralPath $FilePath -Force
        if ($existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Refusing to overwrite reparse point file: $FilePath"
        }
    }
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $normalized = $Content.Replace("`r`n", "`n")
    [System.IO.File]::WriteAllText($FilePath, $normalized, $utf8NoBom)
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$batchSchemaPath = Join-Path $repoRoot 'contracts\benchmark-batch.schema.json'
if (-not (Test-Path -LiteralPath $batchSchemaPath -PathType Leaf)) {
    throw "Missing required schema contract: $batchSchemaPath"
}
$batchSchema = Read-RunnerJsonSafe -Path $batchSchemaPath

if ($GuardTopology -eq 'two-sub' -and $GuardSubscriptionId.Equals($TargetSubscriptionId, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'two-sub guardTopology requires GuardSubscriptionId to differ from TargetSubscriptionId.'
}

if ($ExecutionMode -eq 'detached-aci') {
    if ([string]::IsNullOrWhiteSpace($ContainerImageDigest)) {
        throw 'ContainerImageDigest is required when ExecutionMode is detached-aci.'
    }
    if ($ContainerImageDigest -notmatch '^[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$') {
        throw "ContainerImageDigest must be digest-pinned (@sha256:<64-hex>): $ContainerImageDigest"
    }
}
elseif (-not [string]::IsNullOrWhiteSpace($ContainerImageDigest)) {
    if ($ContainerImageDigest -notmatch '^[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$') {
        throw "ContainerImageDigest must be digest-pinned (@sha256:<64-hex>): $ContainerImageDigest"
    }
}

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

$rawGroups = Read-RunnerJsonSafe -Path $GroupsJsonPath
$groupsList = $null
if ($rawGroups -is [System.Collections.IDictionary] -and $rawGroups.Contains('groups')) {
    $groupsList = @($rawGroups['groups'])
}
elseif ($rawGroups -is [System.Collections.IEnumerable] -and $rawGroups -isnot [string]) {
    $groupsList = @($rawGroups)
}
else {
    throw 'GroupsJsonPath must contain a JSON array of groups or an object with a groups array.'
}

if ($groupsList.Count -lt 1 -or $groupsList.Count -gt 32) {
    throw "Groups count ($($groupsList.Count)) must be between 1 and 32."
}

$normalizedGroups = [System.Collections.Generic.List[object]]::new()
$requiredMetersSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
$regionsSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

foreach ($g in $groupsList) {
    $groupDict = ConvertTo-OrderedCopy -Value $g
    if ($groupDict -isnot [System.Collections.IDictionary]) {
        throw 'Each entry in groups must be a JSON object.'
    }
    $groupId = [string](Get-MapValue $groupDict 'groupId' '')
    $region = [string](Get-MapValue $groupDict 'region' '')
    $estHours = [double](Get-MapValue $groupDict 'estimatedHours' 0)
    if ($estHours -le 0 -or $estHours -gt 168) {
        throw "Group '$groupId' estimatedHours ($estHours) must be in (0, 168]."
    }
    if ([string]::IsNullOrWhiteSpace($region)) {
        throw "Group '$groupId' must declare a non-empty region."
    }
    [void]$regionsSet.Add($region)

    $trialParams = Get-MapValue $groupDict 'trialParams'
    if ($null -eq $trialParams) {
        throw "Group '$groupId' is missing trialParams."
    }
    $driverCount = [int](Get-MapValue $trialParams 'driverCount' 0)
    if ($driverCount -lt 1 -or $driverCount -gt $MaxDriverVms) {
        throw "Group '$groupId' driverCount ($driverCount) exceeds MaxDriverVms ($MaxDriverVms) or is < 1."
    }
    $driverSku = [string](Get-MapValue $trialParams 'driverVmSku' '')
    if ([string]::IsNullOrWhiteSpace($driverSku)) {
        throw "Group '$groupId' is missing trialParams.driverVmSku."
    }
    [void]$requiredMetersSet.Add("vm:$driverSku")
    [void]$requiredMetersSet.Add('disk:P10_LRS')

    $requiresSidecar = [bool](Get-MapValue $trialParams 'requiresSidecar' $false)
    if ($requiresSidecar) {
        $sidecarSku = [string](Get-MapValue $trialParams 'sidecarVmSku' 'Standard_B2s')
        if ([string]::IsNullOrWhiteSpace($sidecarSku)) {
            $sidecarSku = 'Standard_B2s'
        }
        [void]$requiredMetersSet.Add("vm:$sidecarSku")
        [void]$requiredMetersSet.Add('disk:E10_LRS')
    }

    if ($ExecutionMode -eq 'detached-aci') {
        [void]$requiredMetersSet.Add('aci:vCpuHour')
        [void]$requiredMetersSet.Add('aci:MemoryGiBHour')
        [void]$requiredMetersSet.Add('natGateway:Standard')
        [void]$requiredMetersSet.Add('natGateway:DataProcessed')
        [void]$requiredMetersSet.Add('privateEndpoint:Standard')
        [void]$requiredMetersSet.Add('privateEndpoint:DataProcessed')
        [void]$requiredMetersSet.Add('privateDnsZone:Zone')
        [void]$requiredMetersSet.Add('privateDns:Queries')
        [void]$requiredMetersSet.Add('acr:StandardDaily')
        [void]$requiredMetersSet.Add('acr:DataTransferGb')
        [void]$requiredMetersSet.Add('automation:JobMinuteOverage')
    }
    [void]$requiredMetersSet.Add('storage:StandardLrsGbMonth')
    [void]$requiredMetersSet.Add('storage:BlobWriteOps10k')
    [void]$requiredMetersSet.Add('logAnalytics:PerGB2018')

    $schedule = Get-RunnerCascadeSchedule -EstimatedHours $estHours
    $groupDict['deadlineHours'] = [double]$schedule.DeadlineHours
    $groupDict['teardownBudgetHours'] = [double]$schedule.TeardownBudgetHours
    $groupDict['plannedCeilingHours'] = [double]$schedule.PlannedCeilingHours

    if ($ExecutionMode -eq 'local' -and $groupDict.Contains('runnerMaxUsd')) {
        $groupDict.Remove('runnerMaxUsd')
    }

    $normalizedGroups.Add($groupDict)
}

if ($regionsSet.Count -gt 1) {
    throw "Multi-region batches are not supported (fail-closed): all groups must share one region (got: $(@($regionsSet) -join ', '))."
}

$handoffRef = $null
if (-not [string]::IsNullOrWhiteSpace($HandoffPath)) {
    $handoffObj = Read-RunnerJsonSafe -Path $HandoffPath
    $handoffMeta = Resolve-RunnerHandoffMetadata -Handoff $handoffObj -ContractRoot $repoRoot
    $handoffSha = Get-RunnerSha256Hex -Path $HandoffPath
    $handoffRef = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $handoffRef['schema'] = [string]$handoffMeta['schema']
    $handoffRef['sha256'] = $handoffSha
    $hpMgmt = [string](Get-MapValue $handoffMeta 'hostPoolManagement' '')
    if (-not [string]::IsNullOrWhiteSpace($hpMgmt)) {
        $handoffRef['hostPoolManagement'] = $hpMgmt
    }
}

$sutConfigObj = $null
$sutEstObj = $null
$sutEstimateUsd = [decimal]0
if (-not [string]::IsNullOrWhiteSpace($SutConfigPath) -or -not [string]::IsNullOrWhiteSpace($SutWrittenCostEstimatePath)) {
    if ([string]::IsNullOrWhiteSpace($SutConfigPath) -or [string]::IsNullOrWhiteSpace($SutWrittenCostEstimatePath)) {
        throw 'Both SutConfigPath and SutWrittenCostEstimatePath must be supplied together to compute sutEstimateDigest.'
    }
    $sutConfigObj = Read-RunnerJsonSafe -Path $SutConfigPath
    $sutCfgSchema = [string](Get-MapValue $sutConfigObj 'schema' '')
    if (-not [string]::IsNullOrWhiteSpace($sutCfgSchema) -and $sutCfgSchema -notin @('deploy-config/v1', 'deploy-config/v2')) {
        throw "Unsupported SutConfigPath schema '$sutCfgSchema' (expected deploy-config/v1 or deploy-config/v2)."
    }
    $sutEstObj = Read-RunnerJsonSafe -Path $SutWrittenCostEstimatePath
    $sutTotal = Get-MapValue $sutEstObj 'totalCeilingUsd'
    if ($null -eq $sutTotal) {
        throw 'SutWrittenCostEstimatePath is missing totalCeilingUsd.'
    }
    $sutEstimateUsd = [Math]::Round([decimal]$sutTotal, 2, [System.MidpointRounding]::AwayFromZero)
}

$lifecycleChain = $null
if (-not [string]::IsNullOrWhiteSpace($LifecycleChainPath)) {
    $lifecycleChain = ConvertTo-OrderedCopy -Value (Read-RunnerJsonSafe -Path $LifecycleChainPath)
    if ($null -eq $sutConfigObj -and -not $lifecycleChain.Contains('sutEstimateDigest')) {
        throw 'lifecycleChain must supply sutEstimateDigest when SutConfigPath is omitted.'
    }
}

$externalSidecar = $null
if (-not [string]::IsNullOrWhiteSpace($ExternalPricingSidecarPath)) {
    $externalSidecar = ConvertTo-OrderedCopy -Value (Read-RunnerJsonSafe -Path $ExternalPricingSidecarPath)
}

$resolvedSnapshotPath = if ([string]::IsNullOrWhiteSpace($SnapshotPath)) {
    Join-Path $repoRoot 'contracts\runner-retail-prices.snapshot.json'
}
else {
    $SnapshotPath
}

$primaryRegion = @($regionsSet)[0]
$priceParams = @{
    CloudProfile   = $CloudProfile
    Region         = $primaryRegion
    RequiredMeters = @($requiredMetersSet)
    SnapshotPath   = $resolvedSnapshotPath
}
if ($LivePricing) {
    $priceParams['LivePricing'] = $true
}
$priceData = Get-RunnerPrices @priceParams

$batchObj = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$batchObj['schema'] = 'benchmark-batch/v1'
$batchObj['batchId'] = $BatchId
$batchObj['executionMode'] = $ExecutionMode
$batchObj['guardTopology'] = $GuardTopology
$batchObj['allowSingleSubSubscriptionScope'] = [bool]$AllowSingleSubSubscriptionScope
$batchObj['cloudProfile'] = $CloudProfile
$batchObj['maxDriverVms'] = $MaxDriverVms
$batchObj['runnerCommit'] = $RunnerCommit
if (-not [string]::IsNullOrWhiteSpace($ContainerImageDigest)) {
    $batchObj['containerImageDigest'] = $ContainerImageDigest
}
$batchObj['guardSubscriptionId'] = $GuardSubscriptionId
$batchObj['targetSubscriptionId'] = $TargetSubscriptionId
if (@($AllowedRepoOwners).Count -gt 0) {
    $batchObj['allowedRepoOwners'] = @($AllowedRepoOwners)
}
if ($null -ne $airGapProfile) {
    $batchObj['airGapProfile'] = ConvertTo-OrderedCopy -Value $airGapProfile
}
if ($null -ne $handoffRef) {
    $batchObj['handoffRef'] = $handoffRef
}
if ($null -ne $lifecycleChain) {
    $batchObj['lifecycleChain'] = $lifecycleChain
}
$batchObj['groups'] = @($normalizedGroups.ToArray())

$costParams = @{
    BatchConfig    = $batchObj
    PriceData      = $priceData
    SutEstimateUsd = $sutEstimateUsd
}
if ($null -ne $externalSidecar) {
    $costParams['ExternalPricingSidecar'] = $externalSidecar
}
$estimateResult = Get-RunnerBatchCostEstimate @costParams

$writtenCostEstimate = $null
$groupRunnerMaxMap = $null
if ($estimateResult -is [System.Collections.IDictionary] -and $estimateResult.Contains('writtenCostEstimate')) {
    $writtenCostEstimate = $estimateResult['writtenCostEstimate']
    $groupRunnerMaxMap = Get-MapValue $estimateResult 'groupRunnerMaxUsd'
}
elseif ($null -ne (Get-MapValue $estimateResult 'writtenCostEstimate')) {
    $writtenCostEstimate = Get-MapValue $estimateResult 'writtenCostEstimate'
    $groupRunnerMaxMap = Get-MapValue $estimateResult 'groupRunnerMaxUsd'
}
else {
    $writtenCostEstimate = $estimateResult
}

$unknownMeters = @(Get-MapValue $writtenCostEstimate 'unknownMeters' @())
if ($unknownMeters.Count -gt 0) {
    throw "Failing closed on unknown/unpriced meters: $($unknownMeters -join ', ')"
}

if ($ExecutionMode -eq 'detached-aci') {
    $priceItems = Get-MapValue $priceData 'meters' $null
    if ($null -eq $priceItems) {
        $priceItems = Get-MapValue $priceData 'prices' $null
    }
    foreach ($grp in $batchObj['groups']) {
        $gid = [string]$grp['groupId']
        $existingRunnerMax = Get-MapValue $grp 'runnerMaxUsd'
        if ($null -eq $existingRunnerMax -or [Math]::Round([decimal]$existingRunnerMax, 2, [System.MidpointRounding]::AwayFromZero) -le 0) {
            $mapped = Get-MapValue $groupRunnerMaxMap $gid
            if ($null -ne $mapped -and [Math]::Round([decimal]$mapped, 2, [System.MidpointRounding]::AwayFromZero) -gt 0) {
                $grp['runnerMaxUsd'] = [Math]::Round([decimal]$mapped, 2, [System.MidpointRounding]::AwayFromZero)
            }
            else {
                $pHours = [decimal]$grp['plannedCeilingHours']
                $vcpuRate = [decimal]0
                $memRate = [decimal]0
                if ($null -ne $priceItems) {
                    $vcpuRate = [decimal](Get-MapValue (Get-MapValue $priceItems 'aci:vCpuHour') 'unitPrice' (Get-MapValue $priceItems 'aci:vCpuHour' 0))
                    $memRate = [decimal](Get-MapValue (Get-MapValue $priceItems 'aci:MemoryGiBHour') 'unitPrice' (Get-MapValue $priceItems 'aci:MemoryGiBHour' 0))
                }
                if ($vcpuRate -le 0 -or $memRate -le 0) {
                    $lines = @(Get-MapValue $writtenCostEstimate 'lines' @())
                    foreach ($line in $lines) {
                        $mk = [string](Get-MapValue $line 'meterKey' '')
                        if ($mk -eq 'aci:vCpuHour') { $vcpuRate = [decimal](Get-MapValue $line 'unitPrice' 0) }
                        if ($mk -eq 'aci:MemoryGiBHour') { $memRate = [decimal](Get-MapValue $line 'unitPrice' 0) }
                    }
                }
                $calcRunnerMax = [Math]::Round($pHours * ($vcpuRate + (2 * $memRate)), 2, [System.MidpointRounding]::AwayFromZero)
                if ($calcRunnerMax -le 0) {
                    throw "Failed to compute positive runnerMaxUsd for detached-aci group '$gid'."
                }
                $grp['runnerMaxUsd'] = $calcRunnerMax
            }
        }
    }
}
else {
    foreach ($grp in $batchObj['groups']) {
        if ($grp.Contains('runnerMaxUsd')) {
            $grp.Remove('runnerMaxUsd')
        }
    }
}

$batchObj['writtenCostEstimate'] = $writtenCostEstimate
if ($null -ne $externalSidecar) {
    $batchObj['externalPricingSidecar'] = $externalSidecar
}

$digestParams = @{
    BatchObject = $batchObj
}
if ($null -ne $sutConfigObj -and $null -ne $sutEstObj) {
    $digestParams['SutConfigObject'] = $sutConfigObj
    $digestParams['SutWrittenCostEstimate'] = $sutEstObj
    $digestParams['PreferEmbeddedSutEstimateDigest'] = $true
}
$digests = Get-RunnerBatchDigests @digestParams

if ($null -ne $lifecycleChain -and $null -ne $digests.SutEstimateDigest) {
    if ($lifecycleChain.Contains('sutEstimateDigest')) {
        if ([string]$lifecycleChain['sutEstimateDigest'] -ne [string]$digests.SutEstimateDigest) {
            throw "lifecycleChain.sutEstimateDigest ($($lifecycleChain['sutEstimateDigest'])) does not match computed SutEstimateDigest ($($digests.SutEstimateDigest))."
        }
    }
    else {
        $lifecycleChain['sutEstimateDigest'] = [string]$digests.SutEstimateDigest
    }
    if (-not $writtenCostEstimate.Contains('sutEstimateDigest')) {
        $writtenCostEstimate['sutEstimateDigest'] = [string]$digests.SutEstimateDigest
    }
    $digests = Get-RunnerBatchDigests @digestParams
}

$batchObj['batchEstimateDigest'] = [string]$digests.BatchEstimateDigest
$batchObj['batchHash'] = [string]$digests.BatchHash

[void](Test-RunnerJsonSchema -Data $batchObj -Schema $batchSchema -RootSchema $batchSchema -ThrowOnError)

$resolvedOutFile = $null
if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    if ($OutputPath.EndsWith('.json', [System.StringComparison]::OrdinalIgnoreCase)) {
        $resolvedOutFile = $OutputPath
    }
    else {
        $resolvedOutFile = Join-Path $OutputPath "$BatchId.batch.json"
    }
}
elseif (-not $PassThru) {
    $resolvedOutFile = Join-Path (Get-Location).Path "$BatchId.batch.json"
}

if (-not [string]::IsNullOrWhiteSpace($resolvedOutFile)) {
    $canonical = ConvertTo-RunnerCanonicalJson -InputObject $batchObj
    Write-Utf8NoBomFile -FilePath $resolvedOutFile -Content ($canonical + "`n")
}

if ($PassThru) {
    return $batchObj
}
