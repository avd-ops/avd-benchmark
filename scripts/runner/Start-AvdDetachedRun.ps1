#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Pre-arms Layer 3/4 guards, launches a digest-pinned DetachedAci container group, and awaits t=0 heartbeat.

.DESCRIPTION
Validates the batch manifest, single-use approval.json, and 24-hour gate-<batchId>-<groupId>.json,
performs a fresh live P9 health/quota/72h-settlement-lag re-check, rejects tag-only image overrides,
pre-arms Layer 3 (aa-avdbm-runs deadline teardown) and Layer 4 (aa-avdbm-guard ACI stop-only guard)
BEFORE creating the ACI container group and BEFORE any Step A chained deploy, launches ACI with
explicit VNet subnet, dnsConfig nameServers, RestartPolicy Never, and zero secrets in environment
variables, and waits up to S = 15 minutes for the initial t=0 heartbeat.json.

.PARAMETER BatchFile
Path to the validated benchmark-batch/v1 JSON manifest.

.PARAMETER ApprovalFile
Path to the single-use approval.json file.

.PARAMETER GateFile
Path to the unexpired gate-<batchId>-<groupId>.json artifact emitted by Test-AvdDetachedGate.ps1.

.PARAMETER GroupId
Target unattended group identifier to launch.

.PARAMETER ContainerImageOverride
Optional digest-pinned container image override (must include @sha256:<64-hex>; tag-only refs are rejected).

.PARAMETER VnetSubnetId
ARM resource ID of the delegated ACI subnet.

.PARAMETER DnsNameServers
One or more DNS server IPv4 addresses passed in ACI dnsConfig.nameServers.

.PARAMETER LiveHealthQuotaState
Fresh live health, Entra AU, 72h settlement lag, SKU availability, and quota state dictionary for P9 re-check.

.PARAMETER Layer3Armer
Scriptblock invoked to pre-arm Layer 3 (aa-avdbm-runs) before ACI creation. Must return truthy / armed = true.

.PARAMETER Layer4Armer
Scriptblock invoked to pre-arm Layer 4 (aa-avdbm-guard) before ACI creation. Must return truthy / armed = true.

.PARAMETER AciLauncher
Scriptblock invoked to create and start the ACI container group.

.PARAMETER HeartbeatPoller
Scriptblock invoked to poll for the initial t=0 heartbeat.json within S = 15 minutes.

.PARAMETER OutputPath
Optional file path or directory to write the launch record JSON.

.PARAMETER NowUtc
Reference UTC timestamp L anchoring the 4-layer cascade schedule. Defaults to current UTC time.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$BatchFile,

    [Parameter(Mandatory)]
    [string]$ApprovalFile,

    [Parameter(Mandatory)]
    [string]$GateFile,

    [Parameter(Mandatory)]
    [string]$GroupId,

    [Parameter()]
    [string]$ContainerImageOverride,

    [Parameter(Mandatory)]
    [string]$VnetSubnetId,

    [Parameter(Mandatory)]
    [string[]]$DnsNameServers,

    [Parameter(Mandatory)]
    [System.Collections.IDictionary]$LiveHealthQuotaState,

    [Parameter(Mandatory)]
    [scriptblock]$Layer3Armer,

    [Parameter(Mandatory)]
    [scriptblock]$Layer4Armer,

    [Parameter(Mandatory)]
    [scriptblock]$AciLauncher,

    [Parameter(Mandatory)]
    [scriptblock]$HeartbeatPoller,

    [Parameter()]
    [string]$OutputPath,

    [Parameter()]
    [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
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

function Assert-ArmSuccess {
    param(
        [AllowNull()]$Result,
        [Parameter(Mandatory)][string]$LayerName
    )
    if ($null -eq $Result) {
        throw "$LayerName arming failed: null response."
    }
    if ($Result -is [bool]) {
        if (-not $Result) {
            throw "$LayerName arming returned false."
        }
        return
    }
    $armedVal = Get-MapValue $Result 'armed' $null
    if ($null -ne $armedVal -and -not [bool]$armedVal) {
        throw "$LayerName arming failed (armed=false)."
    }
    $okVal = Get-MapValue $Result 'passed' $null
    if ($null -ne $okVal -and -not [bool]$okVal) {
        throw "$LayerName arming failed (passed=false)."
    }
}

$contractRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$batchSchemaPath = Join-Path $contractRoot 'contracts\benchmark-batch.schema.json'
$approvalSchemaPath = Join-Path $contractRoot 'contracts\approval.schema.json'
if (-not (Test-Path -LiteralPath $batchSchemaPath -PathType Leaf) -or -not (Test-Path -LiteralPath $approvalSchemaPath -PathType Leaf)) {
    throw 'Missing required contract schema files under contracts/.'
}
$batchSchema = Read-RunnerJsonSafe -Path $batchSchemaPath
$approvalSchema = Read-RunnerJsonSafe -Path $approvalSchemaPath

$batch = Read-RunnerJsonSafe -Path $BatchFile
[void](Test-RunnerJsonSchema -Data $batch -Schema $batchSchema -RootSchema $batchSchema -ThrowOnError)

$approval = Read-RunnerJsonSafe -Path $ApprovalFile
[void](Test-RunnerJsonSchema -Data $approval -Schema $approvalSchema -RootSchema $approvalSchema -ThrowOnError)
[void](Test-RunnerApprovalRecord -Approval $approval -BatchConfig $batch -NowUtc $NowUtc)

if ([string]$batch['executionMode'] -ne 'detached-aci') {
    throw "Start-AvdDetachedRun requires executionMode 'detached-aci', got '$($batch['executionMode'])'."
}

$batchId = [string]$batch['batchId']
$recomputedDigests = Get-RunnerBatchDigests -BatchObject $batch
$batchHash = [string]$recomputedDigests.BatchHash

$group = @($batch['groups'] | Where-Object { [string](Get-MapValue $_ 'groupId' '') -eq $GroupId }) | Select-Object -First 1
if ($null -eq $group) {
    throw "Group '$GroupId' not found in batch '$batchId'."
}
if ([string](Get-MapValue $group 'executionClass' '') -ne 'unattended') {
    throw "Group '$GroupId' executionClass must be 'unattended'."
}

# Validate GateFile (schema, passed, batchId/groupId/batchHash, <= 24h TTL, unexpired)
$gate = Read-RunnerJsonSafe -Path $GateFile
if ([string](Get-MapValue $gate 'schema' '') -ne 'avd-detached-gate/v1') {
    throw 'Invalid gate artifact schema.'
}
if (-not [bool](Get-MapValue $gate 'passed' $false)) {
    throw 'Gate check did not pass (gate.passed != true).'
}
if ([string](Get-MapValue $gate 'batchId' '') -ne $batchId -or [string](Get-MapValue $gate 'groupId' '') -ne $GroupId) {
    throw 'Gate artifact batchId/groupId mismatch.'
}
if ([string](Get-MapValue $gate 'batchHash' '') -ne $batchHash) {
    throw 'Gate artifact batchHash mismatch (batch modified after gate check).'
}
$gateIssued = [DateTimeOffset]::Parse([string]$gate['issuedAtUtc'], [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
$gateExpires = [DateTimeOffset]::Parse([string]$gate['expiresAtUtc'], [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
if (($gateExpires - $gateIssued).TotalHours -gt 24.0001) {
    throw 'Gate TTL exceeds maximum 24 hours.'
}
if ($gateExpires -le $NowUtc) {
    throw "Gate artifact expired at $($gateExpires.ToString('o'))."
}

# Reject tag-only ContainerImageOverride
$effectiveImage = [string]$batch['containerImageDigest']
if (-not [string]::IsNullOrWhiteSpace($ContainerImageOverride)) {
    if ($ContainerImageOverride -notmatch '^[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$') {
        throw "ContainerImageOverride must be digest-pinned (@sha256:<64-hex>); tag-only overrides are rejected: $ContainerImageOverride"
    }
    $effectiveImage = $ContainerImageOverride
}

# Validate VNet subnet and DNS servers
if ($VnetSubnetId -notmatch '^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[^/]+/providers/Microsoft\.Network/virtualNetworks/[^/]+/subnets/[^/]+$') {
    throw "Invalid ARM subnet resource ID: $VnetSubnetId"
}
if (@($DnsNameServers).Count -eq 0) {
    throw 'DnsNameServers must contain at least one DNS server IP address.'
}
foreach ($dnsIp in @($DnsNameServers)) {
    $parsedIp = $null
    if (-not [System.Net.IPAddress]::TryParse($dnsIp, [ref]$parsedIp)) {
        throw "Invalid DNS server IP address: $dnsIp"
    }
}

# Live P9 re-check at launch
try {
    if (-not [bool](Get-MapValue $LiveHealthQuotaState 'healthClean' $false)) {
        throw 'Live health check failed at launch.'
    }
    if (-not [bool](Get-MapValue $LiveHealthQuotaState 'entraAuClean' $false)) {
        throw 'Entra AU / avd-bm-test-* residue check failed at launch.'
    }
    if ([int](Get-MapValue $LiveHealthQuotaState 'avdBmTestResidueCount' 0) -gt 0) {
        throw 'Leftover avd-bm-test-* Entra objects detected at launch.'
    }
    if ([int](Get-MapValue $LiveHealthQuotaState 'openRunsCount' -1) -ne 0) {
        throw 'Open/leftover runs detected at launch.'
    }
    $lagHours = [int](Get-MapValue $LiveHealthQuotaState 'settlementLagHours' 72)
    if ($lagHours -lt 72) {
        throw "settlementLagHours ($lagHours) must be >= 72h."
    }
    $settled = [Math]::Round([decimal](Get-MapValue $LiveHealthQuotaState 'settledSpendUsd' 0), 2, [System.MidpointRounding]::AwayFromZero)
    $unsettled = Get-MapValue $LiveHealthQuotaState 'unsettledLagEstimateUsd' $null
    if ($null -eq $unsettled) {
        throw 'unsettledLagEstimateUsd is required for P9 re-check.'
    }
    $unsettledUsd = [Math]::Round([decimal]$unsettled, 2, [System.MidpointRounding]::AwayFromZero)
    $monthlyCap = [Math]::Round([decimal](Get-MapValue $LiveHealthQuotaState 'monthlyCapUsd' 0), 2, [System.MidpointRounding]::AwayFromZero)
    $totalCeiling = [Math]::Round([decimal]$batch['writtenCostEstimate']['totalCeilingUsd'], 2, [System.MidpointRounding]::AwayFromZero)
    if (($settled + $unsettledUsd + $totalCeiling) -gt $monthlyCap) {
        throw 'Monthly spend cap exceeded under 72h settlement lag re-check.'
    }
    $activeMonthRuns = [int](Get-MapValue $LiveHealthQuotaState 'activeRunsThisMonth' 0)
    $monthlyRunCap = Get-MapValue $LiveHealthQuotaState 'monthlyRunCap' $null
    if ($null -ne $monthlyRunCap -and ($activeMonthRuns + 1) -gt [int]$monthlyRunCap) {
        throw 'Monthly run cap exceeded at launch.'
    }
    $driverCount = [int](Get-MapValue (Get-MapValue $group 'trialParams') 'driverCount' 0)
    if ($driverCount -gt [int]$batch['maxDriverVms']) {
        throw 'Group driverCount exceeds maxDriverVms.'
    }
    if (-not [bool](Get-MapValue $LiveHealthQuotaState 'skuAvailableInZone' $false) -or [bool](Get-MapValue $LiveHealthQuotaState 'skuRestricted' $false)) {
        throw 'Target VM SKU unavailable or restricted at launch.'
    }
    foreach ($qKey in @('vcpuQuotaOk', 'aciQuotaOk', 'diskQuotaOk', 'nicQuotaOk', 'publicIpQuotaOk', 'managedHsmSoftDeleteQuotaOk')) {
        if (-not [bool](Get-MapValue $LiveHealthQuotaState $qKey $false)) {
            throw "Live quota re-check failed: $qKey is false."
        }
    }
}
catch {
    Write-Error "Launch aborted on live P9 re-check: $($_.Exception.Message)" -ErrorAction Continue
    exit 1
}

$estHours = [double]$group['estimatedHours']
$schedule = Get-RunnerCascadeSchedule -LaunchTimeUtc $NowUtc -EstimatedHours $estHours
$tKillEpochUtc = [long]$schedule.EntrypointKillUtc.ToUnixTimeSeconds()
$runnerRgName = "rg-avdbm-runner-$batchId-$GroupId"
$containerGroupName = "aci-$batchId-$GroupId"

# Pre-arm Layer 3 (aa-avdbm-runs) and Layer 4 (aa-avdbm-guard) BEFORE creating ACI or Step A
try {
    $layer3Spec = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $layer3Spec['batchId'] = $batchId
    $layer3Spec['groupId'] = $GroupId
    $layer3Spec['fireAtUtc'] = $schedule.Layer3FireUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $layer3Spec['guardSubscriptionId'] = [string]$batch['guardSubscriptionId']
    $layer3Spec['targetSubscriptionId'] = [string]$batch['targetSubscriptionId']
    $layer3Spec['automationAccountName'] = 'aa-avdbm-runs'
    $layer3Spec['registeredResourceGroupIds'] = @(
        "/subscriptions/$($batch['targetSubscriptionId'])/resourceGroups/avd-bm-batch-$batchId"
    )
    $l3Res = & $Layer3Armer $layer3Spec
    Assert-ArmSuccess -Result $l3Res -LayerName 'Layer 3 (aa-avdbm-runs)'

    $layer4Spec = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $layer4Spec['batchId'] = $batchId
    $layer4Spec['groupId'] = $GroupId
    $layer4Spec['fireAtUtc'] = $schedule.Layer4StopUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $layer4Spec['guardSubscriptionId'] = [string]$batch['guardSubscriptionId']
    $layer4Spec['targetSubscriptionId'] = [string]$batch['targetSubscriptionId']
    $layer4Spec['automationAccountName'] = 'aa-avdbm-guard'
    $layer4Spec['runnerResourceGroupName'] = $runnerRgName
    $layer4Spec['containerGroupName'] = $containerGroupName
    $l4Res = & $Layer4Armer $layer4Spec
    Assert-ArmSuccess -Result $l4Res -LayerName 'Layer 4 (aa-avdbm-guard)'
}
catch {
    Write-Error "Fail-closed abort before ACI creation: $($_.Exception.Message)" -ErrorAction Continue
    exit 1
}

$sourceRepo = [string]$group['codeHashes']['sourceRepo']
$repoUrl = "https://github.com/$sourceRepo.git"
$storageAccountName = [string](Get-MapValue $LiveHealthQuotaState 'guardStorageAccountName' 'stavdbmguard')

$envVars = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$envVars['AVDBM_BATCH_ID'] = $batchId
$envVars['AVDBM_GROUP_ID'] = $GroupId
$envVars['AVDBM_RUNNER_COMMIT'] = [string]$batch['runnerCommit']
$envVars['AVDBM_REPO_URL'] = $repoUrl
$envVars['AVDBM_T_KILL_EPOCH_UTC'] = "$tKillEpochUtc"
$envVars['AVDBM_STORAGE_ACCOUNT'] = $storageAccountName
$envVars['AVDBM_APPROVALS_CONTAINER'] = 'approvals'
$envVars['AVDBM_RECORDS_CONTAINER'] = 'records-detached'
$envVars['AVDBM_LOGS_CONTAINER'] = 'detached-logs'
$envVars['AVDBM_APPROVAL_BLOB'] = 'approval.json'
$envVars['AVDBM_BATCH_BLOB'] = "$batchId.batch.json"
$envVars['AVDBM_CLOUD_PROFILE'] = [string]$batch['cloudProfile']
$envVars['AVDBM_GUARD_SUBSCRIPTION_ID'] = [string]$batch['guardSubscriptionId']
$envVars['AVDBM_TARGET_SUBSCRIPTION_ID'] = [string]$batch['targetSubscriptionId']

# Assert zero secrets / tokens / SAS in ACI environment variables
foreach ($k in $envVars.Keys) {
    if ($k -notmatch '^AVDBM_[A-Z0-9_]+$') {
        throw "Disallowed ACI environment variable key: $k"
    }
    if ($k -match '(?i)(SECRET|TOKEN|KEY|PASSWORD|SAS|CONNECTION)') {
        throw "Forbidden secret-bearing ACI environment variable name: $k"
    }
    $val = [string]$envVars[$k]
    if ($val -match '(?i)(SharedAccessSignature=|AccountKey=|-----BEGIN|sig=|^eyJ[A-Za-z0-9_-]+\.)') {
        throw "Secret-like payload detected in ACI environment variable '$k'."
    }
}

$aciSpec = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$aciSpec['resourceGroupName'] = $runnerRgName
$aciSpec['containerGroupName'] = $containerGroupName
$aciSpec['location'] = [string]$group['region']
$aciSpec['image'] = $effectiveImage
$aciSpec['restartPolicy'] = 'Never'
$aciSpec['publicIp'] = $false
$aciSpec['ports'] = @()
$aciSpec['subnetIds'] = @($VnetSubnetId)
$aciSpec['dnsConfig'] = @{ nameServers = @($DnsNameServers) }
$aciSpec['environmentVariables'] = $envVars

$launchRes = & $AciLauncher $aciSpec

# Wait up to S = 15 min (0.25 h) for t=0 heartbeat.json
$startupCapMinutes = [int][Math]::Round($schedule.StartupCapHours * 60)
$pollSpec = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$pollSpec['batchId'] = $batchId
$pollSpec['groupId'] = $GroupId
$pollSpec['runnerCommit'] = [string]$batch['runnerCommit']
$pollSpec['logsContainer'] = 'detached-logs'
$pollSpec['timeoutMinutes'] = $startupCapMinutes
$pollSpec['launchTimeUtc'] = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)

$hb = & $HeartbeatPoller $pollSpec
if ($null -eq $hb) {
    Write-Error "Startup cap S=${startupCapMinutes}m expired without t=0 heartbeat.json." -ErrorAction Continue
    exit 1
}
if ([string](Get-MapValue $hb 'schema' '') -ne 'avd-detached-heartbeat/v1') {
    Write-Error 'Invalid heartbeat.json schema.' -ErrorAction Continue
    exit 1
}
if ([string](Get-MapValue $hb 'batchId' '') -ne $batchId -or
    [string](Get-MapValue $hb 'groupId' '') -ne $GroupId -or
    [string](Get-MapValue $hb 'runnerCommit' '') -ne [string]$batch['runnerCommit']) {
    Write-Error 'heartbeat.json batchId, groupId, or runnerCommit mismatch.' -ErrorAction Continue
    exit 1
}
$hbState = [string](Get-MapValue $hb 'state' '')
if ($hbState -notin @('started', 'running', 'completed', 'terminating')) {
    Write-Error "Invalid heartbeat state '$hbState'." -ErrorAction Continue
    exit 1
}
$hbTsStr = [string](Get-MapValue $hb 'timestampUtc' '')
$hbTs = [DateTimeOffset]::MinValue
if (-not [DateTimeOffset]::TryParse($hbTsStr, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$hbTs)) {
    Write-Error "Invalid heartbeat timestampUtc '$hbTsStr'." -ErrorAction Continue
    exit 1
}
if (($hbTs - $NowUtc).TotalMinutes -gt $startupCapMinutes) {
    Write-Error "Initial heartbeat arrived past S=${startupCapMinutes}m startup cap." -ErrorAction Continue
    exit 1
}

if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    $launchRecord = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $launchRecord['schema'] = 'avd-detached-launch/v1'
    $launchRecord['batchId'] = $batchId
    $launchRecord['groupId'] = $GroupId
    $launchRecord['containerGroupName'] = $containerGroupName
    $launchRecord['runnerResourceGroupName'] = $runnerRgName
    $launchRecord['image'] = $effectiveImage
    $launchRecord['tKillEpochUtc'] = $tKillEpochUtc
    $launchRecord['layer3FireUtc'] = $schedule.Layer3FireUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $launchRecord['layer4StopUtc'] = $schedule.Layer4StopUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $launchRecord['heartbeatState'] = $hbState
    $launchRecord['launchResult'] = $launchRes
    $outFile = if ($OutputPath.EndsWith('.json', [System.StringComparison]::OrdinalIgnoreCase)) {
        $OutputPath
    }
    else {
        Join-Path $OutputPath "launch-$batchId-$GroupId.json"
    }
    $parentDir = Split-Path -Parent $outFile
    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
        [void](New-Item -ItemType Directory -Path $parentDir -Force)
    }
    $canonical = ConvertTo-RunnerCanonicalJson -InputObject $launchRecord
    [System.IO.File]::WriteAllText($outFile, ($canonical + "`n"), [System.Text.UTF8Encoding]::new($false))
}

exit 0
