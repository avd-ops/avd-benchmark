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

.PARAMETER AciReconciler
Optional scriptblock invoked during compensating cleanup to reconcile and stop the deterministic ACI container group ID.

.PARAMETER DisarmOperator
Optional scriptblock invoked to disarm Layer 3/4 schedules only when ACI is confirmed absent or stopped.

.PARAMETER TenantId
Optional Microsoft Entra tenant GUID passed via validated AVDBM_TENANT_ID when configured.

.PARAMETER ApprovedSubscriptions
Optional subscription GUID allowlist passed via validated AVDBM_APPROVED_SUBSCRIPTIONS when configured.

.PARAMETER HandoffBlob
Optional relative blob path passed via validated AVDBM_HANDOFF_BLOB when configured.

.PARAMETER SutConfigBlob
Optional relative blob path passed via validated AVDBM_SUT_CONFIG_BLOB when configured.

.PARAMETER AvdOpsRepoUrl
Optional repository URL passed via validated AVDBM_AVDOPS_REPO_URL when configured.

.PARAMETER AvdOpsCommit
Optional 40-character commit SHA passed via validated AVDBM_AVDOPS_COMMIT when configured.

.PARAMETER FederalAvdRepoUrl
Optional repository URL passed via validated AVDBM_FEDERALAVD_REPO_URL when configured.

.PARAMETER FederalAvdCommit
Optional 40-character commit SHA passed via validated AVDBM_FEDERALAVD_COMMIT when configured.

.PARAMETER UseLiveAzureHandlers
Enable live Az.* Azure handler functions from AvdBenchmarkAzureHandlers.psm1 when handler scriptblocks are omitted.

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

    [Parameter()]
    [scriptblock]$Layer3Armer,

    [Parameter()]
    [scriptblock]$Layer4Armer,

    [Parameter()]
    [scriptblock]$AciLauncher,

    [Parameter()]
    [scriptblock]$HeartbeatPoller,

    [Parameter()]
    [scriptblock]$AciReconciler,

    [Parameter()]
    [scriptblock]$DisarmOperator,

    [Parameter()]
    [string]$TenantId,

    [Parameter()]
    [string[]]$ApprovedSubscriptions = @(),

    [Parameter()]
    [string]$HandoffBlob,

    [Parameter()]
    [string]$SutConfigBlob,

    [Parameter()]
    [string]$AvdOpsRepoUrl,

    [Parameter()]
    [string]$AvdOpsCommit,

    [Parameter()]
    [string]$FederalAvdRepoUrl,

    [Parameter()]
    [string]$FederalAvdCommit,

    [Parameter()]
    [switch]$UseLiveAzureHandlers,

    [Parameter()]
    [string]$OutputPath,

    [Parameter()]
    [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot 'AvdBenchmarkRunner.psm1'
Import-Module -Name $modulePath -Force -ErrorAction Stop

$ApprovedSubscriptions = @($ApprovedSubscriptions | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

function Get-MapValue {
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
$deterministicAciId = "/subscriptions/$($batch['targetSubscriptionId'])/resourceGroups/$runnerRgName/providers/Microsoft.ContainerInstance/containerGroups/$containerGroupName"

$effTenantId = if (-not [string]::IsNullOrWhiteSpace($TenantId)) { $TenantId } else { [string](Get-MapValue $LiveHealthQuotaState 'tenantId' '') }
$effApprovedSubs = if (@($ApprovedSubscriptions).Count -gt 0) {
    @($ApprovedSubscriptions)
}
else {
    $rawSubs = Get-MapValue $LiveHealthQuotaState 'approvedSubscriptions' $null
    if ($rawSubs -is [string]) { @($rawSubs -split ',' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) }
    elseif ($null -ne $rawSubs) { @($rawSubs | ForEach-Object { [string]$_ }) }
    else { @() }
}

$liveAzContext = $null
if ($UseLiveAzureHandlers) {
    $handlersPath = Join-Path $PSScriptRoot 'AvdBenchmarkAzureHandlers.psm1'
    if (-not (Test-Path -LiteralPath $handlersPath -PathType Leaf)) {
        throw "UseLiveAzureHandlers requires missing module: $handlersPath"
    }
    Import-Module -Name $handlersPath -Force -ErrorAction Stop
    $ctxParams = @{
        CloudProfile          = [string]$batch['cloudProfile']
        ApprovedSubscriptions = @([string]$batch['guardSubscriptionId'], [string]$batch['targetSubscriptionId'])
        RepoRoot              = $contractRoot
    }
    if (-not [string]::IsNullOrWhiteSpace($effTenantId)) {
        $ctxParams['ExpectedTenantId'] = $effTenantId
    }
    $liveAzContext = Assert-AvdAzureLiveContext @ctxParams
}
else {
    if ($null -eq $Layer3Armer -or $null -eq $Layer4Armer -or $null -eq $AciLauncher -or $null -eq $HeartbeatPoller) {
        throw 'Layer3Armer, Layer4Armer, AciLauncher, and HeartbeatPoller are required when -UseLiveAzureHandlers is omitted.'
    }
}

$storageAccountName = [string](Get-MapValue $LiveHealthQuotaState 'guardStorageAccountName' 'stavdbmguard')
$automationLocation = [string](Get-MapValue $LiveHealthQuotaState 'automationLocation' ([string]$group['region']))
$identityResourceId = [string](Get-MapValue $LiveHealthQuotaState 'runnerIdentityResourceId' '')
$lifecycleChain = Get-MapValue $batch 'lifecycleChain'
$effAllowedSutRgPrefix = [string](Get-MapValue $LiveHealthQuotaState 'allowedSutRgPrefix' '')
if ([string]::IsNullOrWhiteSpace($effAllowedSutRgPrefix) -and $null -ne $lifecycleChain) {
    $effAllowedSutRgPrefix = [string](Get-MapValue $lifecycleChain 'allowedSutRgPrefix' '')
}
if ([string]::IsNullOrWhiteSpace($effAllowedSutRgPrefix)) {
    $effAllowedSutRgPrefix = [string](Get-MapValue $batch 'allowedSutRgPrefix' '')
}

$rawPreRunRgs = Get-MapValue $LiveHealthQuotaState 'preRunResourceGroupIds' $null
$preRunRgIds = @()
if ($null -ne $rawPreRunRgs) {
    $preRunRgIds = @($rawPreRunRgs | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}
elseif ($UseLiveAzureHandlers) {
    $preRunDiffSubSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $preRunDiffSubs = [System.Collections.Generic.List[string]]::new()
    foreach ($candSub in (@([string]$batch['targetSubscriptionId']) + @($effApprovedSubs))) {
        $s = [string]$candSub
        if (-not [string]::IsNullOrWhiteSpace($s) -and $preRunDiffSubSet.Add($s)) {
            [void]$preRunDiffSubs.Add($s)
        }
    }
    $preRunGraph = Invoke-AvdAzureResourceGraphDiff `
        -Phase 'PreRun' `
        -SubscriptionIds @($preRunDiffSubs.ToArray()) `
        -BatchId $batchId `
        -Context $liveAzContext
    $preRunRgIds = @(Get-MapValue $preRunGraph 'ResourceGroupIds' @() | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

# Pre-arm Layer 3 (aa-avdbm-runs) and Layer 4 (aa-avdbm-guard) BEFORE creating ACI or Step A
$layer3Armed = $false
$layer4Armed = $false
try {
    if ($UseLiveAzureHandlers) {
        $snapPayload = [ordered]@{
            schema           = 'avd-prerun-rg-snapshot/v1'
            batchId          = $batchId
            groupId          = $GroupId
            capturedAtUtc    = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            resourceGroupIds = @($preRunRgIds)
        }
        $snapJson = (ConvertTo-RunnerCanonicalJson -InputObject $snapPayload) + "`n"
        $snapBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($snapJson)
        if ($snapBytes.Length -gt 65536) {
            throw "Pre-run RG snapshot exceeds 65536 byte bound ($($snapBytes.Length) bytes)."
        }
        $snapBlobName = "$batchId/$GroupId/pre-run-rg-snapshot.json"
        $snapUploader = Get-MapValue $LiveHealthQuotaState 'preRunSnapshotUploader' $null
        if ($snapUploader -is [scriptblock]) {
            [void](& $snapUploader ([ordered]@{
                StorageAccountName = $storageAccountName
                ContainerName      = 'detached-logs'
                BlobName           = $snapBlobName
                Content            = $snapJson
                Bytes              = $snapBytes
            }))
        }
        else {
            $airGapProf = Get-MapValue $batch 'airGapProfile' $null
            $snapEndpoints = Resolve-AvdCloudEndpoints -CloudProfile ([string]$batch['cloudProfile']) -AirGapProfile $airGapProf -StorageAccountName $storageAccountName -Context $liveAzContext -RepoRoot $contractRoot
            $snapUri = "https://$storageAccountName.$($snapEndpoints.BlobEndpointSuffix)/detached-logs/$snapBlobName"
            $snapToken = [string](Get-MapValue $liveAzContext 'AccessToken' '')
            if ([string]::IsNullOrWhiteSpace($snapToken)) {
                $tokenCmd = Get-Command -Name 'Get-AzAccessToken' -ErrorAction SilentlyContinue
                if ($null -eq $tokenCmd) {
                    throw 'Get-AzAccessToken cmdlet is unavailable for uploading pre-run-rg-snapshot.json (fail-closed).'
                }
                $tokenArgs = @{
                    ResourceUrl = $snapEndpoints.StorageOAuthAudience
                    ErrorAction = 'Stop'
                }
                if ($null -ne $liveAzContext -and $liveAzContext.GetType().FullName -like '*AzureContext*') {
                    $tokenArgs['DefaultProfile'] = $liveAzContext
                }
                $tokenRes = & $tokenCmd @tokenArgs
                $rawTok = Get-MapValue $tokenRes 'Token' $null
                if ($rawTok -is [System.Security.SecureString]) {
                    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($rawTok)
                    try {
                        $snapToken = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
                    }
                    finally {
                        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                    }
                }
                else {
                    $snapToken = [string]$rawTok
                }
            }
            if ([string]::IsNullOrWhiteSpace($snapToken)) {
                throw 'Failed to acquire Storage OAuth token for pre-run-rg-snapshot.json upload (fail-closed).'
            }
            $snapHeaders = @{
                'Authorization'  = "Bearer $snapToken"
                'x-ms-blob-type' = 'BlockBlob'
                'x-ms-version'   = '2023-11-03'
                'Content-Type'   = 'application/json; charset=utf-8'
            }
            $snapResp = Invoke-WebRequest -Method Put -Uri $snapUri -Headers $snapHeaders -Body $snapBytes -SkipHttpErrorCheck -ErrorAction Stop
            if ([int]$snapResp.StatusCode -lt 200 -or [int]$snapResp.StatusCode -ge 300) {
                throw "Failed uploading pre-run-rg-snapshot.json to '$snapUri' (HTTP $($snapResp.StatusCode))."
            }
        }
    }

    $registeredBatchRgs = @(
        "/subscriptions/$($batch['targetSubscriptionId'])/resourceGroups/avd-bm-batch-$batchId"
    )
    $layer3Spec = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $layer3Spec['batchId'] = $batchId
    $layer3Spec['groupId'] = $GroupId
    $layer3Spec['fireAtUtc'] = $schedule.Layer3FireUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $layer3Spec['guardSubscriptionId'] = [string]$batch['guardSubscriptionId']
    $layer3Spec['targetSubscriptionId'] = [string]$batch['targetSubscriptionId']
    $layer3Spec['automationAccountName'] = 'aa-avdbm-runs'
    $layer3Spec['registeredResourceGroupIds'] = $registeredBatchRgs
    $layer3Spec['guardStorageAccountName'] = $storageAccountName
    $layer3Spec['guardResourceGroupName'] = 'rg-avdbm-guard'
    $layer3Spec['logsContainerName'] = 'detached-logs'
    $layer3Spec['cloudProfile'] = [string]$batch['cloudProfile']
    $layer3Spec['preRunResourceGroupIds'] = @($preRunRgIds)
    if ($null -ne $lifecycleChain) {
        $layer3Spec['includeChainedFederalAvdTeardown'] = $true
        if (-not [string]::IsNullOrWhiteSpace($effAllowedSutRgPrefix)) {
            $layer3Spec['allowedSutRgPrefix'] = $effAllowedSutRgPrefix
        }
    }

    $layer3RunbookParams = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $layer3RunbookParams['batchId'] = $batchId
    $layer3RunbookParams['groupId'] = $GroupId
    $layer3RunbookParams['registeredResourceGroupIds'] = $registeredBatchRgs
    $layer3RunbookParams['guardStorageAccountName'] = $storageAccountName
    $layer3RunbookParams['guardSubscriptionId'] = [string]$batch['guardSubscriptionId']
    $layer3RunbookParams['targetSubscriptionId'] = [string]$batch['targetSubscriptionId']
    $layer3RunbookParams['guardResourceGroupName'] = 'rg-avdbm-guard'
    $layer3RunbookParams['logsContainerName'] = 'detached-logs'
    $layer3RunbookParams['cloudProfile'] = [string]$batch['cloudProfile']
    $layer3RunbookParams['preRunResourceGroupIds'] = @($preRunRgIds)
    if ($null -ne $lifecycleChain) {
        $layer3RunbookParams['includeChainedFederalAvdTeardown'] = $true
        if (-not [string]::IsNullOrWhiteSpace($effAllowedSutRgPrefix)) {
            $layer3RunbookParams['allowedSutRgPrefix'] = $effAllowedSutRgPrefix
        }
    }

    $l3Res = if ($null -ne $Layer3Armer) {
        & $Layer3Armer $layer3Spec
    }
    else {
        New-AvdAzureLayer3Schedule `
            -BatchId $batchId `
            -GroupId $GroupId `
            -GuardSubscriptionId ([string]$batch['guardSubscriptionId']) `
            -GuardResourceGroupName 'rg-avdbm-guard' `
            -AutomationAccountName 'aa-avdbm-runs' `
            -AutomationLocation $automationLocation `
            -FireAtUtc ([string]$layer3Spec['fireAtUtc']) `
            -Parameters $layer3RunbookParams `
            -Context $liveAzContext
    }
    Assert-ArmSuccess -Result $l3Res -LayerName 'Layer 3 (aa-avdbm-runs)'
    $layer3Armed = $true

    $layer4Spec = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $layer4Spec['batchId'] = $batchId
    $layer4Spec['groupId'] = $GroupId
    $layer4Spec['fireAtUtc'] = $schedule.Layer4StopUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $layer4Spec['guardSubscriptionId'] = [string]$batch['guardSubscriptionId']
    $layer4Spec['targetSubscriptionId'] = [string]$batch['targetSubscriptionId']
    $layer4Spec['automationAccountName'] = 'aa-avdbm-guard'
    $layer4Spec['runnerResourceGroupName'] = $runnerRgName
    $layer4Spec['subscriptionId'] = [string]$batch['targetSubscriptionId']
    $layer4Spec['resourceGroupName'] = $runnerRgName
    $layer4Spec['containerGroupName'] = $containerGroupName

    $layer4RunbookParams = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $layer4RunbookParams['subscriptionId'] = [string]$batch['targetSubscriptionId']
    $layer4RunbookParams['resourceGroupName'] = $runnerRgName
    $layer4RunbookParams['containerGroupName'] = $containerGroupName
    $layer4RunbookParams['cloudProfile'] = [string]$batch['cloudProfile']

    $l4Res = if ($null -ne $Layer4Armer) {
        & $Layer4Armer $layer4Spec
    }
    else {
        New-AvdAzureLayer4Schedule `
            -BatchId $batchId `
            -GroupId $GroupId `
            -GuardSubscriptionId ([string]$batch['guardSubscriptionId']) `
            -GuardResourceGroupName 'rg-avdbm-guard' `
            -AutomationAccountName 'aa-avdbm-guard' `
            -AutomationLocation $automationLocation `
            -FireAtUtc ([string]$layer4Spec['fireAtUtc']) `
            -Parameters $layer4RunbookParams `
            -Context $liveAzContext
    }
    Assert-ArmSuccess -Result $l4Res -LayerName 'Layer 4 (aa-avdbm-guard)'
    $layer4Armed = $true
}
catch {
    if ($layer3Armed -and $null -ne $DisarmOperator) {
        try {
            [void](& $DisarmOperator @{
                batchId = $batchId
                groupId = $GroupId
                layers  = @('layer3-aa-avdbm-runs')
                reason  = 'layer4-arm-failed-before-aci'
            })
        }
        catch {
            Write-Warning "Compensating Layer 3 disarm failed: $($_.Exception.Message)"
        }
    }
    Write-Error "Fail-closed abort before ACI creation: $($_.Exception.Message)" -ErrorAction Continue
    exit 1
}

$sourceRepo = [string]$group['codeHashes']['sourceRepo']
$repoUrl = "https://github.com/$sourceRepo.git"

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

# Optional 8 validated non-secret AVDBM_* env vars
$guidRx = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
$blobRelRx = '^[A-Za-z0-9._/-]{1,256}$'
$originRx = '^https://([A-Za-z0-9.-]+)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(\.git)?$'
$sha40Rx = '^[0-9a-f]{40}$'
$allowedOwners = @(Get-MapValue $batch 'allowedRepoOwners' @())

if (-not [string]::IsNullOrWhiteSpace($effTenantId)) {
    if ($effTenantId -notmatch $guidRx) {
        throw "Invalid TenantId for AVDBM_TENANT_ID: '$effTenantId'."
    }
    $envVars['AVDBM_TENANT_ID'] = $effTenantId.ToLowerInvariant()
}

if (@($effApprovedSubs).Count -gt 0) {
    $normSubs = [System.Collections.Generic.List[string]]::new()
    foreach ($subItem in @($effApprovedSubs)) {
        $sTrim = ([string]$subItem).Trim()
        if ($sTrim -notmatch $guidRx) {
            throw "Invalid subscription GUID in ApprovedSubscriptions: '$sTrim'."
        }
        $normSubs.Add($sTrim.ToLowerInvariant())
    }
    $envVars['AVDBM_APPROVED_SUBSCRIPTIONS'] = ($normSubs -join ',')
}

$effHandoffBlob = if (-not [string]::IsNullOrWhiteSpace($HandoffBlob)) { $HandoffBlob } else { [string](Get-MapValue $LiveHealthQuotaState 'handoffBlob' '') }
if (-not [string]::IsNullOrWhiteSpace($effHandoffBlob)) {
    if ($effHandoffBlob -notmatch $blobRelRx -or $effHandoffBlob.StartsWith('/') -or $effHandoffBlob.Contains('..')) {
        throw "Invalid relative blob path for AVDBM_HANDOFF_BLOB: '$effHandoffBlob'."
    }
    $envVars['AVDBM_HANDOFF_BLOB'] = $effHandoffBlob
}

$effSutConfigBlob = if (-not [string]::IsNullOrWhiteSpace($SutConfigBlob)) { $SutConfigBlob } else { [string](Get-MapValue $LiveHealthQuotaState 'sutConfigBlob' '') }
if (-not [string]::IsNullOrWhiteSpace($effSutConfigBlob)) {
    if ($effSutConfigBlob -notmatch $blobRelRx -or $effSutConfigBlob.StartsWith('/') -or $effSutConfigBlob.Contains('..')) {
        throw "Invalid relative blob path for AVDBM_SUT_CONFIG_BLOB: '$effSutConfigBlob'."
    }
    $envVars['AVDBM_SUT_CONFIG_BLOB'] = $effSutConfigBlob
}

$effAvdOpsRepoUrl = if (-not [string]::IsNullOrWhiteSpace($AvdOpsRepoUrl)) { $AvdOpsRepoUrl } else { [string](Get-MapValue $LiveHealthQuotaState 'avdOpsRepoUrl' '') }
if (-not [string]::IsNullOrWhiteSpace($effAvdOpsRepoUrl)) {
    if ($effAvdOpsRepoUrl -notmatch $originRx) {
        throw "Invalid AVDBM_AVDOPS_REPO_URL '$effAvdOpsRepoUrl'."
    }
    $repoHost = $Matches[1]
    $repoOwner = $Matches[2]
    if ([string]$batch['cloudProfile'] -in @('commercial', 'usgov') -and $repoHost -ne 'github.com') {
        throw "AVDBM_AVDOPS_REPO_URL host '$repoHost' must be github.com."
    }
    if ($allowedOwners.Count -gt 0 -and $allowedOwners -notcontains $repoOwner) {
        throw "AVDBM_AVDOPS_REPO_URL owner '$repoOwner' is not in batch allowedRepoOwners."
    }
    $envVars['AVDBM_AVDOPS_REPO_URL'] = $effAvdOpsRepoUrl
}

$effAvdOpsCommit = if (-not [string]::IsNullOrWhiteSpace($AvdOpsCommit)) { $AvdOpsCommit } else { [string](Get-MapValue $LiveHealthQuotaState 'avdOpsCommit' '') }
if ([string]::IsNullOrWhiteSpace($effAvdOpsCommit) -and $null -ne $lifecycleChain -and -not [string]::IsNullOrWhiteSpace($effAvdOpsRepoUrl)) {
    $effAvdOpsCommit = [string](Get-MapValue $lifecycleChain 'avdOpsCommit' '')
}
if (-not [string]::IsNullOrWhiteSpace($effAvdOpsCommit)) {
    if ($effAvdOpsCommit -notmatch $sha40Rx) {
        throw "Invalid AVDBM_AVDOPS_COMMIT '$effAvdOpsCommit'."
    }
    if ($null -ne $lifecycleChain) {
        $chainCommit = [string](Get-MapValue $lifecycleChain 'avdOpsCommit' '')
        if (-not [string]::IsNullOrWhiteSpace($chainCommit) -and $effAvdOpsCommit -cne $chainCommit) {
            throw "AVDBM_AVDOPS_COMMIT ($effAvdOpsCommit) does not match lifecycleChain.avdOpsCommit ($chainCommit)."
        }
    }
    $envVars['AVDBM_AVDOPS_COMMIT'] = $effAvdOpsCommit
}

$effFedAvdRepoUrl = if (-not [string]::IsNullOrWhiteSpace($FederalAvdRepoUrl)) { $FederalAvdRepoUrl } else { [string](Get-MapValue $LiveHealthQuotaState 'federalAvdRepoUrl' '') }
if (-not [string]::IsNullOrWhiteSpace($effFedAvdRepoUrl)) {
    if ($effFedAvdRepoUrl -notmatch $originRx) {
        throw "Invalid AVDBM_FEDERALAVD_REPO_URL '$effFedAvdRepoUrl'."
    }
    $fHost = $Matches[1]
    $fOwner = $Matches[2]
    if ([string]$batch['cloudProfile'] -in @('commercial', 'usgov') -and $fHost -ne 'github.com') {
        throw "AVDBM_FEDERALAVD_REPO_URL host '$fHost' must be github.com."
    }
    if ($allowedOwners.Count -gt 0 -and $allowedOwners -notcontains $fOwner) {
        throw "AVDBM_FEDERALAVD_REPO_URL owner '$fOwner' is not in batch allowedRepoOwners."
    }
    $envVars['AVDBM_FEDERALAVD_REPO_URL'] = $effFedAvdRepoUrl
}

$effFedAvdCommit = if (-not [string]::IsNullOrWhiteSpace($FederalAvdCommit)) { $FederalAvdCommit } else { [string](Get-MapValue $LiveHealthQuotaState 'federalAvdCommit' '') }
if (-not [string]::IsNullOrWhiteSpace($effFedAvdCommit)) {
    if ($effFedAvdCommit -notmatch $sha40Rx) {
        throw "Invalid AVDBM_FEDERALAVD_COMMIT '$effFedAvdCommit'."
    }
    $envVars['AVDBM_FEDERALAVD_COMMIT'] = $effFedAvdCommit
}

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

$launchRes = $null
$hbState = ''
$startupCapMinutes = [int][Math]::Round($schedule.StartupCapHours * 60)
try {
    if ($null -ne $AciLauncher) {
        $launchRes = & $AciLauncher $aciSpec
    }
    else {
        if ([string]::IsNullOrWhiteSpace($identityResourceId)) {
            throw 'Live Start-AvdAzureAciContainer requires runnerIdentityResourceId in LiveHealthQuotaState.'
        }
        $launchRes = Start-AvdAzureAciContainer -AciSpec $aciSpec -IdentityResourceId $identityResourceId -SubscriptionId ([string]$batch['targetSubscriptionId']) -Context $liveAzContext
    }

    # Wait up to S = 15 min (0.25 h) for t=0 heartbeat.json
    $pollSpec = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $pollSpec['batchId'] = $batchId
    $pollSpec['groupId'] = $GroupId
    $pollSpec['runnerCommit'] = [string]$batch['runnerCommit']
    $pollSpec['logsContainer'] = 'detached-logs'
    $pollSpec['timeoutMinutes'] = $startupCapMinutes
    $pollSpec['launchTimeUtc'] = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)

    $hb = if ($null -ne $HeartbeatPoller) {
        & $HeartbeatPoller $pollSpec
    }
    else {
        Wait-AvdAzureHeartbeat `
            -StorageAccountName $storageAccountName `
            -LogsContainerName 'detached-logs' `
            -BatchId $batchId `
            -GroupId $GroupId `
            -RunnerCommit ([string]$batch['runnerCommit']) `
            -TimeoutMinutes $startupCapMinutes `
            -CloudProfile ([string]$batch['cloudProfile']) `
            -Context $liveAzContext
    }
    if ($null -eq $hb) {
        throw "Startup cap S=${startupCapMinutes}m expired without t=0 heartbeat.json."
    }
    if ([string](Get-MapValue $hb 'schema' '') -ne 'avd-detached-heartbeat/v1') {
        throw 'Invalid heartbeat.json schema.'
    }
    if ([string](Get-MapValue $hb 'batchId' '') -ne $batchId -or
        [string](Get-MapValue $hb 'groupId' '') -ne $GroupId -or
        [string](Get-MapValue $hb 'runnerCommit' '') -ne [string]$batch['runnerCommit']) {
        throw 'heartbeat.json batchId, groupId, or runnerCommit mismatch.'
    }
    $hbState = [string](Get-MapValue $hb 'state' '')
    if ($hbState -notin @('started', 'running', 'completed', 'terminating')) {
        throw "Invalid heartbeat state '$hbState'."
    }
    $hbTsStr = [string](Get-MapValue $hb 'timestampUtc' '')
    $hbTs = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse($hbTsStr, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$hbTs)) {
        throw "Invalid heartbeat timestampUtc '$hbTsStr'."
    }
    if (($hbTs - $NowUtc).TotalMinutes -gt $startupCapMinutes) {
        throw "Initial heartbeat arrived past S=${startupCapMinutes}m startup cap."
    }
}
catch {
    $launchErr = $_.Exception.Message
    $aciConfirmedAbsentOrStopped = $false

    if ($null -ne $AciReconciler) {
        try {
            $recRes = & $AciReconciler @{
                action             = 'reconcile-and-stop'
                containerGroupId   = $deterministicAciId
                resourceGroupName  = $runnerRgName
                containerGroupName = $containerGroupName
                subscriptionId     = [string]$batch['targetSubscriptionId']
            }
            if ($recRes -is [bool]) {
                $aciConfirmedAbsentOrStopped = $recRes
            }
            elseif ($null -ne $recRes) {
                $aciConfirmedAbsentOrStopped = [bool](Get-MapValue $recRes 'absentOrStopped' (Get-MapValue $recRes 'confirmedAbsentOrStopped' (Get-MapValue $recRes 'stopped' $false)))
            }
        }
        catch {
            $aciConfirmedAbsentOrStopped = $false
        }
    }
    elseif ($UseLiveAzureHandlers) {
        try {
            $existingCg = Get-AzContainerGroup -ResourceGroupName $runnerRgName -Name $containerGroupName -DefaultProfile $liveAzContext -ErrorAction SilentlyContinue
            if ($null -eq $existingCg) {
                $aciConfirmedAbsentOrStopped = $true
            }
            else {
                [void](Stop-AzContainerGroup -ResourceGroupName $runnerRgName -Name $containerGroupName -DefaultProfile $liveAzContext -ErrorAction Stop)
                $recheckCg = Get-AzContainerGroup -ResourceGroupName $runnerRgName -Name $containerGroupName -DefaultProfile $liveAzContext -ErrorAction SilentlyContinue
                $cgState = if ($null -ne $recheckCg -and $null -ne $recheckCg.InstanceView) { [string]$recheckCg.InstanceView.State } else { '' }
                if ($null -eq $recheckCg -or $cgState -in @('Stopped', 'Terminated', 'Succeeded', 'Failed')) {
                    $aciConfirmedAbsentOrStopped = $true
                }
            }
        }
        catch {
            $aciConfirmedAbsentOrStopped = $false
        }
    }

    if ($aciConfirmedAbsentOrStopped) {
        if ($null -ne $DisarmOperator) {
            try {
                [void](& $DisarmOperator @{
                    batchId = $batchId
                    groupId = $GroupId
                    layers  = @('layer3-aa-avdbm-runs', 'layer4-aa-avdbm-guard')
                    reason  = 'compensating-cleanup-aci-confirmed-absent-or-stopped'
                })
            }
            catch {
                Write-Warning "Compensating disarm after ACI stop failed: $($_.Exception.Message)"
            }
        }
        Write-Error "$launchErr Compensating cleanup confirmed ACI '$deterministicAciId' absent/stopped." -ErrorAction Continue
    }
    else {
        # Keep Layer 3 armed as fail-safe backstop until ACI is confirmed absent or stopped
        Write-Error "$launchErr Keeping Layer 3 armed until ACI '$deterministicAciId' is confirmed absent or stopped." -ErrorAction Continue
    }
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
