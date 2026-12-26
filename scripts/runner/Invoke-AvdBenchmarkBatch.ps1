#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Shared core dual-mode batch engine for Local attended and DetachedAci unattended execution.

.DESCRIPTION
Executes an approved benchmark-batch/v1 group in either Local mode or DetachedAci mode
(-RequireUnattended). Performs claim-once conditional locking, incremental stage RG ID
registration, optional Invoke-FederalAvdDeploy.ps1 Step A/B chaining with separate
sutEstimateDigest, Layer 1 internal deadline enforcement, strict reverse Step D teardown
(in-batch redaction and SHA-256 verification BEFORE compute/LA teardown; D.3 SUT compute
deallocate + bounded KQL flush/redaction + D.5 Invoke-FederalAvdDeploy.ps1 -Teardown strictly
gated on lifecycleChain and never executed in ExternalAttach mode), post-teardown Resource Graph
inventory diff (exiting 2 on leftovers), and emits runner-<groupId>.manifest.json.

.PARAMETER BatchFile
Path to the validated benchmark-batch/v1 JSON manifest.

.PARAMETER ApprovalFile
Path to the single-use approval.json file.

.PARAMETER GroupId
Target group identifier inside BatchFile to execute.

.PARAMETER RequireUnattended
Enforces DetachedAci unattended execution mode (requires executionMode == 'detached-aci' and executionClass == 'unattended').

.PARAMETER HandoffFile
Optional path to a federalavd-handoff/v1 JSON file for ExternalAttach or chained verification.

.PARAMETER SutConfigPath
Optional path to the FederalAVD deploy-config/v1 JSON used when lifecycleChain is configured.

.PARAMETER FederalAvdPath
Optional path to the pinned Azure/FederalAVD checkout used in chained lifecycle deployments.

.PARAMETER FederalAvdDeployScript
Optional path to scripts/deploy/Invoke-FederalAvdDeploy.ps1 for chained Step A deploy and Step D.5 teardown.

.PARAMETER TenantId
Microsoft Entra tenant GUID mandatory for chained Step A and Step D.5 teardown.

.PARAMETER ApprovedSubscriptions
Explicit subscription GUID allowlist mandatory for chained Step A and Step D.5 teardown.

.PARAMETER OutputPath
Output directory for claims, checkpoints, and default manifest/artifact outputs.

.PARAMETER ManifestOutputPath
Explicit output file path for runner-<groupId>.manifest.json.

.PARAMETER RedactedArtifactDir
Directory holding redacted output artifacts verified for redactedArtifactSha256.

.PARAMETER LogChunkDirectory
Directory containing scrubbed log chunks hashed into manifest.logChunks.

.PARAMETER ClaimHandler
Optional scriptblock performing atomic conditional claim (If-None-Match: *). Returning false or throwing aborts.

.PARAMETER StageRegistrar
Optional scriptblock registering immutable stage Resource Group IDs (and optional Step A deploy) with Layer 3.

.PARAMETER WorkloadExecutor
Optional scriptblock executing Step C trials inside the Layer 1 internal deadline.

.PARAMETER SutUninstaller
Optional scriptblock uninstalling guest payloads from target SUTs in Step D.2.

.PARAMETER SutDeallocator
Optional scriptblock deallocating SUT compute while keeping Log Analytics alive in chained Step D.3.

.PARAMETER KqlCollector
Optional scriptblock collecting parameterized KQL tables in chained Step D.3 before LA deletion.

.PARAMETER TeardownExecutor
Optional scriptblock executing Step D.4 (avd-bm-batch-*) and chained Step D.5 teardown.

.PARAMETER ResourceGraphDiffer
Optional scriptblock running post-teardown Azure Resource Graph inventory diff in Step D.6.

.PARAMETER IngestionFlushTimeoutMinutes
Bounded flush timeout in minutes (1..60) between SUT deallocate and KQL collection in chained Step D.3. Defaults to 15.

.PARAMETER NowUtc
Reference UTC timestamp anchoring the Layer 1 schedule. Defaults to current UTC time.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$BatchFile,

    [Parameter(Mandatory)]
    [string]$ApprovalFile,

    [Parameter(Mandatory)]
    [string]$GroupId,

    [Parameter()]
    [switch]$RequireUnattended,

    [Parameter()]
    [string]$HandoffFile,

    [Parameter()]
    [string]$SutConfigPath,

    [Parameter()]
    [string]$FederalAvdPath,

    [Parameter()]
    [string]$FederalAvdDeployScript,

    [Parameter()]
    [string]$TenantId,

    [Parameter()]
    [string[]]$ApprovedSubscriptions = @(),

    [Parameter()]
    [string]$OutputPath,

    [Parameter()]
    [string]$ManifestOutputPath,

    [Parameter()]
    [string]$RedactedArtifactDir,

    [Parameter()]
    [string]$LogChunkDirectory,

    [Parameter()]
    [scriptblock]$ClaimHandler,

    [Parameter()]
    [scriptblock]$StageRegistrar,

    [Parameter()]
    [scriptblock]$WorkloadExecutor,

    [Parameter()]
    [scriptblock]$SutUninstaller,

    [Parameter()]
    [scriptblock]$SutDeallocator,

    [Parameter()]
    [scriptblock]$KqlCollector,

    [Parameter()]
    [scriptblock]$TeardownExecutor,

    [Parameter()]
    [scriptblock]$ResourceGraphDiffer,

    [Parameter()]
    [ValidateRange(1, 60)]
    [int]$IngestionFlushTimeoutMinutes = 15,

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

function Register-ImmutableRgId {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$List,
        [Parameter(Mandatory)][string]$RgId
    )
    if ($RgId -notmatch '^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[^/]+$') {
        throw "Invalid immutable ARM resource group ID: $RgId"
    }
    if ($RgId -match '/resourceGroups/rg-avdbm-guard$') {
        throw "Refusing to register guard resource group for teardown: $RgId"
    }
    if (-not $List.Contains($RgId)) {
        $List.Add($RgId)
    }
}

function Get-RedactedDirectoryAggregateSha256 {
    param(
        [Parameter(Mandatory)][string]$DirectoryPath,
        [Parameter()][string[]]$ExtraKnownValues = @()
    )
    if (-not (Test-Path -LiteralPath $DirectoryPath -PathType Container)) {
        return $null
    }
    $files = @(Get-ChildItem -LiteralPath $DirectoryPath -Recurse -File | Sort-Object FullName)
    if ($files.Count -eq 0) {
        return $null
    }
    $sb = [System.Text.StringBuilder]::new()
    $rootFull = [System.IO.Path]::GetFullPath($DirectoryPath).TrimEnd('\', '/')
    foreach ($f in $files) {
        $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
        [void](Test-RunnerRedactedBytes -Bytes $bytes -KnownValues $ExtraKnownValues -ContextLabel $f.Name)
        $sha = Get-RunnerSha256Hex -Bytes $bytes
        $rel = $f.FullName.Substring($rootFull.Length).TrimStart('\', '/').Replace('\', '/')
        [void]$sb.Append("$rel`:$sha`n")
    }
    return (Get-RunnerSha256Hex -Text $sb.ToString())
}

$contractRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$batchSchemaPath = Join-Path $contractRoot 'contracts\benchmark-batch.schema.json'
$approvalSchemaPath = Join-Path $contractRoot 'contracts\approval.schema.json'
$handoffSchemaPath = Join-Path $contractRoot 'contracts\federalavd-handoff.schema.json'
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

$batchId = [string]$batch['batchId']
$executionMode = [string]$batch['executionMode']
$targetSub = [string]$batch['targetSubscriptionId']
$group = @($batch['groups'] | Where-Object { [string](Get-MapValue $_ 'groupId' '') -eq $GroupId }) | Select-Object -First 1
if ($null -eq $group) {
    throw "Group '$GroupId' not found in batch '$batchId'."
}

if ($RequireUnattended) {
    if ($executionMode -ne 'detached-aci') {
        throw "RequireUnattended requires executionMode 'detached-aci', got '$executionMode'."
    }
    if ([string](Get-MapValue $group 'executionClass' '') -ne 'unattended') {
        throw "RequireUnattended requires group '$GroupId' executionClass 'unattended'."
    }
}

$lifecycleChain = Get-MapValue $batch 'lifecycleChain'
$hasLifecycleChain = ($null -ne $lifecycleChain)
if ([string]::IsNullOrWhiteSpace($FederalAvdDeployScript) -and -not [string]::IsNullOrWhiteSpace($FederalAvdPath)) {
    $candidateDeploy = Join-Path $FederalAvdPath 'scripts\deploy\Invoke-FederalAvdDeploy.ps1'
    if (Test-Path -LiteralPath $candidateDeploy -PathType Leaf) {
        $FederalAvdDeployScript = $candidateDeploy
    }
}

# Claim-once conditional write (If-None-Match: * / exclusive lock)
$claimSpec = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$claimSpec['batchId'] = $batchId
$claimSpec['groupId'] = $GroupId
$claimSpec['executionMode'] = $executionMode
$claimSpec['claimedAtUtc'] = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)

if ($null -ne $ClaimHandler) {
    $claimRes = & $ClaimHandler $claimSpec
    $claimed = if ($claimRes -is [bool]) { $claimRes } elseif ($null -ne $claimRes) { [bool](Get-MapValue $claimRes 'claimed' $true) } else { $false }
    if (-not $claimed) {
        Write-Error "Duplicate execution blocked: claim-once rejected for $batchId/$GroupId." -ErrorAction Continue
        exit 1
    }
}
elseif (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    if (-not (Test-Path -LiteralPath $OutputPath)) {
        [void](New-Item -ItemType Directory -Path $OutputPath -Force)
    }
    $lockPath = Join-Path $OutputPath "claim-$batchId-$GroupId.lock"
    try {
        $fs = [System.IO.File]::Open($lockPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $claimBytes = [System.Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-RunnerCanonicalJson -InputObject $claimSpec) + "`n")
            $fs.Write($claimBytes, 0, $claimBytes.Length)
        }
        finally {
            $fs.Dispose()
        }
    }
    catch [System.IO.IOException] {
        Write-Error "Duplicate execution blocked: claim lock already exists at $lockPath." -ErrorAction Continue
        exit 1
    }
}

$registeredRgs = [System.Collections.Generic.List[string]]::new()
$batchRgId = "/subscriptions/$targetSub/resourceGroups/avd-bm-batch-$batchId"
Register-ImmutableRgId -List $registeredRgs -RgId $batchRgId
if ($null -ne $StageRegistrar) {
    [void](& $StageRegistrar @{ stage = 'batch-init'; batchId = $batchId; groupId = $GroupId; resourceGroupIds = @($batchRgId) })
}

$handoff = $null
if (-not [string]::IsNullOrWhiteSpace($HandoffFile)) {
    $handoff = Read-RunnerJsonSafe -Path $HandoffFile
    if (Test-Path -LiteralPath $handoffSchemaPath -PathType Leaf) {
        $handoffSchema = Read-RunnerJsonSafe -Path $handoffSchemaPath
        [void](Test-RunnerJsonSchema -Data $handoff -Schema $handoffSchema -RootSchema $handoffSchema -ThrowOnError)
    }
}

$checkpointPath = if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    Join-Path $OutputPath 'deploy-checkpoint.json'
}
else {
    Join-Path ([System.IO.Path]::GetTempPath()) "deploy-checkpoint-$batchId-$GroupId.json"
}

$schedule = Get-RunnerCascadeSchedule -LaunchTimeUtc $NowUtc -EstimatedHours ([double]$group['estimatedHours'])
$runFailed = $false
$runErrorMsg = ''
$workloadResult = $null
$redactedArtifactSha256 = $null
$kqlRedactedSha256 = $null
$inventoryOutcome = 'unknown'
$teardownSteps = [System.Collections.Generic.List[string]]::new()

try {
    if ($hasLifecycleChain) {
        if ([string]::IsNullOrWhiteSpace($TenantId) -or @($ApprovedSubscriptions).Count -eq 0) {
            throw 'Chained lifecycleChain execution requires explicit TenantId and ApprovedSubscriptions.'
        }
        $sutDigest = [string](Get-MapValue $lifecycleChain 'sutEstimateDigest' '')
        if ($sutDigest -notmatch '^[0-9a-f]{64}$') {
            throw 'lifecycleChain.sutEstimateDigest must be a valid 64-char SHA-256 hex digest.'
        }

        if ($null -ne $StageRegistrar) {
            $stepARes = & $StageRegistrar @{
                stage                = 'step-a-deploy'
                batchId              = $batchId
                groupId              = $GroupId
                sutConfigPath        = $SutConfigPath
                sutEstimateDigest    = $sutDigest
                tenantId             = $TenantId
                approvedSubscriptions = @($ApprovedSubscriptions)
                checkpointPath       = $checkpointPath
            }
            $createdRgs = @(Get-MapValue $stepARes 'createdResourceGroups' @())
            foreach ($rg in $createdRgs) {
                Register-ImmutableRgId -List $registeredRgs -RgId ([string]$rg)
            }
        }
        elseif (-not [string]::IsNullOrWhiteSpace($FederalAvdDeployScript)) {
            if ([string]::IsNullOrWhiteSpace($SutConfigPath)) {
                throw 'SutConfigPath is required for chained Step A Invoke-FederalAvdDeploy.ps1 execution.'
            }
            $sutUsd = [Math]::Round([decimal]$batch['writtenCostEstimate']['sutEstimateUsd'], 2, [System.MidpointRounding]::AwayFromZero)
            $goRef = [string]$approval['goBatchRef']
            $deployParams = @{
                ConfigFile            = $SutConfigPath
                Unattended            = $true
                ApproveEstimate       = $sutUsd
                ApproveEstimateDigest = $sutDigest
                GoBatchRef            = $goRef
                TenantId              = $TenantId
                ApprovedSubscriptions = $ApprovedSubscriptions
            }
            if (-not [string]::IsNullOrWhiteSpace($FederalAvdPath)) {
                $deployParams['FederalAvdPath'] = $FederalAvdPath
            }
            & $FederalAvdDeployScript @deployParams
            if ($LASTEXITCODE -ne 0) {
                throw "Chained Step A Invoke-FederalAvdDeploy.ps1 exited with code $LASTEXITCODE."
            }
            if (Test-Path -LiteralPath $checkpointPath -PathType Leaf) {
                $cp = Read-RunnerJsonSafe -Path $checkpointPath
                foreach ($rg in @(Get-MapValue $cp 'createdResourceGroups' @())) {
                    Register-ImmutableRgId -List $registeredRgs -RgId ([string]$rg)
                }
            }
        }
    }

    # Step C: Execute benchmark trials within Layer 1 internal deadline
    $execCtx = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $execCtx['batchId'] = $batchId
    $execCtx['groupId'] = $GroupId
    $execCtx['executionMode'] = $executionMode
    $execCtx['internalDeadlineUtc'] = $schedule.InternalDeadlineUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $execCtx['trialParams'] = Get-MapValue $group 'trialParams'
    $execCtx['steps'] = Get-MapValue $group 'steps'
    $execCtx['handoff'] = $handoff
    $execCtx['registeredResourceGroupIds'] = @($registeredRgs.ToArray())

    if ($null -ne $WorkloadExecutor) {
        $workloadResult = & $WorkloadExecutor $execCtx
        $wSuccess = Get-MapValue $workloadResult 'success' $true
        if (-not [bool]$wSuccess) {
            $runFailed = $true
            $runErrorMsg = [string](Get-MapValue $workloadResult 'error' 'WorkloadExecutor reported failure.')
        }
    }
}
catch {
    $runFailed = $true
    $runErrorMsg = $_.Exception.Message
}
finally {
    # Step D: Strict reverse teardown order
    try {
        # Step D.1: Allowlisted in-batch redaction & keep-copy SHA-256 verification BEFORE any compute stop or LA delete
        $teardownSteps.Add('D.1-redact-and-verify')
        $rawDir = Get-MapValue $workloadResult 'rawArtifactDir' $null
        $resolvedRedactedDir = if (-not [string]::IsNullOrWhiteSpace($RedactedArtifactDir)) {
            $RedactedArtifactDir
        }
        elseif (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
            Join-Path $OutputPath 'redacted-artifacts'
        }
        else {
            $null
        }

        if ($null -ne $rawDir -and (Test-Path -LiteralPath ([string]$rawDir) -PathType Container) -and -not [string]::IsNullOrWhiteSpace($resolvedRedactedDir)) {
            [void](Invoke-RunnerArchiveRedaction -SourceDirectory ([string]$rawDir) -OutputDirectory $resolvedRedactedDir)
            $redactedArtifactSha256 = Get-RedactedDirectoryAggregateSha256 -DirectoryPath $resolvedRedactedDir
        }
        elseif (-not [string]::IsNullOrWhiteSpace($resolvedRedactedDir) -and (Test-Path -LiteralPath $resolvedRedactedDir -PathType Container)) {
            $redactedArtifactSha256 = Get-RedactedDirectoryAggregateSha256 -DirectoryPath $resolvedRedactedDir
        }
        if ([string]::IsNullOrWhiteSpace($redactedArtifactSha256)) {
            $candidateSha = [string](Get-MapValue $workloadResult 'redactedArtifactSha256' '')
            if ($candidateSha -match '^[0-9a-f]{64}$') {
                $redactedArtifactSha256 = $candidateSha
            }
        }

        # Step D.2: Guest payload uninstall on target SUTs
        $teardownSteps.Add('D.2-sut-uninstall')
        if ($null -ne $SutUninstaller) {
            $hpMgmt = [string](Get-MapValue $handoff 'hostPoolManagement' (Get-MapValue (Get-MapValue $batch 'handoffRef') 'hostPoolManagement' 'standard'))
            [void](& $SutUninstaller @{
                batchId            = $batchId
                groupId            = $GroupId
                hostPoolManagement = $hpMgmt
                handoff            = $handoff
            })
        }

        # Step D.3: Chained lifecycleChain ONLY (never deallocate external SUTs or touch external LA in ExternalAttach)
        if ($hasLifecycleChain) {
            $teardownSteps.Add('D.3-sut-deallocate-and-kql')
            if ($null -ne $SutDeallocator) {
                [void](& $SutDeallocator @{
                    batchId                    = $batchId
                    groupId                    = $GroupId
                    keepLogAnalyticsAlive      = $true
                    registeredResourceGroupIds = @($registeredRgs.ToArray())
                })
            }

            if ($null -ne $KqlCollector) {
                $kqlTables = @(
                    'WVDConnections',
                    'WVDConnectionNetworkData',
                    'WVDConnectionGraphicsData',
                    'WVDAgentHealthStatus',
                    'WVDErrors',
                    '_LogOperation',
                    'Usage'
                )
                $kqlRaw = & $KqlCollector @{
                    batchId                    = $batchId
                    groupId                    = $GroupId
                    tables                     = $kqlTables
                    ingestionFlushTimeoutMin   = $IngestionFlushTimeoutMinutes
                }
                $kqlText = if ($kqlRaw -is [string]) { $kqlRaw } else { ConvertTo-RunnerCanonicalJson -InputObject $kqlRaw }
                $kqlRedacted = Protect-RunnerRedactedText -Text $kqlText
                $kqlBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($kqlRedacted)
                [void](Test-RunnerRedactedBytes -Bytes $kqlBytes -ContextLabel 'step-d3-kql')
                $kqlRedactedSha256 = Get-RunnerSha256Hex -Bytes $kqlBytes
                if (-not [string]::IsNullOrWhiteSpace($resolvedRedactedDir)) {
                    if (-not (Test-Path -LiteralPath $resolvedRedactedDir)) {
                        [void](New-Item -ItemType Directory -Path $resolvedRedactedDir -Force)
                    }
                    $kqlOutPath = Join-Path $resolvedRedactedDir "kql-$batchId-$GroupId.redacted.json"
                    [System.IO.File]::WriteAllBytes($kqlOutPath, $kqlBytes)
                    $readBackSha = Get-RunnerSha256Hex -Path $kqlOutPath
                    if ($readBackSha -ne $kqlRedactedSha256) {
                        throw 'Step D.3 KQL redacted keep-copy read-back SHA-256 verification failed.'
                    }
                }
            }
        }

        # Step D.4: Delete avd-bm-batch-* (both ExternalAttach and chained modes)
        $teardownSteps.Add('D.4-delete-batch-rg')
        if ($null -ne $TeardownExecutor) {
            [void](& $TeardownExecutor @{
                scope                      = 'batch-rg'
                batchId                    = $batchId
                groupId                    = $GroupId
                batchResourceGroupId       = $batchRgId
                registeredResourceGroupIds = @($registeredRgs.ToArray())
            })
        }

        # Step D.5: Chained lifecycleChain ONLY (Invoke-FederalAvdDeploy.ps1 -Teardown with mandatory TenantId & ApprovedSubscriptions)
        if ($hasLifecycleChain) {
            $teardownSteps.Add('D.5-chained-sut-teardown')
            if ([string]::IsNullOrWhiteSpace($TenantId) -or @($ApprovedSubscriptions).Count -eq 0) {
                throw 'Chained Step D.5 teardown requires mandatory -TenantId and -ApprovedSubscriptions.'
            }
            if ($null -ne $TeardownExecutor) {
                [void](& $TeardownExecutor @{
                    scope                  = 'chained-sut'
                    batchId                = $batchId
                    groupId                = $GroupId
                    resume                 = $checkpointPath
                    tenantId               = $TenantId
                    approvedSubscriptions  = @($ApprovedSubscriptions)
                    teardown               = $true
                    execute                = $true
                    discardLastCopy        = $true
                    unattended             = $true
                    federalAvdDeployScript = $FederalAvdDeployScript
                })
            }
            elseif (-not [string]::IsNullOrWhiteSpace($FederalAvdDeployScript) -and (Test-Path -LiteralPath $FederalAvdDeployScript -PathType Leaf)) {
                $teardownParams = @{
                    Teardown              = $true
                    Resume                = $checkpointPath
                    TenantId              = $TenantId
                    ApprovedSubscriptions = $ApprovedSubscriptions
                    Execute               = $true
                    DiscardLastCopy       = $true
                    Unattended            = $true
                }
                if (-not [string]::IsNullOrWhiteSpace($FederalAvdPath)) {
                    $teardownParams['FederalAvdPath'] = $FederalAvdPath
                }
                & $FederalAvdDeployScript @teardownParams
                if ($LASTEXITCODE -ne 0) {
                    throw "Chained Step D.5 Invoke-FederalAvdDeploy.ps1 -Teardown exited with code $LASTEXITCODE."
                }
            }
            else {
                throw 'Chained Step D.5 teardown requires TeardownExecutor or valid FederalAvdDeployScript.'
            }
        }

        # Step D.6: Post-teardown Resource Graph inventory diff
        $teardownSteps.Add('D.6-resource-graph-diff')
        if ($null -ne $ResourceGraphDiffer) {
            $diffRes = & $ResourceGraphDiffer @{
                batchId                    = $batchId
                groupId                    = $GroupId
                mode                       = $(if ($hasLifecycleChain) { 'chained' } else { 'external-attach' })
                registeredResourceGroupIds = @($registeredRgs.ToArray())
            }
            if ($diffRes -is [string]) {
                $inventoryOutcome = $diffRes
            }
            elseif ($null -ne $diffRes) {
                $hasLeftoversProp = (($diffRes -is [System.Collections.IDictionary] -and $diffRes.Contains('leftovers')) -or
                    ($null -ne $diffRes.PSObject.Properties['leftovers']))
                $leftoverItems = @(Get-MapValue $diffRes 'leftovers' @())
                if ($leftoverItems.Count -gt 0) {
                    $inventoryOutcome = 'leftovers'
                }
                else {
                    $explicitOutcome = Get-MapValue $diffRes 'inventoryOutcome' (Get-MapValue $diffRes 'outcome' $null)
                    if (-not [string]::IsNullOrWhiteSpace([string]$explicitOutcome)) {
                        $inventoryOutcome = [string]$explicitOutcome
                    }
                    elseif ($hasLeftoversProp) {
                        $inventoryOutcome = 'clean'
                    }
                    else {
                        $inventoryOutcome = 'unknown'
                    }
                }
            }
            if ($inventoryOutcome -notin @('clean', 'leftovers', 'unknown')) {
                $inventoryOutcome = 'unknown'
            }
        }
    }
    catch {
        $runFailed = $true
        $runErrorMsg = "$runErrorMsg; Teardown error: $($_.Exception.Message)".Trim('; ')
    }
}

$logChunksList = [System.Collections.Generic.List[object]]::new()
if (-not [string]::IsNullOrWhiteSpace($LogChunkDirectory) -and (Test-Path -LiteralPath $LogChunkDirectory -PathType Container)) {
    $chunkFiles = @(Get-ChildItem -LiteralPath $LogChunkDirectory -File | Sort-Object Name)
    foreach ($cf in $chunkFiles) {
        $cBytes = [System.IO.File]::ReadAllBytes($cf.FullName)
        [void](Test-RunnerRedactedBytes -Bytes $cBytes -ContextLabel $cf.Name)
        $cObj = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $cObj['name'] = $cf.Name
        $cObj['sha256'] = Get-RunnerSha256Hex -Bytes $cBytes
        $logChunksList.Add($cObj)
    }
}

$finalExitCode = 0
if ($inventoryOutcome -eq 'leftovers') {
    $finalExitCode = 2
}
elseif ($runFailed) {
    $finalExitCode = 1
}

$outcome = if ($finalExitCode -eq 0) { 'passed' } else { 'failed' }

$manifest = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$manifest['schema'] = 'avd-detached-manifest/v1'
$manifest['batchId'] = $batchId
$manifest['groupId'] = $GroupId
$manifest['executionMode'] = $executionMode
$manifest['outcome'] = $outcome
$manifest['exitCode'] = $finalExitCode
$manifest['completedAtUtc'] = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
$manifest['redactedArtifactSha256'] = $redactedArtifactSha256
$manifest['inventoryOutcome'] = $inventoryOutcome
$manifest['logChunks'] = @($logChunksList.ToArray())

$resolvedManifestPath = if (-not [string]::IsNullOrWhiteSpace($ManifestOutputPath)) {
    $ManifestOutputPath
}
elseif (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    Join-Path $OutputPath "runner-$GroupId.manifest.json"
}
else {
    $null
}

if (-not [string]::IsNullOrWhiteSpace($resolvedManifestPath)) {
    $mParent = Split-Path -Parent $resolvedManifestPath
    if (-not [string]::IsNullOrWhiteSpace($mParent) -and -not (Test-Path -LiteralPath $mParent)) {
        [void](New-Item -ItemType Directory -Path $mParent -Force)
    }
    $mCanonical = ConvertTo-RunnerCanonicalJson -InputObject $manifest
    [System.IO.File]::WriteAllText($resolvedManifestPath, ($mCanonical + "`n"), [System.Text.UTF8Encoding]::new($false))
}

if ($runFailed -and -not [string]::IsNullOrWhiteSpace($runErrorMsg)) {
    Write-Error (Protect-RunnerRedactedText -Text $runErrorMsg) -ErrorAction Continue
}

exit $finalExitCode
