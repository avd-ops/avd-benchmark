#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Completes a DetachedAci run by verifying manifest outcome, log-chunk SHA-256 digests, and cleanup hygiene.

.DESCRIPTION
Reads back runner-<groupId>.manifest.json and verifies outcome == 'passed' (never trusting exit code 0 alone),
verifies SHA-256 read-back of every scrubbed log chunk in detached-logs, treats ACI stdout strictly as
best-effort diagnostics (redacting via Protect-RunnerRedactedText + Test-RunnerRedactedBytes before saving
off-host), enters preserve-and-alert mode (preserving rg-avdbm-runner-* and writing hold-<item>.json) if
the manifest is missing/corrupt or log-chunk SHA-256 read-back fails, deletes rg-avdbm-runner-* only after
log SHA-256 verification succeeds, disarms Layer 3/4 schedules, revokes ephemeral per-batch role
assignments, tracks Entra avd-bm-test-* cleanup, and writes hold-<item>.json on any failure.

.PARAMETER BatchFile
Path to the benchmark-batch/v1 JSON manifest.

.PARAMETER GroupId
Target group identifier for the completed DetachedAci run.

.PARAMETER ManifestPath
Path to runner-<groupId>.manifest.json emitted by the runner.

.PARAMETER LogChunkDirectory
Local or staged directory holding scrubbed log chunks for SHA-256 read-back verification.

.PARAMETER AciStdoutPath
Optional path to raw ACI container stdout treated as best-effort diagnostics and redacted before off-host save.

.PARAMETER HoldDirectory
Directory where hold-<item>.json is written when a detached run fails or requires preserve-and-alert.

.PARAMETER RunnerResourceGroupName
Ephemeral runner resource group name (rg-avdbm-runner-*) deleted only after durable log verification.

.PARAMETER EntraAuId
Optional Entra Administrative Unit ID tracked for avd-bm-test-* closeout cleanup.

.PARAMETER StorageOperator
Optional scriptblock handling storage read-back and post-verification runner RG deletion.

.PARAMETER DisarmOperator
Optional scriptblock disarming Layer 3 (aa-avdbm-runs) and Layer 4 (aa-avdbm-guard) schedules.

.PARAMETER RbacRevoker
Optional scriptblock revoking ephemeral per-batch role assignments.

.PARAMETER RedactedArtifactDir
Optional local directory holding redacted artifacts (including kql-<batchId>-<groupId>.redacted.json) for read-back verification.

.PARAMETER UseLiveAzureHandlers
Enable live Az.* Azure handler defaults from AvdBenchmarkAzureHandlers.psm1 when operator scriptblocks are omitted.

.PARAMETER OutputPath
Optional directory where redacted ACI stdout and closeout summary JSON are written.

.PARAMETER NowUtc
Reference UTC timestamp recorded on hold and closeout records. Defaults to current UTC time.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$BatchFile,

    [Parameter(Mandatory)]
    [string]$GroupId,

    [Parameter()]
    [string]$ManifestPath,

    [Parameter()]
    [string]$LogChunkDirectory,

    [Parameter()]
    [string]$AciStdoutPath,

    [Parameter(Mandatory)]
    [string]$HoldDirectory,

    [Parameter()]
    [string]$RunnerResourceGroupName,

    [Parameter()]
    [string]$EntraAuId,

    [Parameter()]
    [scriptblock]$StorageOperator,

    [Parameter()]
    [scriptblock]$DisarmOperator,

    [Parameter()]
    [scriptblock]$RbacRevoker,

    [Parameter()]
    [string]$RedactedArtifactDir,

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

function Write-HoldFile {
    param(
        [Parameter(Mandatory)][string]$Dir,
        [Parameter(Mandatory)][string]$Item,
        [Parameter(Mandatory)][string]$BatchId,
        [Parameter(Mandatory)][string]$GroupId,
        [Parameter(Mandatory)][string]$Reason,
        [Parameter(Mandatory)]$CodeHashes,
        [Parameter(Mandatory)][DateTimeOffset]$TimestampUtc,
        [Parameter()][string]$PreservedUntilUtc = ''
    )
    if (-not (Test-Path -LiteralPath $Dir)) {
        [void](New-Item -ItemType Directory -Path $Dir -Force)
    }
    $safeItem = ($Item -replace '[^A-Za-z0-9._-]', '-')
    $holdPath = Join-Path $Dir "hold-$safeItem.json"

    $ch = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $ch['sourceRepo'] = [string](Get-MapValue $CodeHashes 'sourceRepo' '')
    $ch['sourceSha'] = [string](Get-MapValue $CodeHashes 'sourceSha' '')
    $ch['runnerScriptSha256'] = [string](Get-MapValue $CodeHashes 'runnerScriptSha256' '')
    $ch['entrypointSha256'] = [string](Get-MapValue $CodeHashes 'entrypointSha256' '')

    $holdDoc = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $holdDoc['schema'] = 'avd-detached-hold/v1'
    $holdDoc['item'] = $Item
    $holdDoc['batchId'] = $BatchId
    $holdDoc['groupId'] = $GroupId
    $holdDoc['failedAtUtc'] = $TimestampUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    if (-not [string]::IsNullOrWhiteSpace($PreservedUntilUtc)) {
        $holdDoc['preservedUntilUtc'] = $PreservedUntilUtc
    }
    $holdDoc['reason'] = Protect-RunnerRedactedText -Text $Reason
    $holdDoc['codeHashes'] = $ch

    $canonical = ConvertTo-RunnerCanonicalJson -InputObject $holdDoc
    [System.IO.File]::WriteAllText($holdPath, ($canonical + "`n"), [System.Text.UTF8Encoding]::new($false))
    return $holdPath
}

$contractRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$batchSchemaPath = Join-Path $contractRoot 'contracts\benchmark-batch.schema.json'
if (-not (Test-Path -LiteralPath $batchSchemaPath -PathType Leaf)) {
    throw "Missing required contract schema: $batchSchemaPath"
}
$batchSchema = Read-RunnerJsonSafe -Path $batchSchemaPath
$batch = Read-RunnerJsonSafe -Path $BatchFile
[void](Test-RunnerJsonSchema -Data $batch -Schema $batchSchema -RootSchema $batchSchema -ThrowOnError)

$batchId = [string]$batch['batchId']
$hasLifecycleChain = ($null -ne (Get-MapValue $batch 'lifecycleChain' $null))
$group = @($batch['groups'] | Where-Object { [string](Get-MapValue $_ 'groupId' '') -eq $GroupId }) | Select-Object -First 1
if ($null -eq $group) {
    throw "Group '$GroupId' not found in batch '$batchId'."
}
$codeHashes = Get-MapValue $group 'codeHashes'

$liveAzContext = $null
if ($UseLiveAzureHandlers) {
    $handlersPath = Join-Path $PSScriptRoot 'AvdBenchmarkAzureHandlers.psm1'
    if (-not (Test-Path -LiteralPath $handlersPath -PathType Leaf)) {
        throw "UseLiveAzureHandlers requires missing module: $handlersPath"
    }
    Import-Module -Name $handlersPath -Force -ErrorAction Stop
    $liveAzContext = Assert-AvdAzureLiveContext `
        -CloudProfile ([string]$batch['cloudProfile']) `
        -ApprovedSubscriptions @([string]$batch['guardSubscriptionId'], [string]$batch['targetSubscriptionId']) `
        -RepoRoot $contractRoot

    if ($null -eq $StorageOperator) {
        $guardSub = [string]$batch['guardSubscriptionId']
        $targetSub = [string]$batch['targetSubscriptionId']
        $storageAccountName = if (-not [string]::IsNullOrWhiteSpace($env:AVDBM_STORAGE_ACCOUNT)) { $env:AVDBM_STORAGE_ACCOUNT } else { 'stavdbmguard' }
        $logsContainer = if (-not [string]::IsNullOrWhiteSpace($env:AVDBM_LOGS_CONTAINER)) { $env:AVDBM_LOGS_CONTAINER } else { 'detached-logs' }
        $recordsContainer = if (-not [string]::IsNullOrWhiteSpace($env:AVDBM_RECORDS_CONTAINER)) { $env:AVDBM_RECORDS_CONTAINER } else { 'records-detached' }
        $StorageOperator = {
            param($op)
            $act = [string]$op['action']
            $ctx = New-AzStorageContext -StorageAccountName $storageAccountName -UseConnectedAccount -ErrorAction Stop
            if ($act -eq 'verify-log-chunk') {
                $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("avdbm-verify-" + [guid]::NewGuid().ToString('N') + '.tmp')
                try {
                    [void](Get-AzStorageBlobContent -Container $logsContainer -Blob "$($op['batchId'])/$($op['groupId'])/$($op['chunkName'])" -Destination $tmp -Context $ctx -Force -ErrorAction Stop)
                    $b = [System.IO.File]::ReadAllBytes($tmp)
                    [void](Test-RunnerRedactedBytes -Bytes $b -ContextLabel ([string]$op['chunkName']))
                    $sha = Get-RunnerSha256Hex -Bytes $b
                    return @{ sha256 = $sha; verified = ($sha -ceq [string]$op['expectedSha256']) }
                }
                finally {
                    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
                }
            }
            elseif ($act -eq 'verify-kql-redacted') {
                $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("avdbm-verify-kql-" + [guid]::NewGuid().ToString('N') + '.tmp')
                try {
                    [void](Get-AzStorageBlobContent -Container $recordsContainer -Blob "$($op['batchId'])/$($op['groupId'])/$($op['kqlFileName'])" -Destination $tmp -Context $ctx -Force -ErrorAction Stop)
                    $b = [System.IO.File]::ReadAllBytes($tmp)
                    [void](Test-RunnerRedactedBytes -Bytes $b -ContextLabel ([string]$op['kqlFileName']))
                    $sha = Get-RunnerSha256Hex -Bytes $b
                    return @{ sha256 = $sha; verified = ($sha -ceq [string]$op['expectedSha256']) }
                }
                finally {
                    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
                }
            }
            elseif ($act -eq 'delete-runner-rg') {
                $rgName = [string]$op['resourceGroupName']
                if ($rgName -ceq 'rg-avdbm-guard') { throw 'Refusing to delete rg-avdbm-guard.' }
                [void](Set-AzContext -SubscriptionId $targetSub -Tenant $liveAzContext.Tenant.Id -ErrorAction Stop)
                [void](Remove-AzResourceGroup -Name $rgName -Force -ErrorAction Stop)
                return $true
            }
            throw "Unsupported StorageOperator action '$act'."
        }
    }

    if ($null -eq $DisarmOperator) {
        $guardSub = [string]$batch['guardSubscriptionId']
        $DisarmOperator = {
            param($op)
            [void](Set-AzContext -SubscriptionId $guardSub -Tenant $liveAzContext.Tenant.Id -ErrorAction Stop)
            $safeB = ([string]$op['batchId'] -replace '[^A-Za-z0-9-]', '-')
            $safeG = ([string]$op['groupId'] -replace '[^A-Za-z0-9-]', '-')
            foreach ($pair in @(
                @{ acct = 'aa-avdbm-runs'; sched = "sched-l3-$safeB-$safeG" },
                @{ acct = 'aa-avdbm-guard'; sched = "sched-l4-$safeB-$safeG" }
            )) {
                [void](Remove-AzAutomationSchedule -ResourceGroupName 'rg-avdbm-guard' -AutomationAccountName $pair.acct -Name $pair.sched -Force -ErrorAction SilentlyContinue)
            }
            return $true
        }
    }

    if ($null -eq $RbacRevoker) {
        $targetSub = [string]$batch['targetSubscriptionId']
        $RbacRevoker = {
            param($op)
            [void](Set-AzContext -SubscriptionId $targetSub -Tenant $liveAzContext.Tenant.Id -ErrorAction Stop)
            $batchScope = "/subscriptions/$targetSub/resourceGroups/avd-bm-batch-$($op['batchId'])"
            $assigns = @(Get-AzRoleAssignment -Scope $batchScope -ErrorAction SilentlyContinue)
            foreach ($ra in $assigns) {
                if ($ra.Scope -ieq $batchScope) {
                    [void](Remove-AzRoleAssignment -ObjectId $ra.ObjectId -RoleDefinitionId $ra.RoleDefinitionId -Scope $ra.Scope -ErrorAction Stop)
                }
            }
            return $true
        }
    }
}

# Best-effort ACI stdout redaction before saving off-host
$redactedStdoutPath = $null
if (-not [string]::IsNullOrWhiteSpace($AciStdoutPath) -and (Test-Path -LiteralPath $AciStdoutPath -PathType Leaf)) {
    $rawStdout = [System.IO.File]::ReadAllText($AciStdoutPath, [System.Text.UTF8Encoding]::new($false))
    $redactedStdout = Protect-RunnerRedactedText -Text $rawStdout
    $redactedBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($redactedStdout)
    [void](Test-RunnerRedactedBytes -Bytes $redactedBytes -ContextLabel 'aci-stdout')
    if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
        if (-not (Test-Path -LiteralPath $OutputPath)) {
            [void](New-Item -ItemType Directory -Path $OutputPath -Force)
        }
        $redactedStdoutPath = Join-Path $OutputPath "aci-stdout-$batchId-$GroupId.redacted.txt"
        [System.IO.File]::WriteAllBytes($redactedStdoutPath, $redactedBytes)
    }
}

$manifest = $null
$preserveAndAlert = $false
$logsVerified = $false
$failureReason = $null

# Step 1: Validate manifest existence and JSON integrity
if ([string]::IsNullOrWhiteSpace($ManifestPath) -or -not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
    $preserveAndAlert = $true
    $failureReason = "Missing runner manifest at '$ManifestPath'; entering preserve-and-alert mode."
}
else {
    try {
        $manifest = Read-RunnerJsonSafe -Path $ManifestPath
        if ([string](Get-MapValue $manifest 'schema' '') -ne 'avd-detached-manifest/v1') {
            throw 'Invalid manifest schema.'
        }
        if ([string](Get-MapValue $manifest 'batchId' '') -ne $batchId -or [string](Get-MapValue $manifest 'groupId' '') -ne $GroupId) {
            throw 'Manifest batchId/groupId mismatch.'
        }
    }
    catch {
        $preserveAndAlert = $true
        $manifest = $null
        $failureReason = "Corrupt runner manifest: $($_.Exception.Message); entering preserve-and-alert mode."
    }
}

# Step 2: Verify SHA-256 read-back of every scrubbed log chunk
if (-not $preserveAndAlert -and $null -ne $manifest) {
    try {
        $chunks = @(Get-MapValue $manifest 'logChunks' @())
        if ($chunks.Count -eq 0) {
            throw 'Manifest logChunks is empty; cannot verify detached run logs.'
        }
        foreach ($chunk in $chunks) {
            $chunkName = [string](Get-MapValue $chunk 'name' '')
            $expectedSha = [string](Get-MapValue $chunk 'sha256' '')
            if ([string]::IsNullOrWhiteSpace($chunkName) -or $expectedSha -notmatch '^[0-9a-f]{64}$') {
                throw "Malformed log chunk entry '$chunkName'."
            }
            $actualSha = $null
            if ($null -ne $StorageOperator) {
                $readRes = & $StorageOperator @{
                    action    = 'verify-log-chunk'
                    batchId   = $batchId
                    groupId   = $GroupId
                    chunkName = $chunkName
                    expectedSha256 = $expectedSha
                }
                if ($readRes -is [string]) {
                    $actualSha = $readRes
                }
                elseif ($readRes -is [bool]) {
                    if (-not $readRes) {
                        throw "Storage read-back failed for chunk '$chunkName'."
                    }
                    if (-not [string]::IsNullOrWhiteSpace($LogChunkDirectory)) {
                        $chunkPath = Join-Path $LogChunkDirectory $chunkName
                        if (-not (Test-Path -LiteralPath $chunkPath -PathType Leaf)) {
                            throw "Missing log chunk file '$chunkPath'."
                        }
                        $cBytes = [System.IO.File]::ReadAllBytes($chunkPath)
                        [void](Test-RunnerRedactedBytes -Bytes $cBytes -ContextLabel $chunkName)
                        $actualSha = Get-RunnerSha256Hex -Bytes $cBytes
                    }
                    else {
                        $actualSha = $expectedSha
                    }
                }
                else {
                    $actualSha = [string](Get-MapValue $readRes 'sha256' '')
                    if (-not [bool](Get-MapValue $readRes 'verified' ($actualSha -eq $expectedSha))) {
                        throw "Storage read-back failed for chunk '$chunkName'."
                    }
                }
            }
            elseif (-not [string]::IsNullOrWhiteSpace($LogChunkDirectory)) {
                $chunkPath = Join-Path $LogChunkDirectory $chunkName
                if (-not (Test-Path -LiteralPath $chunkPath -PathType Leaf)) {
                    throw "Missing log chunk file '$chunkPath'."
                }
                $cBytes = [System.IO.File]::ReadAllBytes($chunkPath)
                [void](Test-RunnerRedactedBytes -Bytes $cBytes -ContextLabel $chunkName)
                $actualSha = Get-RunnerSha256Hex -Bytes $cBytes
            }
            else {
                throw 'LogChunkDirectory or StorageOperator is required to verify manifest logChunks.'
            }

            if ($actualSha -ne $expectedSha) {
                throw "Log chunk SHA-256 mismatch for '$chunkName': expected $expectedSha, got $actualSha."
            }
        }
        # Verify kqlRedactedSha256 (mandatory when lifecycleChain is present; always verified when non-null)
        $kqlShaRaw = Get-MapValue $manifest 'kqlRedactedSha256' $null
        if ($hasLifecycleChain) {
            if ($null -eq $kqlShaRaw -or ([string]$kqlShaRaw) -notmatch '^[0-9a-f]{64}$') {
                throw 'Manifest kqlRedactedSha256 must be a non-null 64-character SHA-256 hex digest when lifecycleChain is present.'
            }
        }
        if ($null -ne $kqlShaRaw -and -not [string]::IsNullOrWhiteSpace([string]$kqlShaRaw)) {
            $expectedKqlSha = [string]$kqlShaRaw
            if ($expectedKqlSha -notmatch '^[0-9a-f]{64}$') {
                throw "Malformed kqlRedactedSha256 '$expectedKqlSha'."
            }
            $kqlFileName = "kql-$batchId-$GroupId.redacted.json"
            $localKqlPath = $null
            foreach ($candDir in @($RedactedArtifactDir, $LogChunkDirectory)) {
                if (-not [string]::IsNullOrWhiteSpace($candDir)) {
                    $candFile = Join-Path $candDir $kqlFileName
                    if (Test-Path -LiteralPath $candFile -PathType Leaf) {
                        $localKqlPath = $candFile
                        break
                    }
                }
            }

            $actualKqlSha = $null
            if ($null -ne $StorageOperator) {
                $kqlReadRes = & $StorageOperator @{
                    action         = 'verify-kql-redacted'
                    batchId        = $batchId
                    groupId        = $GroupId
                    kqlFileName    = $kqlFileName
                    expectedSha256 = $expectedKqlSha
                }
                if ($kqlReadRes -is [string]) {
                    $actualKqlSha = $kqlReadRes
                }
                elseif ($kqlReadRes -is [bool]) {
                    if (-not $kqlReadRes) {
                        throw "Storage read-back failed for KQL artifact '$kqlFileName'."
                    }
                    if ($null -ne $localKqlPath) {
                        $kBytes = [System.IO.File]::ReadAllBytes($localKqlPath)
                        [void](Test-RunnerRedactedBytes -Bytes $kBytes -ContextLabel $kqlFileName)
                        $actualKqlSha = Get-RunnerSha256Hex -Bytes $kBytes
                    }
                    elseif (-not [string]::IsNullOrWhiteSpace($RedactedArtifactDir)) {
                        throw "Missing KQL redacted artifact '$kqlFileName' in RedactedArtifactDir '$RedactedArtifactDir'."
                    }
                    else {
                        $actualKqlSha = $expectedKqlSha
                    }
                }
                else {
                    $actualKqlSha = [string](Get-MapValue $kqlReadRes 'sha256' '')
                    if (-not [bool](Get-MapValue $kqlReadRes 'verified' ($actualKqlSha -eq $expectedKqlSha))) {
                        throw "Storage read-back failed for KQL artifact '$kqlFileName'."
                    }
                }
            }
            elseif ($null -ne $localKqlPath) {
                $kBytes = [System.IO.File]::ReadAllBytes($localKqlPath)
                [void](Test-RunnerRedactedBytes -Bytes $kBytes -ContextLabel $kqlFileName)
                $actualKqlSha = Get-RunnerSha256Hex -Bytes $kBytes
            }
            else {
                throw "RedactedArtifactDir, LogChunkDirectory, or StorageOperator is required to verify KQL artifact '$kqlFileName'."
            }

            if ($actualKqlSha -ne $expectedKqlSha) {
                throw "KQL redacted SHA-256 mismatch for '$kqlFileName': expected $expectedKqlSha, got $actualKqlSha."
            }
        }
        $logsVerified = $true
    }
    catch {
        $preserveAndAlert = $true
        $logsVerified = $false
        $failureReason = "Log chunk / KQL SHA-256 read-back failed: $($_.Exception.Message); preserving runner RG."
    }
}

$preservedUntilUtc = if ($preserveAndAlert) {
    $NowUtc.ToUniversalTime().AddHours(72).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
}
else {
    ''
}

# Step 3: Check manifest outcome == 'passed' (never trust exitCode == 0 alone!)
$outcomePassed = $false
if (-not $preserveAndAlert -and $null -ne $manifest) {
    $outcome = [string](Get-MapValue $manifest 'outcome' '')
    $invOutcome = [string](Get-MapValue $manifest 'inventoryOutcome' 'unknown')
    if ($outcome -ne 'passed') {
        $failureReason = "Detached manifest outcome is '$outcome' (exitCode=$(Get-MapValue $manifest 'exitCode' 'null')); exitCode alone does not imply success."
    }
    elseif ($invOutcome -eq 'leftovers') {
        $failureReason = 'Post-teardown Resource Graph diff reported leftovers.'
    }
    else {
        $outcomePassed = $true
    }
}

# Step 4: Delete rg-avdbm-runner-* ONLY when logsVerified == true and NOT preserve-and-alert
$runnerRgDeleted = $false
if ($logsVerified -and -not $preserveAndAlert -and -not [string]::IsNullOrWhiteSpace($RunnerResourceGroupName)) {
    if ($null -ne $StorageOperator) {
        [void](& $StorageOperator @{
            action            = 'delete-runner-rg'
            batchId           = $batchId
            groupId           = $GroupId
            resourceGroupName = $RunnerResourceGroupName
        })
        $runnerRgDeleted = $true
    }
}

# Step 5: Always disarm Layer 3/4 schedules and revoke per-batch ephemeral roles (isolated try/catch)
$disarmed = $false
if ($null -ne $DisarmOperator) {
    try {
        [void](& $DisarmOperator @{
            batchId = $batchId
            groupId = $GroupId
            layers  = @('layer3-aa-avdbm-runs', 'layer4-aa-avdbm-guard')
        })
        $disarmed = $true
    }
    catch {
        $disarmErr = Protect-RunnerRedactedText -Text ("DisarmOperator failed: $($_.Exception.Message)")
        $outcomePassed = $false
        $failureReason = if ($failureReason) { "$failureReason; $disarmErr" } else { $disarmErr }
        Write-Error $disarmErr -ErrorAction Continue
    }
}

$rbacRevoked = $false
if ($null -ne $RbacRevoker) {
    try {
        [void](& $RbacRevoker @{
            batchId = $batchId
            groupId = $GroupId
        })
        $rbacRevoked = $true
    }
    catch {
        $rbacErr = Protect-RunnerRedactedText -Text ("RbacRevoker failed: $($_.Exception.Message)")
        $outcomePassed = $false
        $failureReason = if ($failureReason) { "$failureReason; $rbacErr" } else { $rbacErr }
        Write-Error $rbacErr -ErrorAction Continue
    }
}

# Step 6: Write hold-<item>.json on failure or preserve-and-alert
$holdPath = $null
if (-not $outcomePassed) {
    $holdPath = [string](Write-HoldFile `
        -Dir $HoldDirectory `
        -Item $GroupId `
        -BatchId $batchId `
        -GroupId $GroupId `
        -Reason $failureReason `
        -CodeHashes $codeHashes `
        -TimestampUtc $NowUtc `
        -PreservedUntilUtc $preservedUntilUtc)
}

$entraChecklist = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$entraChecklist['entraAuId'] = $EntraAuId
$entraChecklist['userPrefix'] = 'avd-bm-test-*'
$entraChecklist['cleanupRequired'] = (-not [string]::IsNullOrWhiteSpace($EntraAuId))

if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    if (-not (Test-Path -LiteralPath $OutputPath)) {
        [void](New-Item -ItemType Directory -Path $OutputPath -Force)
    }
    $summary = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $summary['schema'] = 'avd-detached-closeout/v1'
    $summary['batchId'] = $batchId
    $summary['groupId'] = $GroupId
    $summary['outcomePassed'] = $outcomePassed
    $summary['preserveAndAlert'] = $preserveAndAlert
    if (-not [string]::IsNullOrWhiteSpace($preservedUntilUtc)) {
        $summary['preservedUntilUtc'] = $preservedUntilUtc
    }
    $summary['logsVerified'] = $logsVerified
    $summary['runnerResourceGroupName'] = $RunnerResourceGroupName
    $summary['runnerRgDeleted'] = $runnerRgDeleted
    $summary['disarmed'] = $disarmed
    $summary['rbacRevoked'] = $rbacRevoked
    $summary['holdFile'] = $holdPath
    $summary['redactedStdoutPath'] = $redactedStdoutPath
    $summary['entraCleanup'] = $entraChecklist
    $summary['reason'] = if ($failureReason) { Protect-RunnerRedactedText -Text $failureReason } else { 'Detached run passed and closed cleanly.' }

    $sumPath = Join-Path $OutputPath "closeout-$batchId-$GroupId.json"
    $sumCanonical = ConvertTo-RunnerCanonicalJson -InputObject $summary
    [System.IO.File]::WriteAllText($sumPath, ($sumCanonical + "`n"), [System.Text.UTF8Encoding]::new($false))
}

if ($outcomePassed) {
    exit 0
}

Write-Error (Protect-RunnerRedactedText -Text $failureReason) -ErrorAction Continue
exit 1
