#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest

$script:RunnerModulePath = Join-Path $PSScriptRoot 'AvdBenchmarkRunner.psm1'
if ((Test-Path -LiteralPath $script:RunnerModulePath -PathType Leaf) -and -not (Get-Module -Name 'AvdBenchmarkRunner')) {
    Import-Module -Name $script:RunnerModulePath -Global -ErrorAction Stop
}

$script:AdapterGuidRegex = '\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z'
$script:AdapterArmRgIdRegex = '\A/subscriptions/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/resourceGroups/([A-Za-z0-9._()-]{1,90})\z'
$script:AdapterIsoUtcRegex = '\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z\z'
$script:AdapterSafeTokenRegex = '\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z'
$script:AdapterOpenRunStatuses = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@('open', 'running', 'claiming', 'preserving'),
    [System.StringComparer]::OrdinalIgnoreCase
)

function Test-AdapterHasFieldInternal {
    param(
        [AllowNull()]$InputObject,
        [Parameter(Mandatory)][string]$Name
    )
    if ($null -eq $InputObject) {
        return $false
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if (([System.Collections.IDictionary]$InputObject).Contains($Name)) {
            return $true
        }
        foreach ($k in $InputObject.Keys) {
            if ([string]$k -ieq $Name) {
                return $true
            }
        }
        return $false
    }
    foreach ($p in $InputObject.PSObject.Properties) {
        if ($p.Name -ieq $Name) {
            return $true
        }
    }
    return $false
}

function Get-AdapterFieldInternal {
    param(
        [AllowNull()]$InputObject,
        [Parameter(Mandatory)][string]$Name,
        [AllowNull()]$Default = $null
    )
    if ($null -eq $InputObject) {
        return $Default
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if (([System.Collections.IDictionary]$InputObject).Contains($Name)) {
            return $InputObject[$Name]
        }
        foreach ($k in $InputObject.Keys) {
            if ([string]$k -ieq $Name) {
                return $InputObject[$k]
            }
        }
        return $Default
    }
    $prop = $InputObject.PSObject.Properties[$Name]
    if ($null -ne $prop) {
        return $prop.Value
    }
    foreach ($p in $InputObject.PSObject.Properties) {
        if ($p.Name -ieq $Name) {
            return $p.Value
        }
    }
    return $Default
}

function Assert-AdapterImmutableRgIdInternal {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$ResourceGroupId)

    if ([string]::IsNullOrWhiteSpace($ResourceGroupId) -or $ResourceGroupId -cnotmatch $script:AdapterArmRgIdRegex) {
        throw "Invalid immutable ARM resource group ID '$ResourceGroupId' (expected /subscriptions/<guid>/resourceGroups/<name>)."
    }
    $rgName = $Matches[2]
    if ($rgName -ieq 'rg-avdbm-guard') {
        throw "Refusing protected guard resource group 'rg-avdbm-guard'."
    }
    return [pscustomobject]@{
        ResourceGroupId   = $ResourceGroupId
        SubscriptionId    = $Matches[1]
        ResourceGroupName = $rgName
    }
}

function Test-AdapterRunRecordIsOpenInternal {
    param(
        [AllowNull()]$RunRecord,
        [Parameter(Mandatory)][string]$TargetSandbox
    )

    if ($null -eq $RunRecord) {
        return $true
    }
    if ($RunRecord -is [string]) {
        return (-not [string]::IsNullOrWhiteSpace($RunRecord))
    }

    if (Test-AdapterHasFieldInternal -InputObject $RunRecord -Name 'targetSandbox') {
        $recSandbox = [string](Get-AdapterFieldInternal -InputObject $RunRecord -Name 'targetSandbox' '')
        if (-not [string]::IsNullOrWhiteSpace($recSandbox) -and ($recSandbox -ine $TargetSandbox)) {
            return $false
        }
    }

    $status = [string](Get-AdapterFieldInternal -InputObject $RunRecord -Name 'status' '')
    if (-not [string]::IsNullOrWhiteSpace($status) -and $script:AdapterOpenRunStatuses.Contains($status)) {
        return $true
    }

    $closedAt = Get-AdapterFieldInternal -InputObject $RunRecord -Name 'closedAtUtc' $null
    if ($null -eq $closedAt -or [string]::IsNullOrWhiteSpace([string]$closedAt)) {
        return $true
    }

    return $false
}

function Test-AdapterSingleBackendZeroOpenRunsInternal {
    param(
        [Parameter(Mandatory)][ValidateSet('avdbm', 'avdlz')][string]$BackendName,
        [Parameter(Mandatory)][string]$TargetSandbox,
        [Parameter(Mandatory)][string]$GuardBackend,
        [AllowNull()][scriptblock]$OpenRunsChecker,
        [AllowEmptyString()][string]$RunStoreDir
    )

    $hasChecker = ($null -ne $OpenRunsChecker)
    $hasDir = (-not [string]::IsNullOrWhiteSpace($RunStoreDir))
    if (-not $hasChecker -and -not $hasDir) {
        throw [System.InvalidOperationException]::new("Cannot prove zero open runs for backend '$BackendName': neither open-runs checker nor run-store directory was provided.")
    }

    if ($hasChecker) {
        try {
            $res = & $OpenRunsChecker ([ordered]@{
                TargetSandbox  = $TargetSandbox
                GuardBackend   = $GuardBackend
                BackendChecked = $BackendName
            })
        }
        catch {
            throw [System.InvalidOperationException]::new("Open-run check failed for backend '$BackendName': $($_.Exception.Message)", $_.Exception)
        }

        if ($null -eq $res) {
            throw [System.InvalidOperationException]::new("Open-run check for backend '$BackendName' returned null and cannot prove zero open runs.")
        }

        if ($res -is [bool]) {
            if (-not $res) {
                throw [System.InvalidOperationException]::new("Open-run check for backend '$BackendName' reported open runs or failure (false).")
            }
        }
        elseif ($res -is [int] -or $res -is [long]) {
            if ([long]$res -gt 0) {
                throw [System.InvalidOperationException]::new("Backend '$BackendName' has $res open run(s) on sandbox '$TargetSandbox'.")
            }
        }
        elseif ($res -is [System.Collections.IDictionary] -or ($res -is [System.Management.Automation.PSObject] -and -not ($res -is [System.Collections.IList]))) {
            if (Test-AdapterHasFieldInternal -InputObject $res -Name 'proven') {
                if (-not [bool](Get-AdapterFieldInternal -InputObject $res -Name 'proven' $false)) {
                    throw [System.InvalidOperationException]::new("Backend '$BackendName' open-run check could not prove zero open runs (proven=false).")
                }
            }
            if (Test-AdapterHasFieldInternal -InputObject $res -Name 'verified') {
                if (-not [bool](Get-AdapterFieldInternal -InputObject $res -Name 'verified' $false)) {
                    throw [System.InvalidOperationException]::new("Backend '$BackendName' open-run check was not verified (verified=false).")
                }
            }
            if (Test-AdapterHasFieldInternal -InputObject $res -Name 'openRunCount') {
                $cnt = [int](Get-AdapterFieldInternal -InputObject $res -Name 'openRunCount' 0)
                if ($cnt -gt 0) {
                    throw [System.InvalidOperationException]::new("Backend '$BackendName' reported $cnt open run(s) on sandbox '$TargetSandbox'.")
                }
            }
            if (Test-AdapterHasFieldInternal -InputObject $res -Name 'openRuns') {
                $openList = @(Get-AdapterFieldInternal -InputObject $res -Name 'openRuns' @())
                foreach ($item in $openList) {
                    if (Test-AdapterRunRecordIsOpenInternal -RunRecord $item -TargetSandbox $TargetSandbox) {
                        throw [System.InvalidOperationException]::new("Backend '$BackendName' has an open run on sandbox '$TargetSandbox'.")
                    }
                }
            }
            elseif (Test-AdapterHasFieldInternal -InputObject $res -Name 'runs') {
                $runList = @(Get-AdapterFieldInternal -InputObject $res -Name 'runs' @())
                foreach ($item in $runList) {
                    if (Test-AdapterRunRecordIsOpenInternal -RunRecord $item -TargetSandbox $TargetSandbox) {
                        throw [System.InvalidOperationException]::new("Backend '$BackendName' has an open/unclosed run on sandbox '$TargetSandbox'.")
                    }
                }
            }
            elseif (-not (Test-AdapterHasFieldInternal -InputObject $res -Name 'openRunCount') -and
                    -not (Test-AdapterHasFieldInternal -InputObject $res -Name 'proven') -and
                    -not (Test-AdapterHasFieldInternal -InputObject $res -Name 'verified')) {
                if (Test-AdapterRunRecordIsOpenInternal -RunRecord $res -TargetSandbox $TargetSandbox) {
                    throw [System.InvalidOperationException]::new("Backend '$BackendName' returned an unclosed run record on sandbox '$TargetSandbox'.")
                }
            }
        }
        elseif ($res -is [System.Collections.IEnumerable]) {
            foreach ($item in $res) {
                if (Test-AdapterRunRecordIsOpenInternal -RunRecord $item -TargetSandbox $TargetSandbox) {
                    throw [System.InvalidOperationException]::new("Backend '$BackendName' has an open/unclosed run on sandbox '$TargetSandbox'.")
                }
            }
        }
        else {
            throw [System.InvalidOperationException]::new("Backend '$BackendName' open-run checker returned unsupported type '$($res.GetType().FullName)'.")
        }
    }

    if ($hasDir) {
        if (-not (Test-Path -LiteralPath $RunStoreDir -PathType Container)) {
            throw [System.InvalidOperationException]::new("Run store directory for backend '$BackendName' does not exist: '$RunStoreDir'.")
        }
        $files = @(Get-ChildItem -LiteralPath $RunStoreDir -Filter '*.json' -File -Recurse -ErrorAction Stop)
        foreach ($f in $files) {
            try {
                $doc = Read-RunnerJsonSafe -Path $f.FullName
            }
            catch {
                throw [System.InvalidOperationException]::new("Failed reading run record '$($f.FullName)' for backend '$BackendName': $($_.Exception.Message)", $_.Exception)
            }
            if (Test-AdapterRunRecordIsOpenInternal -RunRecord $doc -TargetSandbox $TargetSandbox) {
                throw [System.InvalidOperationException]::new("Backend '$BackendName' has open/unclosed run record '$($f.Name)' for sandbox '$TargetSandbox'.")
            }
        }
    }
}

function Assert-GuardBackendSelection {

<#
.SYNOPSIS
Validates explicit -GuardBackend selection, manifest parity, and avdlz security parity blocks.

.DESCRIPTION
Requires an explicit GuardBackend value ('avdbm' or 'avdlz') with zero implicit default,
enforces exact parity against ManifestGuardBackend to prevent silent downgrade, and blocks
'avdlz' on ci-unattended, detached-aci, or -ChainedSubscriptionScope unless ParityState
proves all required section 3.3 isolation invariants.

.PARAMETER GuardBackend
Explicit guard backend identifier ('avdbm' or 'avdlz'). No implicit default is permitted.

.PARAMETER ManifestGuardBackend
Optional guardBackend value declared in the queue-batch manifest that GuardBackend must match.

.PARAMETER ExecutionSurface
Execution surface ('local' or 'ci-unattended'). Defaults to 'local'.

.PARAMETER ExecutionMode
Control-plane execution mode ('local' or 'detached-aci'). Defaults to 'local'.

.PARAMETER ChainedSubscriptionScope
Switch indicating subscription-scoped chained FederalAVD lifecycle delegation is active.

.PARAMETER ParityState
Optional dictionary of section 3.3 security parity booleans required when avdlz runs on restricted surfaces.
#>
    [CmdletBinding()]
    param(
        [Parameter()]
        [AllowEmptyString()]
        [string]$GuardBackend = '',

        [Parameter()]
        [string]$ManifestGuardBackend = '',

        [Parameter()]
        [ValidateSet('local', 'ci-unattended')]
        [string]$ExecutionSurface = 'local',

        [Parameter()]
        [ValidateSet('local', 'detached-aci')]
        [string]$ExecutionMode = 'local',

        [Parameter()]
        [switch]$ChainedSubscriptionScope,

        [Parameter()]
        [System.Collections.IDictionary]$ParityState = $null
    )

    if ([string]::IsNullOrWhiteSpace($GuardBackend) -or ($GuardBackend -cnotin @('avdbm', 'avdlz'))) {
        throw "Explicit -GuardBackend ('avdbm' or 'avdlz') is required with no implicit default (got '$GuardBackend')."
    }

    if (-not [string]::IsNullOrWhiteSpace($ManifestGuardBackend)) {
        if ($ManifestGuardBackend -cnotin @('avdbm', 'avdlz')) {
            throw "Invalid ManifestGuardBackend '$ManifestGuardBackend' (expected 'avdbm' or 'avdlz')."
        }
        if ($ManifestGuardBackend -cne $GuardBackend) {
            throw "Guard backend mismatch: requested '$GuardBackend' does not match manifest '$ManifestGuardBackend' (zero silent downgrade)."
        }
    }

    if ($GuardBackend -ceq 'avdlz') {
        $requiresParity = ($ExecutionSurface -ceq 'ci-unattended') -or ($ExecutionMode -ceq 'detached-aci') -or [bool]$ChainedSubscriptionScope
        if ($requiresParity) {
            if ($null -eq $ParityState) {
                throw "GuardBackend 'avdlz' is blocked on surface '$ExecutionSurface' / mode '$ExecutionMode' (chainedScope=$([bool]$ChainedSubscriptionScope)) without ParityState proving section 3.3 invariants."
            }
            $requiredInvariants = [System.Collections.Generic.List[string]]::new(
                [string[]]@('twoSubIsolation', 'noBlobDelete', 'attendedRecordsDenied', 'immutableRgReaper')
            )
            if ($ChainedSubscriptionScope) {
                foreach ($chainedInv in @('policyDenyGuardAutomation', 'policyDenyGuardStorage', 'policyDenyGuardRbac', 'abac4Dim')) {
                    $requiredInvariants.Add($chainedInv)
                }
            }
            foreach ($inv in $requiredInvariants) {
                if (-not (Test-AdapterHasFieldInternal -InputObject $ParityState -Name $inv)) {
                    throw "GuardBackend 'avdlz' blocked: ParityState missing required section 3.3 invariant '$inv'."
                }
                $invVal = Get-AdapterFieldInternal -InputObject $ParityState -Name $inv $false
                if ($invVal -isnot [bool] -or -not [bool]$invVal) {
                    throw "GuardBackend 'avdlz' blocked: section 3.3 parity invariant '$inv' is false."
                }
            }
        }
    }

    return [pscustomobject]@{
        GuardBackend   = $GuardBackend
        ParityVerified = $true
    }
}

function Test-GuardBackendBatchIdAvailable {

<#
.SYNOPSIS
Checks both approvals and backend run stores for batchId collisions before batch creation.

.DESCRIPTION
Validates BatchId syntax and queries ApprovalsDirectory/ApprovalStoreChecker as well as
RunStoreDirectory/RunStoreChecker. Fails closed by throwing if any existing approval or
run-store record already references BatchId.

.PARAMETER BatchId
Candidate immutable batch identifier to verify for uniqueness.

.PARAMETER GuardBackend
Explicit guard backend identifier ('avdbm' or 'avdlz').

.PARAMETER ApprovalsDirectory
Optional local approvals directory scanned for existing BatchId references.

.PARAMETER RunStoreDirectory
Optional local backend run-store directory scanned for existing BatchId references.

.PARAMETER ApprovalStoreChecker
Optional scriptblock checking an external approvals store for BatchId collisions.

.PARAMETER RunStoreChecker
Optional scriptblock checking an external backend run store for BatchId collisions.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter(Mandatory)]
        [ValidateSet('avdbm', 'avdlz')]
        [string]$GuardBackend,

        [Parameter()]
        [string]$ApprovalsDirectory = '',

        [Parameter()]
        [string]$RunStoreDirectory = '',

        [Parameter()]
        [scriptblock]$ApprovalStoreChecker = $null,

        [Parameter()]
        [scriptblock]$RunStoreChecker = $null
    )

    if ($BatchId -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{1,63}\z') {
        throw "Invalid BatchId '$BatchId'."
    }

    $testStoreRes = {
        param($Res, [string]$StoreName)
        if ($null -eq $Res) { return }
        if ($Res -is [bool]) {
            if (-not $Res) {
                throw "BatchId '$BatchId' collision or unavailability reported by $StoreName."
            }
            return
        }
        if ($Res -is [System.Collections.IDictionary] -or ($Res -is [System.Management.Automation.PSObject] -and -not ($Res -is [System.Collections.IList]))) {
            if ((Test-AdapterHasFieldInternal -InputObject $Res -Name 'exists') -and [bool](Get-AdapterFieldInternal -InputObject $Res -Name 'exists' $false)) {
                throw "BatchId '$BatchId' already exists in $StoreName."
            }
            if ((Test-AdapterHasFieldInternal -InputObject $Res -Name 'collision') -and [bool](Get-AdapterFieldInternal -InputObject $Res -Name 'collision' $false)) {
                throw "BatchId '$BatchId' collision detected in $StoreName."
            }
            if ((Test-AdapterHasFieldInternal -InputObject $Res -Name 'available') -and -not [bool](Get-AdapterFieldInternal -InputObject $Res -Name 'available' $true)) {
                throw "BatchId '$BatchId' is not available in $StoreName."
            }
            if (Test-AdapterHasFieldInternal -InputObject $Res -Name 'batchIds') {
                $ids = @(Get-AdapterFieldInternal -InputObject $Res -Name 'batchIds' @())
                if ($ids -contains $BatchId) {
                    throw "BatchId '$BatchId' already exists in $StoreName."
                }
            }
            return
        }
        if ($Res -is [System.Collections.IEnumerable] -and $Res -isnot [string]) {
            foreach ($entry in $Res) {
                if ([string]$entry -eq $BatchId) {
                    throw "BatchId '$BatchId' already exists in $StoreName."
                }
            }
        }
    }

    if ($null -ne $ApprovalStoreChecker) {
        $appRes = & $ApprovalStoreChecker ([ordered]@{
            BatchId      = $BatchId
            GuardBackend = $GuardBackend
        })
        & $testStoreRes $appRes 'ApprovalStore'
    }

    if (-not [string]::IsNullOrWhiteSpace($ApprovalsDirectory) -and (Test-Path -LiteralPath $ApprovalsDirectory -PathType Container)) {
        $subMatch = Join-Path $ApprovalsDirectory $BatchId
        if (Test-Path -LiteralPath $subMatch) {
            throw "BatchId '$BatchId' already exists in ApprovalsDirectory '$ApprovalsDirectory'."
        }
        $nameHits = @(Get-ChildItem -LiteralPath $ApprovalsDirectory -Filter "*$BatchId*" -File -Recurse -ErrorAction Stop)
        if ($nameHits.Count -gt 0) {
            throw "BatchId '$BatchId' already exists in ApprovalsDirectory '$ApprovalsDirectory'."
        }
        foreach ($jf in @(Get-ChildItem -LiteralPath $ApprovalsDirectory -Filter '*.json' -File -ErrorAction Stop)) {
            $parsed = Read-RunnerJsonSafe -Path $jf.FullName
            if ((Test-AdapterHasFieldInternal -InputObject $parsed -Name 'batchId') -and ([string](Get-AdapterFieldInternal -InputObject $parsed -Name 'batchId' '') -ceq $BatchId)) {
                throw "BatchId '$BatchId' already exists in approval file '$($jf.Name)'."
            }
        }
    }

    if ($null -ne $RunStoreChecker) {
        $runRes = & $RunStoreChecker ([ordered]@{
            BatchId      = $BatchId
            GuardBackend = $GuardBackend
        })
        & $testStoreRes $runRes "RunStore ($GuardBackend)"
    }

    if (-not [string]::IsNullOrWhiteSpace($RunStoreDirectory) -and (Test-Path -LiteralPath $RunStoreDirectory -PathType Container)) {
        $subRunMatch = Join-Path $RunStoreDirectory $BatchId
        if (Test-Path -LiteralPath $subRunMatch) {
            throw "BatchId '$BatchId' already exists in RunStoreDirectory '$RunStoreDirectory'."
        }
        $runNameHits = @(Get-ChildItem -LiteralPath $RunStoreDirectory -Filter "*$BatchId*" -File -Recurse -ErrorAction Stop)
        if ($runNameHits.Count -gt 0) {
            throw "BatchId '$BatchId' already exists in RunStoreDirectory '$RunStoreDirectory'."
        }
        foreach ($jf in @(Get-ChildItem -LiteralPath $RunStoreDirectory -Filter '*.json' -File -ErrorAction Stop)) {
            $parsed = Read-RunnerJsonSafe -Path $jf.FullName
            if ((Test-AdapterHasFieldInternal -InputObject $parsed -Name 'batchId') -and ([string](Get-AdapterFieldInternal -InputObject $parsed -Name 'batchId' '') -ceq $BatchId)) {
                throw "BatchId '$BatchId' already exists in run-store file '$($jf.Name)'."
            }
        }
    }

    return [pscustomobject]@{
        Available    = $true
        BatchId      = $BatchId
        GuardBackend = $GuardBackend
    }
}

function Assert-GuardBackendZeroOpenRuns {

<#
.SYNOPSIS
Asserts zero open or unclosed runs across both avdbm and avdlz backends for cutover safety.

.DESCRIPTION
Queries both avdbm and avdlz stores via checker scriptblocks and/or run-store directories,
failing closed with System.InvalidOperationException if any run has status in
open/running/claiming/preserving or lacks closedAtUtc, or if either backend cannot prove
zero open runs.

.PARAMETER TargetSandbox
Target sandbox identifier checked for open runs.

.PARAMETER GuardBackend
Active guard backend identifier ('avdbm' or 'avdlz').

.PARAMETER AvdbmOpenRunsChecker
Optional scriptblock returning open runs or proven status for the avdbm backend.

.PARAMETER AvdlzOpenRunsChecker
Optional scriptblock returning open runs or proven status for the avdlz backend.

.PARAMETER AvdbmRunStoreDir
Optional local directory containing avdbm run records.

.PARAMETER AvdlzRunStoreDir
Optional local directory containing avdlz run records.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$TargetSandbox,

        [Parameter(Mandatory)]
        [ValidateSet('avdbm', 'avdlz')]
        [string]$GuardBackend,

        [Parameter()]
        [scriptblock]$AvdbmOpenRunsChecker = $null,

        [Parameter()]
        [scriptblock]$AvdlzOpenRunsChecker = $null,

        [Parameter()]
        [string]$AvdbmRunStoreDir = '',

        [Parameter()]
        [string]$AvdlzRunStoreDir = ''
    )

    if ([string]::IsNullOrWhiteSpace($TargetSandbox)) {
        throw [System.InvalidOperationException]::new('TargetSandbox cannot be empty in Assert-GuardBackendZeroOpenRuns.')
    }

    Test-AdapterSingleBackendZeroOpenRunsInternal `
        -BackendName 'avdbm' `
        -TargetSandbox $TargetSandbox `
        -GuardBackend $GuardBackend `
        -OpenRunsChecker $AvdbmOpenRunsChecker `
        -RunStoreDir $AvdbmRunStoreDir

    Test-AdapterSingleBackendZeroOpenRunsInternal `
        -BackendName 'avdlz' `
        -TargetSandbox $TargetSandbox `
        -GuardBackend $GuardBackend `
        -OpenRunsChecker $AvdlzOpenRunsChecker `
        -RunStoreDir $AvdlzRunStoreDir

    return [pscustomobject]@{
        ZeroOpenRuns    = $true
        TargetSandbox   = $TargetSandbox
        CheckedBackends = @('avdbm', 'avdlz')
    }
}

function Invoke-GuardBackendArmReaper {

<#
.SYNOPSIS
Arms the Layer 3 deadline teardown reaper for a queued group using immutable ARM RG IDs.

.DESCRIPTION
Validates that RegisteredResourceGroupIds contains only immutable ARM resource group IDs
and never rg-avdbm-guard, validates FireAtUtc as strict ISO-8601 UTC Z, invokes ArmHandler
(or New-AvdAzureLayer3Schedule for live avdbm), and asserts armed == true.

.PARAMETER GuardBackend
Explicit guard backend identifier ('avdbm' or 'avdlz').

.PARAMETER BatchId
Immutable batch identifier.

.PARAMETER GroupId
Group identifier within the batch.

.PARAMETER RegisteredResourceGroupIds
Non-empty array of immutable ARM resource group IDs protected by the deadline reaper.

.PARAMETER FireAtUtc
ISO-8601 UTC Z timestamp D_fire at which the deadline reaper triggers.

.PARAMETER ArmHandler
Optional scriptblock overriding reaper arming for tests or avdlz backend dispatch.

.PARAMETER GuardSubscriptionId
Optional guard subscription GUID used when calling live New-AvdAzureLayer3Schedule on avdbm.

.PARAMETER TargetSubscriptionId
Optional target subscription GUID forwarded to live Layer 3 runbook parameters.

.PARAMETER GuardResourceGroupName
Guard resource group name (defaults to 'rg-avdbm-guard').

.PARAMETER AutomationAccountName
Layer 3 Automation Account name (defaults to 'aa-avdbm-runs').

.PARAMETER AutomationLocation
Azure region hosting the Automation Account for regional quota validation in live avdbm mode.

.PARAMETER GuardStorageAccountName
Guard Storage account name forwarded to live Layer 3 runbook parameters.

.PARAMETER CloudProfile
Target Azure cloud profile identifier ('commercial', 'usgov', 'ussec', or 'usnat').

.PARAMETER Context
Optional Azure context override forwarded to live New-AvdAzureLayer3Schedule.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('avdbm', 'avdlz')]
        [string]$GuardBackend,

        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter(Mandatory)]
        [string]$GroupId,

        [Parameter(Mandatory)]
        [string[]]$RegisteredResourceGroupIds,

        [Parameter(Mandatory)]
        [string]$FireAtUtc,

        [Parameter()]
        [scriptblock]$ArmHandler = $null,

        [Parameter()]
        [string]$GuardSubscriptionId = '',

        [Parameter()]
        [string]$TargetSubscriptionId = '',

        [Parameter()]
        [string]$GuardResourceGroupName = 'rg-avdbm-guard',

        [Parameter()]
        [string]$AutomationAccountName = 'aa-avdbm-runs',

        [Parameter()]
        [string]$AutomationLocation = '',

        [Parameter()]
        [string]$GuardStorageAccountName = 'stavdbmguard',

        [Parameter()]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$CloudProfile = 'commercial',

        [Parameter()]
        [object]$Context = $null
    )

    if (@($RegisteredResourceGroupIds).Count -eq 0) {
        throw 'RegisteredResourceGroupIds must contain at least one immutable ARM resource group ID.'
    }
    $validatedRgs = [System.Collections.Generic.List[string]]::new()
    foreach ($rgId in $RegisteredResourceGroupIds) {
        $parsedRg = Assert-AdapterImmutableRgIdInternal -ResourceGroupId $rgId
        $validatedRgs.Add($parsedRg.ResourceGroupId)
    }

    if ($FireAtUtc -cnotmatch $script:AdapterIsoUtcRegex) {
        throw "FireAtUtc '$FireAtUtc' must match strict ISO-8601 UTC Z format."
    }
    $fireDto = [DateTimeOffset]::MinValue
    $fireOk = [DateTimeOffset]::TryParse(
        $FireAtUtc,
        [System.Globalization.CultureInfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal,
        [ref]$fireDto
    )
    if (-not $fireOk) {
        throw "FireAtUtc '$FireAtUtc' is not a valid calendar UTC timestamp."
    }
    $normFireUtc = $fireDto.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)

    $safeBatch = ($BatchId -replace '[^A-Za-z0-9-]', '-')
    $safeGroup = ($GroupId -replace '[^A-Za-z0-9-]', '-')
    $defaultScheduleName = "sched-l3-$safeBatch-$safeGroup"
    if ($defaultScheduleName.Length -gt 120) {
        $defaultScheduleName = $defaultScheduleName.Substring(0, 120)
    }

    $armRes = $null
    if ($null -ne $ArmHandler) {
        $armRes = & $ArmHandler ([ordered]@{
            GuardBackend               = $GuardBackend
            BatchId                    = $BatchId
            GroupId                    = $GroupId
            RegisteredResourceGroupIds = @($validatedRgs.ToArray())
            FireAtUtc                  = $normFireUtc
            ScheduleName               = $defaultScheduleName
        })
    }
    elseif ($GuardBackend -ceq 'avdbm') {
        if ($GuardSubscriptionId -cnotmatch $script:AdapterGuidRegex) {
            throw 'Live avdbm reaper arming requires valid GuardSubscriptionId when ArmHandler is omitted.'
        }
        if ([string]::IsNullOrWhiteSpace($AutomationLocation)) {
            throw 'Live avdbm reaper arming requires AutomationLocation when ArmHandler is omitted.'
        }
        $handlersPath = Join-Path $PSScriptRoot 'AvdBenchmarkAzureHandlers.psm1'
        if (-not (Get-Command -Name 'New-AvdAzureLayer3Schedule' -ErrorAction SilentlyContinue)) {
            if (-not (Test-Path -LiteralPath $handlersPath -PathType Leaf)) {
                throw "Missing AvdBenchmarkAzureHandlers.psm1 for live avdbm reaper arming: '$handlersPath'."
            }
            Import-Module -Name $handlersPath -Global -ErrorAction Stop
        }
        $rbParams = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $rbParams['batchId'] = $BatchId
        $rbParams['groupId'] = $GroupId
        $rbParams['registeredResourceGroupIds'] = @($validatedRgs.ToArray())
        $rbParams['guardStorageAccountName'] = $GuardStorageAccountName
        $rbParams['guardSubscriptionId'] = $GuardSubscriptionId
        if (-not [string]::IsNullOrWhiteSpace($TargetSubscriptionId)) {
            $rbParams['targetSubscriptionId'] = $TargetSubscriptionId
        }
        $rbParams['guardResourceGroupName'] = $GuardResourceGroupName
        $rbParams['logsContainerName'] = 'detached-logs'
        $rbParams['cloudProfile'] = $CloudProfile

        $armRes = New-AvdAzureLayer3Schedule `
            -BatchId $BatchId `
            -GroupId $GroupId `
            -GuardSubscriptionId $GuardSubscriptionId `
            -GuardResourceGroupName $GuardResourceGroupName `
            -AutomationAccountName $AutomationAccountName `
            -AutomationLocation $AutomationLocation `
            -FireAtUtc $normFireUtc `
            -Parameters $rbParams `
            -Context $Context
    }
    else {
        throw "ArmHandler is required for GuardBackend 'avdlz' (fail-closed)."
    }

    if ($null -eq $armRes) {
        throw "Reaper arming returned null for '$GuardBackend' ($BatchId/$GroupId)."
    }

    $isArmed = if ($armRes -is [bool]) {
        [bool]$armRes
    }
    else {
        [bool](Get-AdapterFieldInternal -InputObject $armRes -Name 'armed' $false)
    }
    if (-not $isArmed) {
        throw "Reaper arming did not assert armed=true for '$GuardBackend' ($BatchId/$GroupId)."
    }

    $schedName = [string](Get-AdapterFieldInternal -InputObject $armRes -Name 'scheduleName' $defaultScheduleName)
    if ([string]::IsNullOrWhiteSpace($schedName)) {
        $schedName = $defaultScheduleName
    }
    $armedUntil = [string](Get-AdapterFieldInternal -InputObject $armRes -Name 'reaperArmedUntilUtc' $normFireUtc)
    if ([string]::IsNullOrWhiteSpace($armedUntil)) {
        $armedUntil = $normFireUtc
    }

    return [ordered]@{
        armed               = $true
        scheduleName        = $schedName
        reaperArmedUntilUtc = $armedUntil
        guardBackend        = $GuardBackend
    }
}

function Invoke-GuardBackendDisarmReaper {

<#
.SYNOPSIS
Disarms a previously armed Layer 3 deadline teardown schedule and verifies disarm completion.

.DESCRIPTION
Invokes DisarmHandler (or removes the Azure Automation schedule for live avdbm) and
asserts disarmed == true, throwing on any failure so the caller halts dirty.

.PARAMETER GuardBackend
Explicit guard backend identifier ('avdbm' or 'avdlz').

.PARAMETER BatchId
Immutable batch identifier.

.PARAMETER GroupId
Group identifier within the batch.

.PARAMETER ScheduleName
Optional explicit Layer 3 schedule name to disarm. Defaults to the deterministic sched-l3 name.

.PARAMETER DisarmHandler
Optional scriptblock overriding reaper disarming for tests or avdlz backend dispatch.

.PARAMETER GuardSubscriptionId
Optional guard subscription GUID used when removing a live avdbm Automation schedule.

.PARAMETER GuardResourceGroupName
Guard resource group name (defaults to 'rg-avdbm-guard').

.PARAMETER AutomationAccountName
Layer 3 Automation Account name (defaults to 'aa-avdbm-runs').

.PARAMETER Context
Optional Azure context override forwarded to live Remove-AzAutomationSchedule.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('avdbm', 'avdlz')]
        [string]$GuardBackend,

        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter(Mandatory)]
        [string]$GroupId,

        [Parameter()]
        [string]$ScheduleName = '',

        [Parameter()]
        [scriptblock]$DisarmHandler = $null,

        [Parameter()]
        [string]$GuardSubscriptionId = '',

        [Parameter()]
        [string]$GuardResourceGroupName = 'rg-avdbm-guard',

        [Parameter()]
        [string]$AutomationAccountName = 'aa-avdbm-runs',

        [Parameter()]
        [object]$Context = $null
    )

    $safeBatch = ($BatchId -replace '[^A-Za-z0-9-]', '-')
    $safeGroup = ($GroupId -replace '[^A-Za-z0-9-]', '-')
    $effectiveScheduleName = if (-not [string]::IsNullOrWhiteSpace($ScheduleName)) {
        $ScheduleName
    }
    else {
        $s = "sched-l3-$safeBatch-$safeGroup"
        if ($s.Length -gt 120) { $s.Substring(0, 120) } else { $s }
    }

    if ($null -ne $DisarmHandler) {
        $disRes = & $DisarmHandler ([ordered]@{
            GuardBackend = $GuardBackend
            BatchId      = $BatchId
            GroupId      = $GroupId
            ScheduleName = $effectiveScheduleName
        })
        if ($null -eq $disRes) {
            throw "Reaper disarm handler returned null for '$GuardBackend' ($BatchId/$GroupId)."
        }
        $isDisarmed = if ($disRes -is [bool]) {
            [bool]$disRes
        }
        else {
            [bool](Get-AdapterFieldInternal -InputObject $disRes -Name 'disarmed' $false)
        }
        if (-not $isDisarmed) {
            throw "Reaper disarm failed for '$GuardBackend' ($BatchId/$GroupId)."
        }
    }
    elseif ($GuardBackend -ceq 'avdbm') {
        if ($GuardSubscriptionId -cnotmatch $script:AdapterGuidRegex) {
            throw 'Live avdbm reaper disarm requires valid GuardSubscriptionId when DisarmHandler is omitted.'
        }
        $rmCmd = Get-Command -Name 'Remove-AzAutomationSchedule' -ErrorAction SilentlyContinue
        if ($null -eq $rmCmd) {
            throw 'Remove-AzAutomationSchedule cmdlet is unavailable and no DisarmHandler was supplied (fail-closed).'
        }
        $rmArgs = @{
            ResourceGroupName     = $GuardResourceGroupName
            AutomationAccountName = $AutomationAccountName
            Name                  = $effectiveScheduleName
            Force                 = $true
            ErrorAction           = 'Stop'
        }
        if ($null -ne $Context -and $Context.GetType().FullName -like '*AzureContext*') {
            $rmArgs['DefaultProfile'] = $Context
        }
        [void](& $rmCmd @rmArgs)
    }
    else {
        throw "DisarmHandler is required for GuardBackend 'avdlz' (fail-closed)."
    }

    return [ordered]@{
        disarmed     = $true
        scheduleName = $effectiveScheduleName
        guardBackend = $GuardBackend
    }
}

function Test-GuardBackendReaperMutex {

<#
.SYNOPSIS
Checks Layer 3 reaper state before -Resume and fails closed on active or preserve-and-alert states.

.DESCRIPTION
Reads Layer 3 reaper state via StateReader and throws if StateReader is missing/null,
outcome/status is 'preserve-and-alert', standingDiskBurnAlert is true, active is true,
or teardown is unverified, ensuring -Resume hard-stops cleanly with exit 2.

.PARAMETER GuardBackend
Explicit guard backend identifier ('avdbm' or 'avdlz').

.PARAMETER BatchId
Immutable batch identifier.

.PARAMETER GroupId
Optional group identifier within the batch.

.PARAMETER StateReader
Scriptblock returning the Layer 3 reaper state dictionary for the batch or group.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('avdbm', 'avdlz')]
        [string]$GuardBackend,

        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter()]
        [string]$GroupId = '',

        [Parameter()]
        [scriptblock]$StateReader = $null
    )

    if ($null -eq $StateReader) {
        throw "StateReader is required to verify Layer 3 reaper mutex for '$GuardBackend' ($BatchId) (fail-closed)."
    }

    $state = & $StateReader ([ordered]@{
        GuardBackend = $GuardBackend
        BatchId      = $BatchId
        GroupId      = $GroupId
    })
    if ($null -eq $state) {
        throw "Reaper mutex StateReader returned null for '$GuardBackend' ($BatchId) (fail-closed)."
    }

    $outcome = [string](Get-AdapterFieldInternal -InputObject $state -Name 'outcome' '')
    $status = [string](Get-AdapterFieldInternal -InputObject $state -Name 'status' '')
    $burnAlert = [bool](Get-AdapterFieldInternal -InputObject $state -Name 'standingDiskBurnAlert' $false)
    $isActive = [bool](Get-AdapterFieldInternal -InputObject $state -Name 'active' $false)
    $teardownUnverified = [bool](Get-AdapterFieldInternal -InputObject $state -Name 'teardownUnverified' $false)

    if ($outcome -ieq 'preserve-and-alert' -or $status -ieq 'preserve-and-alert') {
        throw "Layer 3 reaper mutex tripped: preserve-and-alert active for '$BatchId' (fail-closed)."
    }
    if ($burnAlert) {
        throw "Layer 3 reaper mutex tripped: standingDiskBurnAlert is true for '$BatchId' (fail-closed)."
    }
    if ($isActive) {
        throw "Layer 3 reaper mutex tripped: Layer 3 reaper is active for '$BatchId' (fail-closed)."
    }
    if ($teardownUnverified) {
        throw "Layer 3 reaper mutex tripped: teardown is unverified for '$BatchId' (fail-closed)."
    }
    if (Test-AdapterHasFieldInternal -InputObject $state -Name 'teardownVerified') {
        $tv = [bool](Get-AdapterFieldInternal -InputObject $state -Name 'teardownVerified' $false)
        if (-not $tv) {
            throw "Layer 3 reaper mutex tripped: teardownVerified is false for '$BatchId' (fail-closed)."
        }
    }

    return [pscustomobject]@{
        Clear        = $true
        GuardBackend = $GuardBackend
        BatchId      = $BatchId
        GroupId      = $GroupId
    }
}

function Assert-GuardBackendCleanClose {

<#
.SYNOPSIS
Asserts that a completed group achieved verified zero-leftover closeout on the active backend.

.DESCRIPTION
Fails closed if SpendRunId is empty/unsafe or if CloseEvidence / CloseChecker cannot
prove leftoverCount == 0, at least one valid immutable ARM resource group ID (never
rg-avdbm-guard), teardownVerified == true, and runClosed == true.

.PARAMETER GuardBackend
Explicit guard backend identifier ('avdbm' or 'avdlz').

.PARAMETER BatchId
Immutable batch identifier.

.PARAMETER GroupId
Group identifier within the batch.

.PARAMETER SpendRunId
Non-empty, path-safe spend/inventory run identifier associated with the closed group.

.PARAMETER CloseEvidence
Optional evidence dictionary containing leftoverCount, resourceGroupId/resourceGroupIds, teardownVerified, and runClosed.

.PARAMETER CloseChecker
Optional scriptblock returning closeout evidence for the group.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('avdbm', 'avdlz')]
        [string]$GuardBackend,

        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter(Mandatory)]
        [string]$GroupId,

        [Parameter()]
        [AllowEmptyString()]
        [string]$SpendRunId = '',

        [Parameter()]
        [System.Collections.IDictionary]$CloseEvidence = $null,

        [Parameter()]
        [scriptblock]$CloseChecker = $null
    )

    if ([string]::IsNullOrWhiteSpace($SpendRunId) -or ($SpendRunId -cnotmatch $script:AdapterSafeTokenRegex)) {
        throw "Assert-GuardBackendCleanClose requires a non-empty path-safe SpendRunId (got '$SpendRunId')."
    }

    $evidence = $null
    if ($null -ne $CloseChecker) {
        $evidence = & $CloseChecker ([ordered]@{
            GuardBackend  = $GuardBackend
            BatchId       = $BatchId
            GroupId       = $GroupId
            SpendRunId    = $SpendRunId
            CloseEvidence = $CloseEvidence
        })
    }
    elseif ($null -ne $CloseEvidence) {
        $evidence = $CloseEvidence
    }

    if ($null -eq $evidence) {
        throw "Cannot prove clean close for '$GuardBackend' ($BatchId/$GroupId): missing close evidence (fail-closed)."
    }

    if (-not (Test-AdapterHasFieldInternal -InputObject $evidence -Name 'leftoverCount')) {
        throw "Clean close check failed for '$GuardBackend' ($BatchId/$GroupId): missing leftoverCount."
    }
    $leftoverCount = [int](Get-AdapterFieldInternal -InputObject $evidence -Name 'leftoverCount' -1)
    if ($leftoverCount -ne 0) {
        throw "Clean close check failed for '$GuardBackend' ($BatchId/$GroupId): leftoverCount is $leftoverCount (expected 0)."
    }
    if (Test-AdapterHasFieldInternal -InputObject $evidence -Name 'leftoverResourceIds') {
        $loIds = @(Get-AdapterFieldInternal -InputObject $evidence -Name 'leftoverResourceIds' @())
        if ($loIds.Count -gt 0) {
            throw "Clean close check failed for '$GuardBackend' ($BatchId/$GroupId): leftoverResourceIds is non-empty."
        }
    }

    $rgCandidates = [System.Collections.Generic.List[string]]::new()
    foreach ($rgKey in @('resourceGroupId', 'immutableRgId')) {
        if (Test-AdapterHasFieldInternal -InputObject $evidence -Name $rgKey) {
            $val = [string](Get-AdapterFieldInternal -InputObject $evidence -Name $rgKey '')
            if (-not [string]::IsNullOrWhiteSpace($val)) {
                $rgCandidates.Add($val)
            }
        }
    }
    if (Test-AdapterHasFieldInternal -InputObject $evidence -Name 'resourceGroupIds') {
        foreach ($item in @(Get-AdapterFieldInternal -InputObject $evidence -Name 'resourceGroupIds' @())) {
            $val = [string]$item
            if (-not [string]::IsNullOrWhiteSpace($val)) {
                $rgCandidates.Add($val)
            }
        }
    }
    if ($rgCandidates.Count -eq 0) {
        throw "Clean close check failed for '$GuardBackend' ($BatchId/$GroupId): missing immutable ARM resourceGroupId."
    }
    foreach ($cand in $rgCandidates) {
        $null = Assert-AdapterImmutableRgIdInternal -ResourceGroupId $cand
    }

    if (-not (Test-AdapterHasFieldInternal -InputObject $evidence -Name 'teardownVerified') -or
        -not [bool](Get-AdapterFieldInternal -InputObject $evidence -Name 'teardownVerified' $false)) {
        throw "Clean close check failed for '$GuardBackend' ($BatchId/$GroupId): teardownVerified must be true."
    }

    if (-not (Test-AdapterHasFieldInternal -InputObject $evidence -Name 'runClosed') -or
        -not [bool](Get-AdapterFieldInternal -InputObject $evidence -Name 'runClosed' $false)) {
        throw "Clean close check failed for '$GuardBackend' ($BatchId/$GroupId): runClosed must be true."
    }

    if (Test-AdapterHasFieldInternal -InputObject $evidence -Name 'spendRunId') {
        $evRunId = [string](Get-AdapterFieldInternal -InputObject $evidence -Name 'spendRunId' '')
        if (-not [string]::IsNullOrWhiteSpace($evRunId) -and ($evRunId -cne $SpendRunId)) {
            throw "Clean close check failed for '$GuardBackend' ($BatchId/$GroupId): evidence spendRunId '$evRunId' mismatches '$SpendRunId'."
        }
    }

    return [pscustomobject]@{
        CleanClose   = $true
        GuardBackend = $GuardBackend
        BatchId      = $BatchId
        GroupId      = $GroupId
        SpendRunId   = $SpendRunId
    }
}

function Test-GuardBackendCutoverReadiness {

<#
.SYNOPSIS
Evaluates whether Wave 1 and Wave 1b live probes pass cutover readiness for aa-avdbm-runs.

.DESCRIPTION
Checks that ProbeResults records passing status for Wave 1 probes G1, G2, G4, G5 and
Wave 1b sequential smoke probe G7 for the requested CloudProfile, returning Ready,
CloudProfile, and MissingProbes.

.PARAMETER CloudProfile
Target Azure cloud profile identifier ('commercial', 'usgov', 'ussec', or 'usnat').

.PARAMETER ProbeResults
Dictionary of probe pass/fail states (either keyed by probe ID or nested by CloudProfile).
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$CloudProfile,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$ProbeResults
    )

    $requiredProbes = @('G1', 'G2', 'G4', 'G5', 'G7')
    $probeMap = $ProbeResults
    if (Test-AdapterHasFieldInternal -InputObject $ProbeResults -Name $CloudProfile) {
        $candidate = Get-AdapterFieldInternal -InputObject $ProbeResults -Name $CloudProfile $null
        if ($candidate -is [System.Collections.IDictionary]) {
            $probeMap = $candidate
        }
    }

    $missing = [System.Collections.Generic.List[string]]::new()
    foreach ($probeId in $requiredProbes) {
        if (-not (Test-AdapterHasFieldInternal -InputObject $probeMap -Name $probeId)) {
            $missing.Add($probeId)
            continue
        }
        $entry = Get-AdapterFieldInternal -InputObject $probeMap -Name $probeId $null
        $passed = $false
        if ($entry -is [bool]) {
            $passed = [bool]$entry
        }
        elseif ($entry -is [string]) {
            $passed = ($entry -ieq 'passed' -or $entry -ieq 'pass')
        }
        elseif ($null -ne $entry) {
            $cloudOk = $true
            if (Test-AdapterHasFieldInternal -InputObject $entry -Name 'cloudProfile') {
                $entryCloud = [string](Get-AdapterFieldInternal -InputObject $entry -Name 'cloudProfile' '')
                if (-not [string]::IsNullOrWhiteSpace($entryCloud) -and ($entryCloud -cne $CloudProfile)) {
                    $cloudOk = $false
                }
            }
            if ($cloudOk) {
                if ((Test-AdapterHasFieldInternal -InputObject $entry -Name 'passed') -and [bool](Get-AdapterFieldInternal -InputObject $entry -Name 'passed' $false)) {
                    $passed = $true
                }
                elseif ((Test-AdapterHasFieldInternal -InputObject $entry -Name 'status') -and ([string](Get-AdapterFieldInternal -InputObject $entry -Name 'status' '') -ieq 'passed')) {
                    $passed = $true
                }
                elseif ((Test-AdapterHasFieldInternal -InputObject $entry -Name 'outcome') -and ([string](Get-AdapterFieldInternal -InputObject $entry -Name 'outcome' '') -ieq 'passed')) {
                    $passed = $true
                }
            }
        }

        if (-not $passed) {
            $missing.Add($probeId)
        }
    }

    return [pscustomobject]@{
        Ready         = ($missing.Count -eq 0)
        CloudProfile  = $CloudProfile
        MissingProbes = @($missing.ToArray())
    }
}

Export-ModuleMember -Function @(
    'Assert-GuardBackendSelection',
    'Test-GuardBackendBatchIdAvailable',
    'Assert-GuardBackendZeroOpenRuns',
    'Invoke-GuardBackendArmReaper',
    'Invoke-GuardBackendDisarmReaper',
    'Test-GuardBackendReaperMutex',
    'Assert-GuardBackendCleanClose',
    'Test-GuardBackendCutoverReadiness'
)
