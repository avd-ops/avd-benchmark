#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:RunnerDir = Join-Path $script:RepoRoot 'scripts' 'runner'
    $script:ContractsDir = Join-Path $script:RepoRoot 'contracts'
    $script:RunnerModulePath = Join-Path $script:RunnerDir 'AvdBenchmarkRunner.psm1'
    $script:AdapterModulePath = Join-Path $script:RunnerDir 'GuardBackendAdapter.psm1'
    $script:NewQueueScript = Join-Path $script:RunnerDir 'New-AvdSandboxQueueBatch.ps1'
    $script:ApproveQueueScript = Join-Path $script:RunnerDir 'Approve-AvdSandboxQueueBatch.ps1'
    $script:InvokeQueueScript = Join-Path $script:RunnerDir 'Invoke-AvdSandboxQueueBatch.ps1'
    $script:SnapshotPath = Join-Path $script:ContractsDir 'runner-retail-prices.snapshot.json'

    Import-Module -Name $script:RunnerModulePath -Global -Force -ErrorAction Stop
    Import-Module -Name $script:AdapterModulePath -Global -Force -ErrorAction Stop

    $script:SampleCommit = 'a' * 40
    $script:SampleShaA = '1' * 64
    $script:SampleShaB = '2' * 64
    $script:SampleShaC = '3' * 64
    $script:TenantGuid = '33333333-3333-3333-3333-333333333333'
    $script:GuardSubGuid = '11111111-1111-1111-1111-111111111111'
    $script:TargetSubGuid = '22222222-2222-2222-2222-222222222222'
    $script:OperatorGuid = '44444444-4444-4444-4444-444444444444'
    $script:SampleImageDigest = "mcr.microsoft.com/azure-powershell:17.1.0-ubuntu-24.04@sha256:$('4' * 64)"

    function script:Write-Utf8NoBomLf {
        param(
            [Parameter(Mandatory)][string]$Path,
            [Parameter(Mandatory)][string]$Content
        )
        $dir = Split-Path -Parent $Path
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        $lf = $Content -replace "`r`n", "`n"
        [System.IO.File]::WriteAllText($Path, $lf, [System.Text.UTF8Encoding]::new($false))
    }

    function script:Copy-TestJsonObj {
        param([Parameter(Mandatory)]$Obj)
        return (Read-RunnerJsonSafe -RawText ($Obj | ConvertTo-Json -Depth 16))
    }

    function script:New-SyntheticSandboxRun {
        param(
            [int]$Number = 101,
            [string]$DeploymentKey = 'lab-density-a',
            [string]$Region = 'eastus2',
            [bool]$Unattended = $true,
            [string]$SequentialMode = 'auto',
            [bool]$IncludeSequentialMode = $true,
            [bool]$IntraGroupSequential = $false,
            [string]$PricingSource = 'snapshot',
            [double]$EstimatedHours = 1.0,
            [double]$HourlyRateUsd = 0.50,
            [double]$FixedCostUsd = 0.0,
            [double]$OverrunUsd = 0.0,
            [Nullable[double]]$RunnerMaxUsd = 0.15,
            [object[]]$DependsOn = @(),
            [object[]]$Meters = @(),
            [string[]]$Keep = @(),
            [string]$Repo = 'avd-ops/avd-benchmark'
        )
        $item = [ordered]@{
            schema                          = 'sandbox-run/v1'
            number                          = $Number
            title                           = "Sandbox run item $Number"
            deploymentKey                   = $DeploymentKey
            region                          = $Region
            unattended                      = $Unattended
            pricingSource                   = $PricingSource
            estimatedHours                  = $EstimatedHours
            hourlyRateUsd                   = $HourlyRateUsd
            fixedCostUsd                    = $FixedCostUsd
            standingAndMonitoringOverrunUsd = $OverrunUsd
            source                          = [ordered]@{
                repo       = $Repo
                sha        = $script:SampleCommit
                entrypoint = 'scripts/runner/Invoke-AvdBenchmarkBatch.ps1'
            }
            codeHashes                      = [ordered]@{
                sourceRepo         = $Repo
                sourceSha          = $script:SampleCommit
                runnerScriptSha256 = $script:SampleShaA
                entrypointSha256   = $script:SampleShaB
            }
        }
        if ($IncludeSequentialMode) {
            $item['sequentialMode'] = $SequentialMode
        }
        if ($IntraGroupSequential) {
            $item['intraGroupSequential'] = $true
        }
        if ($null -ne $RunnerMaxUsd) {
            $item['runnerMaxUsd'] = [double]$RunnerMaxUsd
        }
        if ($DependsOn.Count -gt 0) {
            $item['dependsOn'] = @($DependsOn)
        }
        if ($Meters.Count -gt 0) {
            $item['meters'] = @($Meters)
        }
        if ($Keep.Count -gt 0) {
            $item['keep'] = @($Keep)
        }
        return $item
    }

    function script:Write-QueueRunFile {
        param(
            [Parameter(Mandatory)][string]$Directory,
            [Parameter(Mandatory)][System.Collections.IDictionary]$RunItem
        )
        $path = Join-Path $Directory "run-$($RunItem['number']).json"
        Write-Utf8NoBomLf -Path $path -Content (($RunItem | ConvertTo-Json -Depth 12) + "`n")
        return $path
    }

    function script:New-SyntheticQueueBatch {
        param(
            [string]$BatchId = 'b20261230-190000-ab12',
            [string]$TargetSandbox = 'contoso-sandbox-01',
            [ValidateSet('local', 'ci-unattended')][string]$ExecutionSurface = 'ci-unattended',
            [ValidateSet('avdbm', 'avdlz')][string]$GuardBackend = 'avdbm',
            [string]$CloudProfile = 'commercial',
            [double]$MonthlyCapUsd = 100.0,
            [double]$SettledUsd = 10.0,
            [double]$UnbilledUsd = 5.0,
            [object[]]$OrderedGroups = $null
        )
        if ($null -eq $OrderedGroups) {
            $OrderedGroups = @(
                [ordered]@{
                    groupId             = 'G1'
                    items               = @(
                        [ordered]@{
                            number         = 101
                            source         = [ordered]@{ repo = 'avd-ops/avd-benchmark'; sha = $script:SampleCommit; entrypoint = 'scripts/runner/Invoke-AvdBenchmarkBatch.ps1' }
                            codeHashes     = [ordered]@{
                                sourceRepo         = 'avd-ops/avd-benchmark'
                                sourceSha          = $script:SampleCommit
                                runnerScriptSha256 = $script:SampleShaA
                                entrypointSha256   = $script:SampleShaB
                            }
                            estimatedHours = 1.0
                            keep           = @('results/g1.json')
                            probeType      = 'standard'
                        }
                    )
                    deploymentKey       = 'lab-density-a'
                    region              = 'eastus2'
                    unattended          = $true
                    sequentialMode      = 'auto'
                    pricingSource       = 'snapshot'
                    dependsOnItems      = @()
                    dependsOnGroups     = @()
                    groupEstimatedHours = 1.0
                    deadlineHours       = 1.5
                    plannedCeilingHours = 3.58
                    estimateUsd         = 0.50
                    runnerMaxUsd        = if ($ExecutionSurface -eq 'ci-unattended') { 0.15 } else { 0.0 }
                    approvedCeilingUsd  = if ($ExecutionSurface -eq 'ci-unattended') { 1.94 } else { 1.79 }
                }
            )
        }

        $totalEst = 0.0
        $totalCeil = 0.0
        foreach ($g in $OrderedGroups) {
            $totalEst += [double]$g['estimateUsd']
            $totalCeil += [double]$g['approvedCeilingUsd']
        }
        $totalEst = [Math]::Round($totalEst, 2)
        $totalCeil = [Math]::Round($totalCeil, 2)
        $monthlyRem = [Math]::Round($MonthlyCapUsd - ($SettledUsd + $UnbilledUsd), 2)

        $q = [ordered]@{
            schema               = 'sandbox-queue-batch/v1'
            batchId              = $BatchId
            targetSandbox        = $TargetSandbox
            executionSurface     = $ExecutionSurface
            guardBackend         = $GuardBackend
            cloudProfile         = $CloudProfile
            guardTopology        = 'two-sub'
            tenantId             = $script:TenantGuid
            guardSubscriptionId  = $script:GuardSubGuid
            targetSubscriptionId = $script:TargetSubGuid
            runnerCommit         = $script:SampleCommit
            allowedRepoOwners    = @('avd-ops')
            maxSessionHours      = if ($ExecutionSurface -eq 'ci-unattended') { 4.0 } else { 24.0 }
            maxGroups            = if ($ExecutionSurface -eq 'ci-unattended') { 6 } else { 50 }
            caps                 = [ordered]@{
                runCapUsd             = 25.0
                sessionCapUsd         = $monthlyRem
                monthlyCapUsd         = $MonthlyCapUsd
                settledMonthToDateUsd = $SettledUsd
                unbilledLast72hUsd    = $UnbilledUsd
                monthlyRemainingUsd   = $monthlyRem
            }
            orderedGroups        = @($OrderedGroups)
            excludedGroups       = @()
            totalEstimateUsd     = $totalEst
            totalCeilingUsd      = $totalCeil
            batchEstimateDigest  = '0' * 64
            batchHash            = '0' * 64
        }
        if ($ExecutionSurface -eq 'ci-unattended') {
            $q['containerImageDigest'] = $script:SampleImageDigest
        }
        $d = Get-RunnerQueueBatchDigests -QueueBatchObject $q
        $q['batchEstimateDigest'] = $d.BatchEstimateDigest
        $q['batchHash'] = $d.BatchHash
        return $q
    }

    function script:New-FullAvdlzParityState {
        return [ordered]@{
            twoSubIsolation           = $true
            noBlobDelete              = $true
            attendedRecordsDenied     = $true
            immutableRgReaper         = $true
            policyDenyGuardAutomation = $true
            policyDenyGuardStorage    = $true
            policyDenyGuardRbac       = $true
            abac4Dim                  = $true
        }
    }

    function script:New-DefaultInvokeHandlers {
        param(
            [scriptblock]$GroupExecutor = $null,
            [scriptblock]$ResourceGraphChecker = $null,
            [scriptblock]$ArmFallbackChecker = $null,
            [scriptblock]$AvdbmOpenRunsChecker = $null,
            [scriptblock]$AvdlzOpenRunsChecker = $null,
            [scriptblock]$EntraResidueChecker = $null,
            [scriptblock]$SoftDeleteSlotChecker = $null,
            [scriptblock]$QuotaAndBudgetChecker = $null,
            [scriptblock]$AuthRefresher = $null,
            [scriptblock]$ReaperArmer = $null,
            [scriptblock]$ReaperDisarmer = $null,
            [scriptblock]$ReaperStateReader = $null,
            [scriptblock]$PrStatusChecker = $null,
            [scriptblock]$SandboxLockAcquirer = $null,
            [scriptblock]$SandboxLockReleaser = $null,
            [scriptblock]$ClaimHandler = $null
        )

        $h = @{
            AvdbmOpenRunsChecker  = if ($AvdbmOpenRunsChecker) { $AvdbmOpenRunsChecker } else { { param($ctx) return @{ proven = $true; openRunCount = 0 } } }
            AvdlzOpenRunsChecker  = if ($AvdlzOpenRunsChecker) { $AvdlzOpenRunsChecker } else { { param($ctx) return @{ proven = $true; openRunCount = 0 } } }
            ResourceGraphChecker  = if ($ResourceGraphChecker) { $ResourceGraphChecker } else { { param($ctx) return @{ settled = $true; leftoverResourceIds = @() } } }
            ArmFallbackChecker    = if ($ArmFallbackChecker) { $ArmFallbackChecker } else { { param($ctx) return @{ leftoverResourceIds = @() } } }
            EntraResidueChecker   = if ($EntraResidueChecker) { $EntraResidueChecker } else { { param($ctx) return @{ clean = $true; residueIds = @() } } }
            SoftDeleteSlotChecker = if ($SoftDeleteSlotChecker) { $SoftDeleteSlotChecker } else { { param($ctx) return @{ clean = $true; deletedSlots = @() } } }
            QuotaAndBudgetChecker = if ($QuotaAndBudgetChecker) { $QuotaAndBudgetChecker } else { { param($ctx) return @{ ok = $true } } }
            AuthRefresher         = if ($AuthRefresher) { $AuthRefresher } else { { param($ctx) return @{ refreshed = $true } } }
            ReaperArmer           = if ($ReaperArmer) {
                $ReaperArmer
            }
            else {
                {
                    param($ctx)
                    return [ordered]@{
                        armed               = $true
                        scheduleName        = "sched-l3-$($ctx.BatchId)-$($ctx.GroupId)"
                        reaperArmedUntilUtc = $ctx.FireAtUtc
                    }
                }
            }
            ReaperDisarmer        = if ($ReaperDisarmer) { $ReaperDisarmer } else { { param($ctx) return @{ disarmed = $true } } }
            ReaperStateReader     = if ($ReaperStateReader) { $ReaperStateReader } else { { param($ctx) return @{ outcome = 'none'; active = $false; standingDiskBurnAlert = $false; teardownVerified = $true } } }
            SandboxLockAcquirer   = if ($SandboxLockAcquirer) { $SandboxLockAcquirer } else { { param($ctx) return @{ acquired = $true; lockId = 'lock-01' } } }
            SandboxLockReleaser   = if ($SandboxLockReleaser) { $SandboxLockReleaser } else { { param($ctx) return @{ released = $true } } }
            SleepFn               = { param($sec) }
            GroupExecutor         = if ($GroupExecutor) {
                $GroupExecutor
            }
            else {
                $shaC = $script:SampleShaC
                ({
                    param($ctx)
                    $gid = $ctx.groupId
                    $rgId = "/subscriptions/$($ctx.targetSubscriptionId)/resourceGroups/avd-bm-batch-$($ctx.batchId)-$gid"
                    return [ordered]@{
                        exitCode                   = 0
                        outcome                    = 'passed'
                        spendRunId                 = "run-$($ctx.batchId)-$gid"
                        recordRef                  = "records/detached/$($ctx.batchId)/$gid/summary.json"
                        groupActualHours           = 0.5
                        estimatedAccruedUsd        = 0.45
                        teardownVerified           = $true
                        runClosed                  = $true
                        leftoverCount              = 0
                        leftoverResourceIds        = @()
                        resourceGroupId            = $rgId
                        registeredResourceGroupIds = @($rgId)
                        redactedArtifactSha256     = $shaC
                        resultLine                 = "Group $gid passed cleanly"
                    }
                }.GetNewClosure())
            }
        }
        if ($PrStatusChecker) { $h['PrStatusChecker'] = $PrStatusChecker }
        if ($ClaimHandler) { $h['ClaimHandler'] = $ClaimHandler }
        return $h
    }

    function script:Invoke-QueueBatchTestRun {
        param(
            [Parameter(Mandatory)][hashtable]$InvokeParams,
            [Parameter(Mandatory)][string]$OutDir
        )
        $global:LASTEXITCODE = 0
        & $script:InvokeQueueScript @InvokeParams 2>$null
        $rc = [int]$LASTEXITCODE
        $closePath = Join-Path $OutDir 'closeout-manifest.json'
        $closeObj = if (Test-Path -LiteralPath $closePath -PathType Leaf) { Read-RunnerJsonSafe -Path $closePath } else { $null }
        return [pscustomobject]@{
            ExitCode = $rc
            Closeout = $closeObj
        }
    }
}

Describe '1. Wave 1b Draft 2020-12 Contracts & Positive/Negative Schema Vectors' {
    It 'Validates sandbox-run/v1 positive and negative vectors including additionalProperties and path traversal' {
        $schema = Read-RunnerJsonSafe -Path (Join-Path $script:ContractsDir 'sandbox-run.schema.json')
        $valid = New-SyntheticSandboxRun `
            -Number 42 `
            -Meters @(@{ meterKey = 'vm:Standard_D4s_v5'; unit = '1 Hour'; hourlyRateUsd = 0.192; quantity = 2 }) `
            -DependsOn @(10, 'avd-ops/avd-benchmark#123') `
            -Keep @('results/metrics.json')
        $valid['probeType'] = 'standard'
        $valid['externalPricingSidecar'] = [ordered]@{
            tool         = 'infracost'
            digest       = $script:SampleShaA
            estimatedUsd = 1.25
            currency     = 'USD'
        }
        (Test-RunnerJsonSchema -Data $valid -Schema $schema -RootSchema $schema).Valid | Should -BeTrue

        $badExtra = Copy-TestJsonObj -Obj $valid
        $badExtra['unexpectedField'] = 'nope'
        (Test-RunnerJsonSchema -Data $badExtra -Schema $schema -RootSchema $schema).Valid | Should -BeFalse

        $badKeep = New-SyntheticSandboxRun -Keep @('../escape.txt')
        (Test-RunnerJsonSchema -Data $badKeep -Schema $schema -RootSchema $schema).Valid | Should -BeFalse

        $badPr = New-SyntheticSandboxRun -DependsOn @('not-a-valid-pr-ref')
        (Test-RunnerJsonSchema -Data $badPr -Schema $schema -RootSchema $schema).Valid | Should -BeFalse

        $badHours = New-SyntheticSandboxRun -EstimatedHours 0
        (Test-RunnerJsonSchema -Data $badHours -Schema $schema -RootSchema $schema).Valid | Should -BeFalse
    }

    It 'Validates sandbox-queue-batch/v1 for local, ci-unattended, and air-gapped ussec profiles' {
        $schema = Read-RunnerJsonSafe -Path (Join-Path $script:ContractsDir 'sandbox-queue-batch.schema.json')
        $ciBatch = New-SyntheticQueueBatch -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm'
        (Test-RunnerJsonSchema -Data $ciBatch -Schema $schema -RootSchema $schema).Valid | Should -BeTrue

        $localBatch = New-SyntheticQueueBatch -ExecutionSurface 'local' -GuardBackend 'avdlz'
        (Test-RunnerJsonSchema -Data $localBatch -Schema $schema -RootSchema $schema).Valid | Should -BeTrue

        $ciNoDigest = Copy-TestJsonObj -Obj $ciBatch
        $ciNoDigest.Remove('containerImageDigest')
        (Test-RunnerJsonSchema -Data $ciNoDigest -Schema $schema -RootSchema $schema).Valid | Should -BeFalse

        $ciInteractive = Copy-TestJsonObj -Obj $ciBatch
        $ciInteractive['orderedGroups'][0]['sequentialMode'] = 'interactive'
        (Test-RunnerJsonSchema -Data $ciInteractive -Schema $schema -RootSchema $schema).Valid | Should -BeFalse

        $ciManual = Copy-TestJsonObj -Obj $ciBatch
        $ciManual['orderedGroups'][0]['pricingSource'] = 'manual'
        (Test-RunnerJsonSchema -Data $ciManual -Schema $schema -RootSchema $schema).Valid | Should -BeFalse

        $ussecNoAirGap = New-SyntheticQueueBatch -ExecutionSurface 'local' -GuardBackend 'avdbm' -CloudProfile 'ussec'
        (Test-RunnerJsonSchema -Data $ussecNoAirGap -Schema $schema -RootSchema $schema).Valid | Should -BeFalse

        $ussecAirGap = Copy-TestJsonObj -Obj $ussecNoAirGap
        $ussecAirGap['airGapProfile'] = [ordered]@{
            armEndpoint   = 'https://management.ussec.contoso.ic.gov/'
            storageSuffix = 'core.ussec.contoso.ic.gov'
            keyVaultSuffix = 'vault.ussec.contoso.ic.gov'
            mcrMirror     = 'acr.ussec.contoso.ic.gov/mirror'
            authAuthority = 'https://login.ussec.contoso.ic.gov/'
            graphEndpoint = 'https://graph.ussec.contoso.ic.gov/'
        }
        (Test-RunnerJsonSchema -Data $ussecAirGap -Schema $schema -RootSchema $schema).Valid | Should -BeTrue
    }

    It 'Validates closeout-manifest/v1 rules including nullable fields, SAS blocking, passed constraints, and resultLine safety' {
        $schema = Read-RunnerJsonSafe -Path (Join-Path $script:ContractsDir 'closeout-manifest.schema.json')
        $valid = [ordered]@{
            schema              = 'closeout-manifest/v1'
            batchId             = 'b20261230-190000-ab12'
            completedAtUtc      = '2026-12-30T20:00:00Z'
            summaryOutcome      = 'partial-clean'
            leftoverResourceIds = @()
            reaperArmedUntilUtc = $null
            targetSandbox       = 'contoso-sandbox-01'
            guardBackend        = 'avdbm'
            exitCode            = 4
            items               = @(
                [ordered]@{
                    number                 = 101
                    groupId                = 'G1'
                    outcome                = 'passed'
                    exitCode               = 0
                    spendRunId             = 'run-b20261230-190000-ab12-G1'
                    recordRef              = 'records/detached/b20261230-190000-ab12/G1/summary.json'
                    groupActualHours       = 0.75
                    estimatedAccruedUsd    = 0.6
                    approvedCeilingUsd     = 1.94
                    teardownVerified       = $true
                    redactedArtifactSha256 = $script:SampleShaC
                    resultLine             = 'G1 passed cleanly'
                },
                [ordered]@{
                    number                 = 102
                    groupId                = 'G2'
                    outcome                = 'skipped-cap'
                    exitCode               = 4
                    spendRunId             = ''
                    recordRef              = ''
                    groupActualHours       = 0.0
                    estimatedAccruedUsd    = 0.0
                    approvedCeilingUsd     = 2.0
                    teardownVerified       = $true
                    redactedArtifactSha256 = $null
                    resultLine             = 'G2 skipped before claim due to monthly cap'
                }
            )
        }
        (Test-RunnerJsonSchema -Data $valid -Schema $schema -RootSchema $schema).Valid | Should -BeTrue

        $badPassed = Copy-TestJsonObj -Obj $valid
        $badPassed['items'][0]['teardownVerified'] = $false
        (Test-RunnerJsonSchema -Data $badPassed -Schema $schema -RootSchema $schema).Valid | Should -BeFalse

        $badSas = Copy-TestJsonObj -Obj $valid
        $badSas['items'][0]['recordRef'] = 'records/a.json?sv=2022-11-02&sig=abc123'
        (Test-RunnerJsonSchema -Data $badSas -Schema $schema -RootSchema $schema).Valid | Should -BeFalse

        foreach ($badRef in @(
            'records/a.json%3Fsv%3D2022-11-02',
            'records/a.json%3Fsig=abc',
            'records/a.json?foo=1&sig%253Dabc',
            'records/a.json%253Fsig%253Dabc'
        )) {
            $badEnc = Copy-TestJsonObj -Obj $valid
            $badEnc['items'][0]['recordRef'] = $badRef
            (Test-RunnerJsonSchema -Data $badEnc -Schema $schema -RootSchema $schema).Valid | Should -BeFalse -Because "encoded SAS recordRef '$badRef' must fail schema"
        }

        $goodRef = Copy-TestJsonObj -Obj $valid
        $goodRef['items'][0]['recordRef'] = 'records/b20261230-190000-ab12/G1/result.json'
        (Test-RunnerJsonSchema -Data $goodRef -Schema $schema -RootSchema $schema).Valid | Should -BeTrue

        foreach ($badLine in @(
            'Check [link](https://contoso.com)',
            'See https://contoso.com/leak',
            'Alert <script>evil()</script>',
            'Pipe | breaks table',
            'Backtick ` breaks code'
        )) {
            $badLineObj = Copy-TestJsonObj -Obj $valid
            $badLineObj['items'][0]['resultLine'] = $badLine
            (Test-RunnerJsonSchema -Data $badLineObj -Schema $schema -RootSchema $schema).Valid | Should -BeFalse -Because "resultLine '$badLine' must fail schema"
        }
    }

    It 'Validates approval.schema.json compatibility for Wave 1, Wave 1b, and standalone $defs/batchClaim' {
        $schema = Read-RunnerJsonSafe -Path (Join-Path $script:ContractsDir 'approval.schema.json')
        $q = New-SyntheticQueueBatch -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm'
        $now = [DateTimeOffset]::Parse('2026-12-30T19:00:00Z')
        $app = New-RunnerApprovalRecord `
            -BatchConfig $q `
            -OperatorObjectId $script:OperatorGuid `
            -GoBatchRef "go batch $($q['batchId']) `$$($q['totalCeilingUsd'].ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture))" `
            -ApprovedUsd ([decimal]$q['totalCeilingUsd']) `
            -ExpiresInHours 8 `
            -NowUtc $now
        (Test-RunnerJsonSchema -Data $app -Schema $schema -RootSchema $schema).Valid | Should -BeTrue
        $app['manifestSchema'] | Should -Be 'sandbox-queue-batch/v1'

        $claim = New-RunnerQueueBatchClaim -Approval $app -QueueBatchConfig $q -LaunchGraceHours 2.0 -NowUtc $now
        (Test-RunnerJsonSchema -Data $claim -Schema $schema['$defs']['batchClaim'] -RootSchema $schema).Valid | Should -BeTrue

        $appWithClaim = Copy-TestJsonObj -Obj $app
        $appWithClaim['batchClaim'] = $claim
        (Test-RunnerJsonSchema -Data $appWithClaim -Schema $schema -RootSchema $schema).Valid | Should -BeTrue

        # Wave 1 benchmark-batch/v1 approval record remains valid
        $w1App = [ordered]@{
            schema              = 'avd-benchmark-approval/v1'
            manifestSchema      = 'benchmark-batch/v1'
            batchId             = 'b20261226-0900'
            operatorObjectId    = $script:OperatorGuid
            goBatchRef          = 'go batch b20261226-0900 $12.50'
            approvedUsd         = 12.5
            currency            = 'USD'
            batchHash           = $script:SampleShaA
            batchEstimateDigest = $script:SampleShaB
            issuedAtUtc         = '2026-12-26T09:00:00Z'
            expiresAtUtc        = '2026-12-27T09:00:00Z'
            nonce               = 'a' * 64
            consumedByGroupId   = 'grp-01'
        }
        (Test-RunnerJsonSchema -Data $w1App -Schema $schema -RootSchema $schema).Valid | Should -BeTrue
    }
}

Describe '2. GuardBackendAdapter.psm1 (avdbm vs avdlz, Parity, Reaper & Cutover)' {
    It 'Requires explicit -GuardBackend, forbids silent downgrade, and enforces avdlz section 3.3 parity blocks' {
        { Assert-GuardBackendSelection -GuardBackend '' } | Should -Throw '*Explicit -GuardBackend*'
        { Assert-GuardBackendSelection -GuardBackend 'other' } | Should -Throw '*Explicit -GuardBackend*'
        { Assert-GuardBackendSelection -GuardBackend 'avdlz' -ManifestGuardBackend 'avdbm' } | Should -Throw '*mismatch*'

        { Assert-GuardBackendSelection -GuardBackend 'avdlz' -ExecutionSurface 'ci-unattended' } | Should -Throw '*blocked*'
        { Assert-GuardBackendSelection -GuardBackend 'avdlz' -ExecutionMode 'detached-aci' } | Should -Throw '*blocked*'
        { Assert-GuardBackendSelection -GuardBackend 'avdlz' -ChainedSubscriptionScope } | Should -Throw '*blocked*'

        $partialParity = New-FullAvdlzParityState
        $partialParity['noBlobDelete'] = $false
        { Assert-GuardBackendSelection -GuardBackend 'avdlz' -ExecutionSurface 'ci-unattended' -ParityState $partialParity } | Should -Throw '*noBlobDelete*'

        $missingChained = New-FullAvdlzParityState
        $missingChained.Remove('abac4Dim')
        { Assert-GuardBackendSelection -GuardBackend 'avdlz' -ChainedSubscriptionScope -ParityState $missingChained } | Should -Throw '*abac4Dim*'

        $ok = Assert-GuardBackendSelection -GuardBackend 'avdlz' -ExecutionSurface 'ci-unattended' -ExecutionMode 'detached-aci' -ChainedSubscriptionScope -ParityState (New-FullAvdlzParityState)
        $ok.GuardBackend | Should -Be 'avdlz'
        $ok.ParityVerified | Should -BeTrue
    }

    It 'Detects batchId collisions in approvals and backend run stores' {
        $dir = Join-Path $TestDrive 'batch-id-avail'
        $appDir = Join-Path $dir 'approvals'
        $runDir = Join-Path $dir 'runs'
        New-Item -ItemType Directory -Path $appDir, $runDir -Force | Out-Null

        $ok = Test-GuardBackendBatchIdAvailable -BatchId 'b20261230-190000-ab12' -GuardBackend 'avdbm' -ApprovalsDirectory $appDir -RunStoreDirectory $runDir
        $ok.Available | Should -BeTrue

        Write-Utf8NoBomLf -Path (Join-Path $appDir 'existing.json') -Content '{"batchId":"b20261230-190000-ab12"}'
        { Test-GuardBackendBatchIdAvailable -BatchId 'b20261230-190000-ab12' -GuardBackend 'avdbm' -ApprovalsDirectory $appDir -RunStoreDirectory $runDir } | Should -Throw '*already exists*'

        { Test-GuardBackendBatchIdAvailable -BatchId 'b20261230-190000-cd34' -GuardBackend 'avdlz' -RunStoreChecker { param($c) return @{ collision = $true } } } | Should -Throw '*collision*'
    }

    It 'Queries both avdbm and avdlz in Assert-GuardBackendZeroOpenRuns and fails closed on open or unprovable runs' {
        $cleanAvdbm = { param($c) return @{ proven = $true; openRunCount = 0 } }
        $cleanAvdlz = { param($c) return @{ proven = $true; openRunCount = 0 } }

        $res = Assert-GuardBackendZeroOpenRuns -TargetSandbox 'contoso-sandbox-01' -GuardBackend 'avdbm' -AvdbmOpenRunsChecker $cleanAvdbm -AvdlzOpenRunsChecker $cleanAvdlz
        $res.ZeroOpenRuns | Should -BeTrue
        $res.CheckedBackends | Should -Be @('avdbm', 'avdlz')

        { Assert-GuardBackendZeroOpenRuns -TargetSandbox 'contoso-sandbox-01' -GuardBackend 'avdbm' -AvdbmOpenRunsChecker $cleanAvdbm } | Should -Throw '*Cannot prove zero open runs*'
        { Assert-GuardBackendZeroOpenRuns -TargetSandbox 'contoso-sandbox-01' -GuardBackend 'avdbm' -AvdbmOpenRunsChecker $cleanAvdbm -AvdlzOpenRunsChecker { param($c) return @{ openRunCount = 1 } } } | Should -Throw '*open run*'
        { Assert-GuardBackendZeroOpenRuns -TargetSandbox 'contoso-sandbox-01' -GuardBackend 'avdlz' -AvdbmOpenRunsChecker { param($c) return @{ openRuns = @(@{ targetSandbox = 'contoso-sandbox-01'; status = 'preserving' }) } } -AvdlzOpenRunsChecker $cleanAvdlz } | Should -Throw '*open*'
    }

    It 'Enforces immutable ARM RG IDs on ArmReaper/CleanClose, checks ReaperMutex, and evaluates G1/G2/G4/G5/G7 cutover readiness' {
        { Invoke-GuardBackendArmReaper -GuardBackend 'avdbm' -BatchId 'b20261230-190000-ab12' -GroupId 'G1' -RegisteredResourceGroupIds @("/subscriptions/$($script:TargetSubGuid)/resourceGroups/rg-avdbm-guard") -FireAtUtc '2026-12-30T21:00:00Z' -ArmHandler { @{ armed = $true } } } | Should -Throw '*rg-avdbm-guard*'

        $validRg = "/subscriptions/$($script:TargetSubGuid)/resourceGroups/avd-bm-batch-test-G1"
        $armed = Invoke-GuardBackendArmReaper -GuardBackend 'avdlz' -BatchId 'b20261230-190000-ab12' -GroupId 'G1' -RegisteredResourceGroupIds @($validRg) -FireAtUtc '2026-12-30T21:00:00Z' -ArmHandler { param($c) return @{ armed = $true; scheduleName = $c.ScheduleName; reaperArmedUntilUtc = $c.FireAtUtc } }
        $armed.armed | Should -BeTrue

        $disarmed = Invoke-GuardBackendDisarmReaper -GuardBackend 'avdlz' -BatchId 'b20261230-190000-ab12' -GroupId 'G1' -DisarmHandler { return @{ disarmed = $true } }
        $disarmed.disarmed | Should -BeTrue

        { Test-GuardBackendReaperMutex -GuardBackend 'avdbm' -BatchId 'b20261230-190000-ab12' -StateReader { return @{ outcome = 'preserve-and-alert' } } } | Should -Throw '*preserve-and-alert*'
        { Test-GuardBackendReaperMutex -GuardBackend 'avdbm' -BatchId 'b20261230-190000-ab12' -StateReader { return @{ standingDiskBurnAlert = $true } } } | Should -Throw '*standingDiskBurnAlert*'
        (Test-GuardBackendReaperMutex -GuardBackend 'avdbm' -BatchId 'b20261230-190000-ab12' -StateReader { return @{ outcome = 'none'; active = $false; teardownVerified = $true } }).Clear | Should -BeTrue

        { Assert-GuardBackendCleanClose -GuardBackend 'avdlz' -BatchId 'b20261230-190000-ab12' -GroupId 'G1' -SpendRunId '' -CloseEvidence @{ leftoverCount = 0; resourceGroupId = $validRg; teardownVerified = $true; runClosed = $true } } | Should -Throw '*SpendRunId*'
        { Assert-GuardBackendCleanClose -GuardBackend 'avdlz' -BatchId 'b20261230-190000-ab12' -GroupId 'G1' -SpendRunId 'run-1' -CloseEvidence @{ leftoverCount = 1; resourceGroupId = $validRg; teardownVerified = $true; runClosed = $true } } | Should -Throw '*leftoverCount*'
        { Assert-GuardBackendCleanClose -GuardBackend 'avdlz' -BatchId 'b20261230-190000-ab12' -GroupId 'G1' -SpendRunId 'run-1' -CloseEvidence @{ leftoverCount = 0; resourceGroupId = $validRg; teardownVerified = $true; runClosed = $false } } | Should -Throw '*runClosed*'
        (Assert-GuardBackendCleanClose -GuardBackend 'avdlz' -BatchId 'b20261230-190000-ab12' -GroupId 'G1' -SpendRunId 'run-1' -CloseEvidence @{ leftoverCount = 0; resourceGroupId = $validRg; teardownVerified = $true; runClosed = $true }).CleanClose | Should -BeTrue

        $cutBad = Test-GuardBackendCutoverReadiness -CloudProfile 'commercial' -ProbeResults @{ G1 = 'passed'; G2 = 'passed'; G4 = 'passed'; G5 = 'passed' }
        $cutBad.Ready | Should -BeFalse
        $cutBad.MissingProbes | Should -Be @('G7')

        $cutOk = Test-GuardBackendCutoverReadiness -CloudProfile 'commercial' -ProbeResults @{ G1 = 'passed'; G2 = 'passed'; G4 = 'passed'; G5 = 'passed'; G7 = @{ passed = $true; cloudProfile = 'commercial' } }
        $cutOk.Ready | Should -BeTrue
    }
}

Describe '3. AvdBenchmarkRunner.psm1 Wave 1b Claims, Approvals & ResultLine Redaction' {
    It 'Does not double-count LaunchGraceHours on New-RunnerQueueBatchClaim and fails closed on expiry' {
        $q = New-SyntheticQueueBatch -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm'
        $issued = [DateTimeOffset]::Parse('2026-12-30T19:00:00Z')
        # plannedCeilingHours = 3.58h, LaunchGraceHours = 2.0h -> ExpiresInHours = 6 covers both
        $app = New-RunnerApprovalRecord `
            -BatchConfig $q `
            -OperatorObjectId $script:OperatorGuid `
            -GoBatchRef "go batch $($q['batchId']) `$$($q['totalCeilingUsd'].ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture))" `
            -ApprovedUsd ([decimal]$q['totalCeilingUsd']) `
            -ExpiresInHours 6 `
            -NowUtc $issued

        # Launch 2.0h later: remaining TTL is 4.0h >= 3.58h (must pass without re-adding 2.0h)
        $launchAt = $issued.AddHours(2.0)
        $claim = New-RunnerQueueBatchClaim -Approval $app -QueueBatchConfig $q -LaunchGraceHours 2.0 -NowUtc $launchAt
        $claim.unclosedGroupIds | Should -Be @('G1')

        $validClaim = Test-RunnerQueueBatchClaim -BatchClaim $claim -QueueBatchConfig $q -NowUtc $launchAt.AddMinutes(30)
        $validClaim.Valid | Should -BeTrue

        { Test-RunnerQueueBatchClaim -BatchClaim $claim -QueueBatchConfig $q -NowUtc $issued.AddHours(6) } | Should -Throw '*BATCH_CLAIM_EXPIRED*'

        $usedApproval = Copy-TestJsonObj -Obj $app
        $usedApproval['batchClaim'] = $claim
        { Test-RunnerApprovalRecord -Approval $usedApproval -BatchConfig $q -NowUtc $launchAt } | Should -Throw '*batchClaim*'
    }

    It 'Sanitizes closeout resultLine against PII, links, tags, pipes, backticks, and non-ASCII' {
        $raw = "Group G1 failed on secret-host-01 and st01.blob.core.windows.net 10.2.3.4 for user@contoso.com (`"11111111-2222-3333-4444-555555555555`"): see [report](https://evil.example.com/a?sig=xyz) | <script>alert(1)</script> ``code`` `nnext line"
        $line = Format-RunnerCloseoutResultLine -Text $raw -ExtraKnownValues @('secret-host-01')
        $line | Should -Not -Match 'secret-host-01|windows\.net|10\.2\.3\.4|11111111-2222-3333-4444-555555555555|https?://|<script>|\||\x60|\r|\n'
        $line | Should -Match '^[\x20-\x5F\x61-\x7B\x7D-\x7E]{1,240}$'

        (Format-RunnerCloseoutResultLine -Text 'Alert <script src=x') | Should -Be 'Alert'
        (Format-RunnerCloseoutResultLine -Text '<img src=1') | Should -Be 'completed'
        (Format-RunnerCloseoutResultLine -Text '<host-1> passed') | Should -Be '<host-1> passed'
    }
}

Describe '4. New-AvdSandboxQueueBatch.ps1 Planning, Lattice, Caps, Pricing & DAG' {
    It 'Requires explicit -GuardBackend, blocks avdlz parity gaps, and enforces ci-unattended gates' {
        $dir = Join-Path $TestDrive 'plan-gates'
        $qDir = Join-Path $dir 'items'
        New-Item -ItemType Directory -Path $qDir -Force | Out-Null
        Write-QueueRunFile -Directory $qDir -RunItem (New-SyntheticSandboxRun -Number 1 -SequentialMode 'auto') | Out-Null

        {
            & $script:NewQueueScript -QueueItemsPath $qDir -TargetSandbox 'contoso-sandbox-01' -ExecutionSurface 'ci-unattended' -CloudProfile 'commercial' -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid -TargetSubscriptionId $script:TargetSubGuid -RunnerCommit $script:SampleCommit -ContainerImageDigest $script:SampleImageDigest -AllowedRepoOwners @('avd-ops') -MonthlyCapUsd 100 -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'out1.json')
        } | Should -Throw

        {
            & $script:NewQueueScript -QueueItemsPath $qDir -TargetSandbox 'contoso-sandbox-01' -ExecutionSurface 'ci-unattended' -GuardBackend 'avdlz' -CloudProfile 'commercial' -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid -TargetSubscriptionId $script:TargetSubGuid -RunnerCommit $script:SampleCommit -ContainerImageDigest $script:SampleImageDigest -AllowedRepoOwners @('avd-ops') -MonthlyCapUsd 100 -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'out2.json')
        } | Should -Throw '*blocked*'

        {
            & $script:NewQueueScript -QueueItemsPath $qDir -TargetSandbox 'contoso-sandbox-01' -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm' -IncludeInteractive -CloudProfile 'commercial' -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid -TargetSubscriptionId $script:TargetSubGuid -RunnerCommit $script:SampleCommit -ContainerImageDigest $script:SampleImageDigest -AllowedRepoOwners @('avd-ops') -MonthlyCapUsd 100 -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'out3.json')
        } | Should -Throw

        {
            & $script:NewQueueScript -QueueItemsPath $qDir -TargetSandbox 'contoso-sandbox-01' -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm' -IncludeSoak -CloudProfile 'commercial' -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid -TargetSubscriptionId $script:TargetSubGuid -RunnerCommit $script:SampleCommit -ContainerImageDigest $script:SampleImageDigest -AllowedRepoOwners @('avd-ops') -MonthlyCapUsd 100 -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'out4.json')
        } | Should -Throw

        {
            & $script:NewQueueScript -QueueItemsPath $qDir -TargetSandbox 'contoso-sandbox-01' -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm' -CloudProfile 'commercial' -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid -TargetSubscriptionId $script:TargetSubGuid -RunnerCommit $script:SampleCommit -AllowedRepoOwners @('avd-ops') -MonthlyCapUsd 100 -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'out5.json')
        } | Should -Throw '*ContainerImageDigest*'
    }

    It 'Defaults omitted sequentialMode fail-closed to interactive, enforces manual pricing refusal, and resolves meters + intraGroupSequential' {
        $dir = Join-Path $TestDrive 'plan-lattice'
        $qDir = Join-Path $dir 'items'
        New-Item -ItemType Directory -Path $qDir -Force | Out-Null

        # Group A: 2 items sharing deploymentKey 'k-seq', intraGroupSequential=true (0.4 + 0.5 = 0.9h), meters resolved from snapshot
        Write-QueueRunFile -Directory $qDir -RunItem (New-SyntheticSandboxRun -Number 10 -DeploymentKey 'k-seq' -EstimatedHours 0.4 -HourlyRateUsd 0.0 -RunnerMaxUsd $null -IntraGroupSequential $true -Meters @(@{ meterKey = 'vm:Standard_D4s_v5'; unit = '1 Hour'; quantity = 1 })) | Out-Null
        Write-QueueRunFile -Directory $qDir -RunItem (New-SyntheticSandboxRun -Number 11 -DeploymentKey 'k-seq' -EstimatedHours 0.5 -HourlyRateUsd 0.0 -RunnerMaxUsd $null -Meters @(@{ meterKey = 'vm:Standard_D4s_v5'; unit = '1 Hour'; quantity = 1 })) | Out-Null
        # Item 12: omitted sequentialMode -> fails closed to interactive -> excluded on ci-unattended
        Write-QueueRunFile -Directory $qDir -RunItem (New-SyntheticSandboxRun -Number 12 -DeploymentKey 'k-omitted' -IncludeSequentialMode $false) | Out-Null
        # Item 13: manual pricing -> excluded on ci-unattended
        Write-QueueRunFile -Directory $qDir -RunItem (New-SyntheticSandboxRun -Number 13 -DeploymentKey 'k-manual' -PricingSource 'manual') | Out-Null
        # Item 14: unattended=false -> excluded on ci-unattended
        Write-QueueRunFile -Directory $qDir -RunItem (New-SyntheticSandboxRun -Number 14 -DeploymentKey 'k-attended' -Unattended $false) | Out-Null

        $outJson = Join-Path $dir 'batch.json'
        $m = & $script:NewQueueScript `
            -QueueItemsPath $qDir `
            -TargetSandbox 'contoso-sandbox-01' `
            -ExecutionSurface 'ci-unattended' `
            -GuardBackend 'avdbm' `
            -CloudProfile 'commercial' `
            -TenantId $script:TenantGuid `
            -GuardSubscriptionId $script:GuardSubGuid `
            -TargetSubscriptionId $script:TargetSubGuid `
            -RunnerCommit $script:SampleCommit `
            -ContainerImageDigest $script:SampleImageDigest `
            -AllowedRepoOwners @('avd-ops') `
            -RunCapUsd 50 `
            -MonthlyCapUsd 100 `
            -SnapshotPath $script:SnapshotPath `
            -OutputPath $outJson `
            -PassThru

        $m.orderedGroups.Count | Should -Be 1
        $m.orderedGroups[0].deploymentKey | Should -Be 'k-seq'
        $m.orderedGroups[0].groupEstimatedHours | Should -Be 0.9
        $m.orderedGroups[0].runnerMaxUsd | Should -BeGreaterThan 0

        $exOmitted = $m.excludedGroups | Where-Object { $_.deploymentKey -eq 'k-omitted' }
        $exOmitted.reasons | Should -Contain 'non-auto-interactive'

        $exManual = $m.excludedGroups | Where-Object { $_.deploymentKey -eq 'k-manual' }
        $exManual.reasons | Should -Contain 'manual-pricing-ci-forbidden'

        $exAttended = $m.excludedGroups | Where-Object { $_.deploymentKey -eq 'k-attended' }
        $exAttended.reasons | Should -Contain 'not-unattended'

        # Verify canonical section 3.4 ceiling math on local surface (runnerMaxUsd = 0 when omitted)
        $qLocDir = Join-Path $dir 'items-local'
        New-Item -ItemType Directory -Path $qLocDir -Force | Out-Null
        Write-QueueRunFile -Directory $qLocDir -RunItem (New-SyntheticSandboxRun -Number 20 -DeploymentKey 'k-loc' -SequentialMode 'interactive' -EstimatedHours 2.0 -HourlyRateUsd 1.0 -FixedCostUsd 0.50 -OverrunUsd 0.25 -RunnerMaxUsd $null) | Out-Null
        $mLoc = & $script:NewQueueScript `
            -QueueItemsPath $qLocDir -TargetSandbox 'contoso-sandbox-01' -ExecutionSurface 'local' -GuardBackend 'avdbm' `
            -IncludeInteractive -CloudProfile 'commercial' -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid `
            -TargetSubscriptionId $script:TargetSubGuid -RunnerCommit $script:SampleCommit -AllowedRepoOwners @('avd-ops') `
            -RunCapUsd 50 -MonthlyCapUsd 100 -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'batch-local.json') -PassThru
        $mLoc.orderedGroups.Count | Should -Be 1
        $mLoc.orderedGroups[0].runnerMaxUsd | Should -Be 0
        $sched2 = Get-RunnerCascadeSchedule -EstimatedHours 2.0
        $expectedCeil = [Math]::Round(1.0 * $sched2.PlannedCeilingHours + 0.50 + 0.25, 2, [System.MidpointRounding]::AwayFromZero)
        $mLoc.orderedGroups[0].approvedCeilingUsd | Should -Be $expectedCeil
        $mLoc.totalCeilingUsd | Should -Be $expectedCeil

        $schema = Read-RunnerJsonSafe -Path (Join-Path $script:ContractsDir 'sandbox-queue-batch.schema.json')
        (Test-RunnerJsonSchema -Data $m -Schema $schema -RootSchema $schema).Valid | Should -BeTrue
    }

    It 'Fails closed on dependency cycles (never into excludedGroups) and enforces -Items / owner allowlist / missing PrStatusChecker' {
        $dir = Join-Path $TestDrive 'plan-dag-errors'
        $qCycle = Join-Path $dir 'cycle'
        $qPr = Join-Path $dir 'pr'
        New-Item -ItemType Directory -Path $qCycle, $qPr -Force | Out-Null

        Write-QueueRunFile -Directory $qCycle -RunItem (New-SyntheticSandboxRun -Number 1 -DeploymentKey 'g-one' -DependsOn @(2)) | Out-Null
        Write-QueueRunFile -Directory $qCycle -RunItem (New-SyntheticSandboxRun -Number 2 -DeploymentKey 'g-two' -DependsOn @(1)) | Out-Null

        {
            & $script:NewQueueScript -QueueItemsPath $qCycle -TargetSandbox 'contoso-sandbox-01' -ExecutionSurface 'local' -GuardBackend 'avdbm' -CloudProfile 'commercial' -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid -TargetSubscriptionId $script:TargetSubGuid -RunnerCommit $script:SampleCommit -AllowedRepoOwners @('avd-ops') -MonthlyCapUsd 100 -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'cycle.json')
        } | Should -Throw '*cycle*'

        Write-QueueRunFile -Directory $qPr -RunItem (New-SyntheticSandboxRun -Number 5 -DeploymentKey 'g-pr' -DependsOn @('avd-ops/avd-benchmark#99')) | Out-Null
        {
            & $script:NewQueueScript -QueueItemsPath $qPr -TargetSandbox 'contoso-sandbox-01' -ExecutionSurface 'local' -GuardBackend 'avdbm' -CloudProfile 'commercial' -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid -TargetSubscriptionId $script:TargetSubGuid -RunnerCommit $script:SampleCommit -AllowedRepoOwners @('avd-ops') -MonthlyCapUsd 100 -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'pr-nocheck.json')
        } | Should -Throw '*PrStatusChecker*'

        {
            & $script:NewQueueScript -QueueItemsPath $qPr -TargetSandbox 'contoso-sandbox-01' -ExecutionSurface 'local' -GuardBackend 'avdbm' -CloudProfile 'commercial' -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid -TargetSubscriptionId $script:TargetSubGuid -RunnerCommit $script:SampleCommit -AllowedRepoOwners @('other-owner') -PrStatusChecker { return @{ merged = $true } } -MonthlyCapUsd 100 -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'pr-owner.json')
        } | Should -Throw '*AllowedRepoOwners*'

        # Unmerged PR excludes group with unmerged-pr-dependency; -Items cannot force-bypass unmerged PR or unmet dependsOn
        $mPr = & $script:NewQueueScript -QueueItemsPath $qPr -TargetSandbox 'contoso-sandbox-01' -ExecutionSurface 'local' -GuardBackend 'avdbm' -CloudProfile 'commercial' -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid -TargetSubscriptionId $script:TargetSubGuid -RunnerCommit $script:SampleCommit -AllowedRepoOwners @('avd-ops') -PrStatusChecker { return @{ merged = $false } } -MonthlyCapUsd 100 -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'pr-unmerged.json') -PassThru
        ($mPr.excludedGroups | Where-Object { $_.deploymentKey -eq 'g-pr' }).reasons | Should -Contain 'unmerged-pr-dependency'

        {
            & $script:NewQueueScript -QueueItemsPath $qPr -Items @(5) -TargetSandbox 'contoso-sandbox-01' -ExecutionSurface 'local' -GuardBackend 'avdbm' -CloudProfile 'commercial' -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid -TargetSubscriptionId $script:TargetSubGuid -RunnerCommit $script:SampleCommit -AllowedRepoOwners @('avd-ops') -PrStatusChecker { return @{ merged = $false } } -MonthlyCapUsd 100 -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'pr-bypass.json')
        } | Should -Throw
    }

    It 'Enforces RunCap, T+3d monthlyRemainingUsd, MaxSessionHours, MaxGroups, DoneItemsPath, and dependency-aware -CheapestFirst' {
        $dir = Join-Path $TestDrive 'plan-pack'
        $qDir = Join-Path $dir 'items'
        $doneDir = Join-Path $dir 'done'
        New-Item -ItemType Directory -Path $qDir, $doneDir -Force | Out-Null

        # Item 1 already completed in DoneItemsPath
        Write-QueueRunFile -Directory $doneDir -RunItem (New-SyntheticSandboxRun -Number 1 -DeploymentKey 'done-1') | Out-Null
        # Chain A: item 2 (expensive root, depends on done item 1) -> item 3 (cheap child)
        Write-QueueRunFile -Directory $qDir -RunItem (New-SyntheticSandboxRun -Number 2 -DeploymentKey 'chain-a-root' -HourlyRateUsd 1.00 -EstimatedHours 1.0 -DependsOn @(1)) | Out-Null
        Write-QueueRunFile -Directory $qDir -RunItem (New-SyntheticSandboxRun -Number 3 -DeploymentKey 'chain-a-leaf' -HourlyRateUsd 0.20 -EstimatedHours 1.0 -DependsOn @(2)) | Out-Null
        # Chain B: item 4 (cheaper total closure cost)
        Write-QueueRunFile -Directory $qDir -RunItem (New-SyntheticSandboxRun -Number 4 -DeploymentKey 'chain-b' -HourlyRateUsd 0.30 -EstimatedHours 1.0) | Out-Null
        # Item 5: exceeds RunCapUsd
        Write-QueueRunFile -Directory $qDir -RunItem (New-SyntheticSandboxRun -Number 5 -DeploymentKey 'too-pricey' -HourlyRateUsd 10.0 -EstimatedHours 1.0) | Out-Null

        $m = & $script:NewQueueScript `
            -QueueItemsPath $qDir `
            -DoneItemsPath $doneDir `
            -TargetSandbox 'contoso-sandbox-01' `
            -ExecutionSurface 'local' `
            -GuardBackend 'avdbm' `
            -CloudProfile 'commercial' `
            -TenantId $script:TenantGuid `
            -GuardSubscriptionId $script:GuardSubGuid `
            -TargetSubscriptionId $script:TargetSubGuid `
            -RunnerCommit $script:SampleCommit `
            -AllowedRepoOwners @('avd-ops') `
            -RunCapUsd 10 `
            -MonthlyCapUsd 50 `
            -SettledMonthToDateUsd 30 `
            -UnbilledLast72hUsd 10 `
            -MaxSessionHours 12 `
            -MaxGroups 5 `
            -CheapestFirst `
            -SnapshotPath $script:SnapshotPath `
            -OutputPath (Join-Path $dir 'pack.json') `
            -PassThru

        $m.caps.monthlyRemainingUsd | Should -Be 10.0
        $m.orderedGroups[0].deploymentKey | Should -Be 'chain-b'
        ($m.excludedGroups | Where-Object { $_.deploymentKey -eq 'too-pricey' }).reasons | Should -Contain 'exceeds-run-cap'

        # MaxGroups = 1 packs only first group and excludes others with exceeds-max-groups / excluded-dependency
        $mMax = & $script:NewQueueScript `
            -QueueItemsPath $qDir -DoneItemsPath $doneDir -TargetSandbox 'contoso-sandbox-01' `
            -ExecutionSurface 'local' -GuardBackend 'avdbm' -CloudProfile 'commercial' `
            -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid -TargetSubscriptionId $script:TargetSubGuid `
            -RunnerCommit $script:SampleCommit -AllowedRepoOwners @('avd-ops') -RunCapUsd 10 -MonthlyCapUsd 50 `
            -MaxGroups 1 -CheapestFirst -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'pack-maxg.json') -PassThru
        $mMax.orderedGroups.Count | Should -Be 1
        ($mMax.excludedGroups | Where-Object { $_.deploymentKey -eq 'chain-a-root' }).reasons | Should -Contain 'exceeds-max-groups'

        # Exhausted monthly cap (monthlyRemainingUsd == 0) with omitted -SessionCapUsd emits schema-valid empty orderedGroups
        $mZero = & $script:NewQueueScript `
            -QueueItemsPath $qDir -DoneItemsPath $doneDir -TargetSandbox 'contoso-sandbox-01' `
            -ExecutionSurface 'local' -GuardBackend 'avdbm' -CloudProfile 'commercial' `
            -TenantId $script:TenantGuid -GuardSubscriptionId $script:GuardSubGuid -TargetSubscriptionId $script:TargetSubGuid `
            -RunnerCommit $script:SampleCommit -AllowedRepoOwners @('avd-ops') -RunCapUsd 10 -MonthlyCapUsd 50 `
            -SettledMonthToDateUsd 40 -UnbilledLast72hUsd 10 `
            -SnapshotPath $script:SnapshotPath -OutputPath (Join-Path $dir 'pack-zero.json') -PassThru
        $mZero.caps.sessionCapUsd | Should -BeGreaterThan 0
        $mZero.caps.monthlyRemainingUsd | Should -Be 0
        $mZero.orderedGroups.Count | Should -Be 0
        ($mZero.excludedGroups | Where-Object { $_.deploymentKey -eq 'chain-b' }).reasons | Should -Contain 'exceeds-monthly-remaining'
        $batchSchema = Read-RunnerJsonSafe -Path (Join-Path $script:ContractsDir 'sandbox-queue-batch.schema.json')
        (Test-RunnerJsonSchema -Data $mZero -Schema $batchSchema -RootSchema $batchSchema).Valid | Should -BeTrue
    }
}

Describe '5. Approve-AvdSandboxQueueBatch.ps1 Approval & Single-Quote Safety' {
    It 'Generates approval.schema.json valid record, documents single-quoting, and rejects bare go or USD/TTL mismatches' {
        $dir = Join-Path $TestDrive 'approve-tests'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $q = New-SyntheticQueueBatch -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm'
        $manPath = Join-Path $dir 'queue-batch.json'
        Write-Utf8NoBomLf -Path $manPath -Content (($q | ConvertTo-Json -Depth 12) + "`n")

        $help = Get-Help -Name $script:ApproveQueueScript -Full
        ($help.Description | Out-String) | Should -Match "'.*go batch"

        $ceilStr = ([decimal]$q['totalCeilingUsd']).ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture)
        $appPath = Join-Path $dir 'approval.json'
        $app = & $script:ApproveQueueScript `
            -ManifestFile $manPath `
            -GoBatchRef "go batch $($q['batchId']) `$$ceilStr" `
            -OperatorObjectId $script:OperatorGuid `
            -ApprovalOutputPath $appPath `
            -NowUtc ([DateTimeOffset]::Parse('2026-12-30T19:00:00Z')) `
            -PassThru

        Test-Path -LiteralPath $appPath -PathType Leaf | Should -BeTrue
        $app['manifestSchema'] | Should -Be 'sandbox-queue-batch/v1'
        $app['approvedUsd'] | Should -Be $q['totalCeilingUsd']

        { & $script:ApproveQueueScript -ManifestFile $manPath -GoBatchRef 'go' -OperatorObjectId $script:OperatorGuid -ApprovalOutputPath (Join-Path $dir 'bad1.json') } | Should -Throw
        { & $script:ApproveQueueScript -ManifestFile $manPath -GoBatchRef "go batch $($q['batchId']) `$$ceilStr" -ApprovedUsd ([decimal]$q['totalCeilingUsd'] + 1.00) -OperatorObjectId $script:OperatorGuid -ApprovalOutputPath (Join-Path $dir 'bad2.json') } | Should -Throw
        { & $script:ApproveQueueScript -ManifestFile $manPath -GoBatchRef "go batch $($q['batchId']) `$$ceilStr" -ExpiresInHours 2 -OperatorObjectId $script:OperatorGuid -ApprovalOutputPath (Join-Path $dir 'bad3.json') } | Should -Throw
    }
}

Describe '6. Invoke-AvdSandboxQueueBatch.ps1 Exit Codes, -Resume, Inter-Group Gates & Closeout' {
    It 'Fails closed (exit 1) on missing mandatory handlers, surface/commit/backend mismatch, and local manifest on CI' {
        $dir = Join-Path $TestDrive 'invoke-preflight'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $q = New-SyntheticQueueBatch -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm'
        $manPath = Join-Path $dir 'batch.json'
        $appPath = Join-Path $dir 'approval.json'
        Write-Utf8NoBomLf -Path $manPath -Content (($q | ConvertTo-Json -Depth 12) + "`n")
        $app = New-RunnerApprovalRecord -BatchConfig $q -OperatorObjectId $script:OperatorGuid -GoBatchRef "go batch $($q['batchId']) `$$($q['totalCeilingUsd'].ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture))" -ApprovedUsd ([decimal]$q['totalCeilingUsd']) -ExpiresInHours 8 -NowUtc ([DateTimeOffset]::Parse('2026-12-30T19:00:00Z'))
        Write-Utf8NoBomLf -Path $appPath -Content (($app | ConvertTo-Json -Depth 12) + "`n")

        # Missing handlers without -UseLiveAzureHandlers
        {
            & $script:InvokeQueueScript -ManifestFile $manPath -ApprovalFile $appPath -GuardBackend 'avdbm' -ExecutionSurface 'ci-unattended' -OutputPath (Join-Path $dir 'out1')
        } | Should -Throw

        $h = New-DefaultInvokeHandlers
        # GuardBackend mismatch
        {
            & $script:InvokeQueueScript @h -ManifestFile $manPath -ApprovalFile $appPath -GuardBackend 'avdlz' -ExecutionSurface 'ci-unattended' -ParityState (New-FullAvdlzParityState) -OutputPath (Join-Path $dir 'out2')
        } | Should -Throw

        # RunnerCommit mismatch
        {
            & $script:InvokeQueueScript @h -ManifestFile $manPath -ApprovalFile $appPath -GuardBackend 'avdbm' -ExecutionSurface 'ci-unattended' -RunnerCommit ('b' * 40) -OutputPath (Join-Path $dir 'out3')
        } | Should -Throw

        # Local manifest refused under ci-unattended
        $qLoc = New-SyntheticQueueBatch -ExecutionSurface 'local' -GuardBackend 'avdbm'
        $manLoc = Join-Path $dir 'batch-local.json'
        $appLoc = Join-Path $dir 'approval-local.json'
        Write-Utf8NoBomLf -Path $manLoc -Content (($qLoc | ConvertTo-Json -Depth 12) + "`n")
        $aLoc = New-RunnerApprovalRecord -BatchConfig $qLoc -OperatorObjectId $script:OperatorGuid -GoBatchRef "go batch $($qLoc['batchId']) `$$($qLoc['totalCeilingUsd'].ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture))" -ApprovedUsd ([decimal]$qLoc['totalCeilingUsd']) -ExpiresInHours 8 -NowUtc ([DateTimeOffset]::Parse('2026-12-30T19:00:00Z'))
        Write-Utf8NoBomLf -Path $appLoc -Content (($aLoc | ConvertTo-Json -Depth 12) + "`n")
        {
            & $script:InvokeQueueScript @h -ManifestFile $manLoc -ApprovalFile $appLoc -GuardBackend 'avdbm' -ExecutionSurface 'ci-unattended' -OutputPath (Join-Path $dir 'out4')
        } | Should -Throw
    }

    It 'Executes happy path (exit 0), keeps approval.json read-only, writes batch-claim.json, and emits schema-valid closeout-manifest/v1' {
        $dir = Join-Path $TestDrive 'invoke-happy'
        $outDir = Join-Path $dir 'out'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $q = New-SyntheticQueueBatch -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm'
        $manPath = Join-Path $dir 'batch.json'
        $appPath = Join-Path $dir 'approval.json'
        Write-Utf8NoBomLf -Path $manPath -Content (($q | ConvertTo-Json -Depth 12) + "`n")
        $now = [DateTimeOffset]::Parse('2026-12-30T19:00:00Z')
        $app = New-RunnerApprovalRecord -BatchConfig $q -OperatorObjectId $script:OperatorGuid -GoBatchRef "go batch $($q['batchId']) `$$($q['totalCeilingUsd'].ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture))" -ApprovedUsd ([decimal]$q['totalCeilingUsd']) -ExpiresInHours 8 -NowUtc $now
        Write-Utf8NoBomLf -Path $appPath -Content (($app | ConvertTo-Json -Depth 12) + "`n")
        $appShaBefore = Get-RunnerSha256Hex -Path $appPath

        $lockOps = [System.Collections.Generic.List[string]]::new()
        $h = New-DefaultInvokeHandlers `
            -SandboxLockAcquirer { param($c) $lockOps.Add('acquire'); return @{ acquired = $true } } `
            -SandboxLockReleaser { param($c) $lockOps.Add('release'); return @{ released = $true } }

        $run1 = Invoke-QueueBatchTestRun -OutDir $outDir -InvokeParams ($h + @{
            ManifestFile     = $manPath
            ApprovalFile     = $appPath
            GuardBackend     = 'avdbm'
            ExecutionSurface = 'ci-unattended'
            OutputPath       = $outDir
            NowUtc           = $now
        })

        $run1.ExitCode | Should -Be 0
        $run1.Closeout.summaryOutcome | Should -Be 'all-passed'
        (Get-RunnerSha256Hex -Path $appPath) | Should -Be $appShaBefore
        Test-Path -LiteralPath (Join-Path $outDir 'batch-claim.json') -PathType Leaf | Should -BeTrue
        $lockOps | Should -Be @('acquire', 'release')

        $closeObj = $run1.Closeout
        $closeSchema = Read-RunnerJsonSafe -Path (Join-Path $script:ContractsDir 'closeout-manifest.schema.json')
        (Test-RunnerJsonSchema -Data $closeObj -Schema $closeSchema -RootSchema $closeSchema).Valid | Should -BeTrue
        $closeObj['items'].Count | Should -Be 1
        $closeObj['reaperArmedUntilUtc'] | Should -Be $null
    }

    It 'Handles exit 3 partial-clean with transitive dependsOnGroups and unlinked same-deploymentKey skip' {
        $dir = Join-Path $TestDrive 'invoke-exit3'
        $outDir = Join-Path $dir 'out'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null

        $g1 = [ordered]@{
            groupId = 'G1'; items = @([ordered]@{ number = 101; source = [ordered]@{ repo = 'avd-ops/avd-benchmark'; sha = $script:SampleCommit }; codeHashes = [ordered]@{ sourceRepo = 'avd-ops/avd-benchmark'; sourceSha = $script:SampleCommit; runnerScriptSha256 = $script:SampleShaA; entrypointSha256 = $script:SampleShaB }; estimatedHours = 1.0 })
            deploymentKey = 'key-shared'; region = 'eastus2'; unattended = $true; sequentialMode = 'auto'; pricingSource = 'snapshot'
            dependsOnItems = @(); dependsOnGroups = @(); groupEstimatedHours = 1.0; deadlineHours = 1.5; plannedCeilingHours = 3.58; estimateUsd = 0.5; runnerMaxUsd = 0.15; approvedCeilingUsd = 1.94
        }
        $g2 = [ordered]@{
            groupId = 'G2'; items = @([ordered]@{ number = 102; source = [ordered]@{ repo = 'avd-ops/avd-benchmark'; sha = $script:SampleCommit }; codeHashes = [ordered]@{ sourceRepo = 'avd-ops/avd-benchmark'; sourceSha = $script:SampleCommit; runnerScriptSha256 = $script:SampleShaA; entrypointSha256 = $script:SampleShaB }; estimatedHours = 1.0 })
            deploymentKey = 'key-other'; region = 'eastus2'; unattended = $true; sequentialMode = 'auto'; pricingSource = 'snapshot'
            dependsOnItems = @(101); dependsOnGroups = @('G1'); groupEstimatedHours = 1.0; deadlineHours = 1.5; plannedCeilingHours = 3.58; estimateUsd = 0.5; runnerMaxUsd = 0.15; approvedCeilingUsd = 1.94
        }
        $g3 = [ordered]@{
            groupId = 'G3'; items = @([ordered]@{ number = 103; source = [ordered]@{ repo = 'avd-ops/avd-benchmark'; sha = $script:SampleCommit }; codeHashes = [ordered]@{ sourceRepo = 'avd-ops/avd-benchmark'; sourceSha = $script:SampleCommit; runnerScriptSha256 = $script:SampleShaA; entrypointSha256 = $script:SampleShaB }; estimatedHours = 1.0 })
            deploymentKey = 'key-shared'; region = 'eastus2'; unattended = $true; sequentialMode = 'auto'; pricingSource = 'snapshot'
            dependsOnItems = @(); dependsOnGroups = @(); groupEstimatedHours = 1.0; deadlineHours = 1.5; plannedCeilingHours = 3.58; estimateUsd = 0.5; runnerMaxUsd = 0.15; approvedCeilingUsd = 1.94
        }
        $g4 = [ordered]@{
            groupId = 'G4'; items = @([ordered]@{ number = 104; source = [ordered]@{ repo = 'avd-ops/avd-benchmark'; sha = $script:SampleCommit }; codeHashes = [ordered]@{ sourceRepo = 'avd-ops/avd-benchmark'; sourceSha = $script:SampleCommit; runnerScriptSha256 = $script:SampleShaA; entrypointSha256 = $script:SampleShaB }; estimatedHours = 1.0 })
            deploymentKey = 'key-independent'; region = 'eastus2'; unattended = $true; sequentialMode = 'auto'; pricingSource = 'snapshot'
            dependsOnItems = @(); dependsOnGroups = @(); groupEstimatedHours = 1.0; deadlineHours = 1.5; plannedCeilingHours = 3.58; estimateUsd = 0.5; runnerMaxUsd = 0.15; approvedCeilingUsd = 1.94
        }

        $q = New-SyntheticQueueBatch -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm' -OrderedGroups @($g1, $g2, $g3, $g4)
        $manPath = Join-Path $dir 'batch.json'
        $appPath = Join-Path $dir 'approval.json'
        Write-Utf8NoBomLf -Path $manPath -Content (($q | ConvertTo-Json -Depth 12) + "`n")
        $now = [DateTimeOffset]::Parse('2026-12-30T19:00:00Z')
        $app = New-RunnerApprovalRecord -BatchConfig $q -OperatorObjectId $script:OperatorGuid -GoBatchRef "go batch $($q['batchId']) `$$($q['totalCeilingUsd'].ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture))" -ApprovedUsd ([decimal]$q['totalCeilingUsd']) -ExpiresInHours 20 -NowUtc $now
        Write-Utf8NoBomLf -Path $appPath -Content (($app | ConvertTo-Json -Depth 12) + "`n")

        $h = New-DefaultInvokeHandlers -GroupExecutor {
            param($ctx)
            $gid = $ctx.groupId
            $rgId = "/subscriptions/$($ctx.targetSubscriptionId)/resourceGroups/avd-bm-batch-$($ctx.batchId)-$gid"
            $rc = if ($gid -eq 'G1') { 3 } else { 0 }
            $outc = if ($gid -eq 'G1') { 'failed-clean' } else { 'passed' }
            return [ordered]@{
                exitCode = $rc; outcome = $outc; spendRunId = "run-$($ctx.batchId)-$gid"
                recordRef = "records/detached/$($ctx.batchId)/$gid/summary.json"
                groupActualHours = 0.5; estimatedAccruedUsd = 0.4; teardownVerified = $true
                runClosed = $true; leftoverCount = 0; leftoverResourceIds = @(); resourceGroupId = $rgId
                registeredResourceGroupIds = @($rgId); redactedArtifactSha256 = $null; resultLine = "$gid $outc"
            }
        }

        $run3 = Invoke-QueueBatchTestRun -OutDir $outDir -InvokeParams ($h + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; OutputPath = $outDir; NowUtc = $now
        })
        $run3.ExitCode | Should -Be 3
        $run3.Closeout.summaryOutcome | Should -Be 'partial-clean'
        ($run3.Closeout.items | Where-Object { $_.groupId -eq 'G1' }).outcome | Should -Be 'failed-clean'
        ($run3.Closeout.items | Where-Object { $_.groupId -eq 'G2' }).outcome | Should -Be 'skipped-dependency'
        ($run3.Closeout.items | Where-Object { $_.groupId -eq 'G3' }).outcome | Should -Be 'skipped-dependency'
        ($run3.Closeout.items | Where-Object { $_.groupId -eq 'G4' }).outcome | Should -Be 'passed'
    }

    It 'Aborts cleanly pre-claim (exit 4) when monthlyRemainingUsd is exhausted after prior group execution' {
        $dir = Join-Path $TestDrive 'invoke-exit4-cap'
        $outDir = Join-Path $dir 'out'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null

        $g1 = [ordered]@{
            groupId = 'G1'; items = @([ordered]@{ number = 101; source = [ordered]@{ repo = 'avd-ops/avd-benchmark'; sha = $script:SampleCommit }; codeHashes = [ordered]@{ sourceRepo = 'avd-ops/avd-benchmark'; sourceSha = $script:SampleCommit; runnerScriptSha256 = $script:SampleShaA; entrypointSha256 = $script:SampleShaB }; estimatedHours = 1.0 })
            deploymentKey = 'k-1'; region = 'eastus2'; unattended = $true; sequentialMode = 'auto'; pricingSource = 'snapshot'
            dependsOnItems = @(); dependsOnGroups = @(); groupEstimatedHours = 1.0; deadlineHours = 1.5; plannedCeilingHours = 3.58; estimateUsd = 1.0; runnerMaxUsd = 0.15; approvedCeilingUsd = 6.00
        }
        $g2 = [ordered]@{
            groupId = 'G2'; items = @([ordered]@{ number = 102; source = [ordered]@{ repo = 'avd-ops/avd-benchmark'; sha = $script:SampleCommit }; codeHashes = [ordered]@{ sourceRepo = 'avd-ops/avd-benchmark'; sourceSha = $script:SampleCommit; runnerScriptSha256 = $script:SampleShaA; entrypointSha256 = $script:SampleShaB }; estimatedHours = 1.0 })
            deploymentKey = 'k-2'; region = 'eastus2'; unattended = $true; sequentialMode = 'auto'; pricingSource = 'snapshot'
            dependsOnItems = @(); dependsOnGroups = @(); groupEstimatedHours = 1.0; deadlineHours = 1.5; plannedCeilingHours = 3.58; estimateUsd = 1.0; runnerMaxUsd = 0.15; approvedCeilingUsd = 6.00
        }

        $q = New-SyntheticQueueBatch -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm' -MonthlyCapUsd 20.0 -SettledUsd 8.0 -UnbilledUsd 2.0 -OrderedGroups @($g1, $g2)
        $manPath = Join-Path $dir 'batch.json'
        $appPath = Join-Path $dir 'approval.json'
        Write-Utf8NoBomLf -Path $manPath -Content (($q | ConvertTo-Json -Depth 12) + "`n")
        $now = [DateTimeOffset]::Parse('2026-12-30T19:00:00Z')
        $app = New-RunnerApprovalRecord -BatchConfig $q -OperatorObjectId $script:OperatorGuid -GoBatchRef "go batch $($q['batchId']) `$$($q['totalCeilingUsd'].ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture))" -ApprovedUsd ([decimal]$q['totalCeilingUsd']) -ExpiresInHours 10 -NowUtc $now
        Write-Utf8NoBomLf -Path $appPath -Content (($app | ConvertTo-Json -Depth 12) + "`n")

        # Remaining monthly before G1 = 10.0 (>= 6.0); after G1 ceiling 6.0 deducted -> 4.0 (< 6.0 for G2) -> exit 4
        $h = New-DefaultInvokeHandlers
        $run4 = Invoke-QueueBatchTestRun -OutDir $outDir -InvokeParams ($h + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; OutputPath = $outDir
            SettledMonthToDateUsd = 8.0; UnbilledLast72hUsd = 2.0; NowUtc = $now
        })
        $run4.ExitCode | Should -Be 4
        $run4.Closeout.summaryOutcome | Should -Be 'partial-clean'
        ($run4.Closeout.items | Where-Object { $_.groupId -eq 'G1' }).outcome | Should -Be 'passed'
        ($run4.Closeout.items | Where-Object { $_.groupId -eq 'G2' }).outcome | Should -Be 'skipped-cap'
    }

    It 'Halts dirty (exit 2) on ARG retry + ARM fallback leftovers, auth refresh fail, disarm fail, and missing redactedArtifactSha256 when keep exists' {
        $dir = Join-Path $TestDrive 'invoke-exit2'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $q = New-SyntheticQueueBatch -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm'
        $manPath = Join-Path $dir 'batch.json'
        $appPath = Join-Path $dir 'approval.json'
        Write-Utf8NoBomLf -Path $manPath -Content (($q | ConvertTo-Json -Depth 12) + "`n")
        $now = [DateTimeOffset]::Parse('2026-12-30T19:00:00Z')
        $app = New-RunnerApprovalRecord -BatchConfig $q -OperatorObjectId $script:OperatorGuid -GoBatchRef "go batch $($q['batchId']) `$$($q['totalCeilingUsd'].ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture))" -ApprovedUsd ([decimal]$q['totalCeilingUsd']) -ExpiresInHours 8 -NowUtc $now
        Write-Utf8NoBomLf -Path $appPath -Content (($app | ConvertTo-Json -Depth 12) + "`n")

        # Case A: Bounded ARG retry -> ARM fallback detects leftover RG -> exit 2
        $argCounter = @{ count = 0 }
        $leftoverRg = "/subscriptions/$($script:TargetSubGuid)/resourceGroups/avd-bm-batch-leftover"
        $hLeftover = New-DefaultInvokeHandlers `
            -ResourceGraphChecker ({ param($c) $argCounter.count++; if ($argCounter.count -eq 1) { return @{ inventoryOutcome = 'leftovers'; leftoverResourceIds = @() } }; return @{ leftoverResourceIds = @() } }.GetNewClosure()) `
            -ArmFallbackChecker ({ param($c) return @{ leftoverResourceIds = @($leftoverRg) } }.GetNewClosure())
        $outA = Join-Path $dir 'out-a'
        $resA = Invoke-QueueBatchTestRun -OutDir $outA -InvokeParams ($hLeftover + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; ResourceGraphRetryCount = 2
            ResourceGraphRetryDelaySeconds = 0; OutputPath = $outA; NowUtc = $now
        })
        $argCounter.count | Should -Be 2
        $resA.ExitCode | Should -Be 2
        $resA.Closeout.summaryOutcome | Should -Be 'halted-dirty'
        $resA.Closeout.leftoverResourceIds.Count | Should -BeGreaterThan 0

        # Case B: Auth refresh failure -> exit 2
        $hAuth = New-DefaultInvokeHandlers -AuthRefresher { param($c) return @{ refreshed = $false } }
        $outB = Join-Path $dir 'out-b'
        $resB = Invoke-QueueBatchTestRun -OutDir $outB -InvokeParams ($hAuth + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; OutputPath = $outB; NowUtc = $now
        })
        $resB.ExitCode | Should -Be 2
        $resB.Closeout.summaryOutcome | Should -Be 'halted-dirty'

        # Case C: Reaper disarm failure -> exit 2 and reaperArmedUntilUtc stays non-null
        $hDisarm = New-DefaultInvokeHandlers -ReaperDisarmer { param($c) return @{ disarmed = $false } }
        $outC = Join-Path $dir 'out-c'
        $resC = Invoke-QueueBatchTestRun -OutDir $outC -InvokeParams ($hDisarm + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; OutputPath = $outC; NowUtc = $now
        })
        $resC.ExitCode | Should -Be 2
        $resC.Closeout.reaperArmedUntilUtc | Should -Not -BeNullOrEmpty

        # Case D: Missing redactedArtifactSha256 when item declares keep -> exit 2
        $hMissingSha = New-DefaultInvokeHandlers -GroupExecutor {
            param($ctx)
            $gid = $ctx.groupId
            $rgId = "/subscriptions/$($ctx.targetSubscriptionId)/resourceGroups/avd-bm-batch-$($ctx.batchId)-$gid"
            return [ordered]@{
                exitCode = 0; outcome = 'passed'; spendRunId = "run-$($ctx.batchId)-$gid"
                recordRef = "records/detached/$($ctx.batchId)/$gid/summary.json"
                groupActualHours = 0.5; estimatedAccruedUsd = 0.45; teardownVerified = $true
                runClosed = $true; leftoverCount = 0; leftoverResourceIds = @(); resourceGroupId = $rgId
                registeredResourceGroupIds = @($rgId); redactedArtifactSha256 = $null; resultLine = 'missing keep sha'
            }
        }
        $outD = Join-Path $dir 'out-d'
        $resD = Invoke-QueueBatchTestRun -OutDir $outD -InvokeParams ($hMissingSha + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; OutputPath = $outD; NowUtc = $now
        })
        $resD.ExitCode | Should -Be 2

        # Case E: Dual-backend open run detected inter-group -> exit 2
        $hOpenRun = New-DefaultInvokeHandlers -AvdlzOpenRunsChecker { param($c) return @{ openRunCount = 1 } }
        $outE = Join-Path $dir 'out-e'
        $resE = Invoke-QueueBatchTestRun -OutDir $outE -InvokeParams ($hOpenRun + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; OutputPath = $outE; NowUtc = $now
        })
        $resE.ExitCode | Should -Be 2
        $resE.Closeout.summaryOutcome | Should -Be 'halted-dirty'

        # Case F: Failing GroupExecutor with unsafe spendRunId & recordRef sanitizes closeout-manifest.json and emits zero stdout from SandboxLockReleaser
        $hUnsafeDirty = New-DefaultInvokeHandlers `
            -SandboxLockReleaser { param($c) return @{ released = $true } } `
            -GroupExecutor {
                param($ctx)
                $gid = $ctx.groupId
                $rgId = "/subscriptions/$($ctx.targetSubscriptionId)/resourceGroups/avd-bm-batch-$($ctx.batchId)-$gid"
                return [ordered]@{
                    exitCode = 2; outcome = 'halted-dirty'; spendRunId = 'bad run/id'
                    recordRef = 'https://example.com/a?sig=1'
                    groupActualHours = 0.25; estimatedAccruedUsd = 0.20; teardownVerified = $false
                    runClosed = $false; leftoverCount = 1; leftoverResourceIds = @($rgId); resourceGroupId = $rgId
                    registeredResourceGroupIds = @($rgId); redactedArtifactSha256 = $null; resultLine = 'unsafe fields test'
                }
            }
        $outF = Join-Path $dir 'out-f'
        $fParams = $hUnsafeDirty + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; OutputPath = $outF; NowUtc = $now
        }
        $global:LASTEXITCODE = 0
        $stdOutF = @(& $script:InvokeQueueScript @fParams 2>$null)
        $LASTEXITCODE | Should -Be 2
        $stdOutF.Count | Should -Be 0
        $closeF = Read-RunnerJsonSafe -Path (Join-Path $outF 'closeout-manifest.json')
        $closeF['summaryOutcome'] | Should -Be 'halted-dirty'
        $closeSchema = Read-RunnerJsonSafe -Path (Join-Path $script:ContractsDir 'closeout-manifest.schema.json')
        (Test-RunnerJsonSchema -Data $closeF -Schema $closeSchema -RootSchema $closeSchema).Valid | Should -BeTrue
    }

    It 'Supports -Resume with carried-forward closeout bijection and fails closed on preserve-and-alert, tampered results, or expired claim' {
        $dir = Join-Path $TestDrive 'invoke-resume'
        $outDir = Join-Path $dir 'out'
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null

        $g1 = [ordered]@{
            groupId = 'G1'; items = @([ordered]@{ number = 101; source = [ordered]@{ repo = 'avd-ops/avd-benchmark'; sha = $script:SampleCommit }; codeHashes = [ordered]@{ sourceRepo = 'avd-ops/avd-benchmark'; sourceSha = $script:SampleCommit; runnerScriptSha256 = $script:SampleShaA; entrypointSha256 = $script:SampleShaB }; estimatedHours = 1.0 })
            deploymentKey = 'k-1'; region = 'eastus2'; unattended = $true; sequentialMode = 'auto'; pricingSource = 'snapshot'
            dependsOnItems = @(); dependsOnGroups = @(); groupEstimatedHours = 1.0; deadlineHours = 1.5; plannedCeilingHours = 3.58; estimateUsd = 0.5; runnerMaxUsd = 0.15; approvedCeilingUsd = 1.94
        }
        $g2 = [ordered]@{
            groupId = 'G2'; items = @([ordered]@{ number = 102; source = [ordered]@{ repo = 'avd-ops/avd-benchmark'; sha = $script:SampleCommit }; codeHashes = [ordered]@{ sourceRepo = 'avd-ops/avd-benchmark'; sourceSha = $script:SampleCommit; runnerScriptSha256 = $script:SampleShaA; entrypointSha256 = $script:SampleShaB }; estimatedHours = 1.0 })
            deploymentKey = 'k-2'; region = 'eastus2'; unattended = $true; sequentialMode = 'auto'; pricingSource = 'snapshot'
            dependsOnItems = @(); dependsOnGroups = @(); groupEstimatedHours = 1.0; deadlineHours = 1.5; plannedCeilingHours = 3.58; estimateUsd = 0.5; runnerMaxUsd = 0.15; approvedCeilingUsd = 1.94
        }

        $q = New-SyntheticQueueBatch -ExecutionSurface 'ci-unattended' -GuardBackend 'avdbm' -OrderedGroups @($g1, $g2)
        $manPath = Join-Path $dir 'batch.json'
        $appPath = Join-Path $dir 'approval.json'
        Write-Utf8NoBomLf -Path $manPath -Content (($q | ConvertTo-Json -Depth 12) + "`n")
        $now = [DateTimeOffset]::Parse('2026-12-30T19:00:00Z')
        $app = New-RunnerApprovalRecord -BatchConfig $q -OperatorObjectId $script:OperatorGuid -GoBatchRef "go batch $($q['batchId']) `$$($q['totalCeilingUsd'].ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture))" -ApprovedUsd ([decimal]$q['totalCeilingUsd']) -ExpiresInHours 10 -NowUtc $now
        Write-Utf8NoBomLf -Path $appPath -Content (($app | ConvertTo-Json -Depth 12) + "`n")

        $claim = New-RunnerQueueBatchClaim -Approval $app -QueueBatchConfig $q -LaunchGraceHours 2.0 -NowUtc $now
        $claimPath = Join-Path $outDir 'batch-claim.json'
        Write-Utf8NoBomLf -Path $claimPath -Content (($claim | ConvertTo-Json -Depth 12) + "`n")

        $g1Result = [ordered]@{
            schema           = 'avd-queue-group-result/v1'
            batchId          = $q['batchId']
            batchHash        = $q['batchHash']
            claimNonce       = $claim['nonce']
            groupId          = 'G1'
            groupOutcome     = 'passed'
            exitCode         = 0
            teardownVerified = $true
            spendRunId       = "run-$($q['batchId'])-G1"
            recordRef        = "records/detached/$($q['batchId'])/G1/summary.json"
            items            = @(
                [ordered]@{
                    number                 = 101
                    groupId                = 'G1'
                    outcome                = 'passed'
                    exitCode               = 0
                    spendRunId             = "run-$($q['batchId'])-G1"
                    recordRef              = "records/detached/$($q['batchId'])/G1/summary.json"
                    groupActualHours       = 0.5
                    estimatedAccruedUsd    = 0.45
                    approvedCeilingUsd     = 1.94
                    teardownVerified       = $true
                    redactedArtifactSha256 = $null
                    resultLine             = 'G1 passed prior to resume'
                }
            )
        }
        $g1Path = Join-Path $outDir 'results-G1.json'
        Write-Utf8NoBomLf -Path $g1Path -Content (($g1Result | ConvertTo-Json -Depth 12) + "`n")

        # 1. Reaper preserve-and-alert blocks -Resume with exit 2
        $hAlert = New-DefaultInvokeHandlers -ReaperStateReader { param($c) return @{ outcome = 'preserve-and-alert'; active = $false } }
        $resAlert = Invoke-QueueBatchTestRun -OutDir $outDir -InvokeParams ($hAlert + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; Resume = $true; BatchClaimFile = $claimPath
            OutputPath = $outDir; NowUtc = $now.AddHours(1)
        })
        $resAlert.ExitCode | Should -Be 2

        # 2. Expired claim on -Resume exits 4
        $hClean = New-DefaultInvokeHandlers
        $resExp = Invoke-QueueBatchTestRun -OutDir $outDir -InvokeParams ($hClean + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; Resume = $true; BatchClaimFile = $claimPath
            OutputPath = $outDir; NowUtc = $now.AddHours(11)
        })
        $resExp.ExitCode | Should -Be 4

        # 3. Clean -Resume executes only G2 and carries forward G1 in closeout-manifest.json
        $executed = [System.Collections.Generic.List[string]]::new()
        $hResume = New-DefaultInvokeHandlers -GroupExecutor ({
            param($ctx)
            $executed.Add($ctx.groupId)
            $gid = $ctx.groupId
            $rgId = "/subscriptions/$($ctx.targetSubscriptionId)/resourceGroups/avd-bm-batch-$($ctx.batchId)-$gid"
            return [ordered]@{
                exitCode = 0; outcome = 'passed'; spendRunId = "run-$($ctx.batchId)-$gid"
                recordRef = "records/detached/$($ctx.batchId)/$gid/summary.json"
                groupActualHours = 0.5; estimatedAccruedUsd = 0.45; teardownVerified = $true
                runClosed = $true; leftoverCount = 0; leftoverResourceIds = @(); resourceGroupId = $rgId
                registeredResourceGroupIds = @($rgId); redactedArtifactSha256 = $null; resultLine = "$gid passed after resume"
            }
        }.GetNewClosure())
        $resOk = Invoke-QueueBatchTestRun -OutDir $outDir -InvokeParams ($hResume + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; Resume = $true; BatchClaimFile = $claimPath
            OutputPath = $outDir; NowUtc = $now.AddHours(1)
        })
        $resOk.ExitCode | Should -Be 0
        $executed | Should -Be @('G2')
        $resOk.Closeout.items.Count | Should -Be 2

        # 4. Tampered results-G1.json blocks -Resume with exit 2
        $g1Tampered = Copy-TestJsonObj -Obj $g1Result
        $g1Tampered['batchHash'] = 'f' * 64
        Write-Utf8NoBomLf -Path $g1Path -Content (($g1Tampered | ConvertTo-Json -Depth 12) + "`n")
        $resTamper = Invoke-QueueBatchTestRun -OutDir $outDir -InvokeParams ($hClean + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; Resume = $true; BatchClaimFile = $claimPath
            OutputPath = $outDir; NowUtc = $now.AddHours(1)
        })
        $resTamper.ExitCode | Should -Be 2

        # 5. Item-level checkpoint tampering (groupOutcome=passed & teardownVerified=true, but item claims outcome=passed with teardownVerified=false or empty spendRunId) -> exit 2
        $g1ItemBadTd = Copy-TestJsonObj -Obj $g1Result
        $g1ItemBadTd['items'][0]['teardownVerified'] = $false
        Write-Utf8NoBomLf -Path $g1Path -Content (($g1ItemBadTd | ConvertTo-Json -Depth 12) + "`n")
        $resItemTd = Invoke-QueueBatchTestRun -OutDir $outDir -InvokeParams ($hClean + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; Resume = $true; BatchClaimFile = $claimPath
            OutputPath = $outDir; NowUtc = $now.AddHours(1)
        })
        $resItemTd.ExitCode | Should -Be 2
        $resItemTd.Closeout.summaryOutcome | Should -Be 'halted-dirty'

        $g1ItemEmptyRun = Copy-TestJsonObj -Obj $g1Result
        $g1ItemEmptyRun['items'][0]['spendRunId'] = ''
        Write-Utf8NoBomLf -Path $g1Path -Content (($g1ItemEmptyRun | ConvertTo-Json -Depth 12) + "`n")
        $resItemRun = Invoke-QueueBatchTestRun -OutDir $outDir -InvokeParams ($hClean + @{
            ManifestFile = $manPath; ApprovalFile = $appPath; GuardBackend = 'avdbm'
            ExecutionSurface = 'ci-unattended'; Resume = $true; BatchClaimFile = $claimPath
            OutputPath = $outDir; NowUtc = $now.AddHours(1)
        })
        $resItemRun.ExitCode | Should -Be 2
        $resItemRun.Closeout.summaryOutcome | Should -Be 'halted-dirty'
    }
}
