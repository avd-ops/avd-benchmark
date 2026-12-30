#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:RunnerDir = Join-Path $script:RepoRoot 'scripts' 'runner'
    $script:RunnerModulePath = Join-Path $script:RunnerDir 'AvdBenchmarkRunner.psm1'
    $script:ContractsDir = Join-Path $script:RepoRoot 'contracts'
    $script:AutomationDir = Join-Path $script:RunnerDir 'automation'
    $script:SelfTestPath = $PSCommandPath

    if (Test-Path -LiteralPath $script:RunnerModulePath) {
        Import-Module $script:RunnerModulePath -Force
    }

    function script:Get-PortableBicepPath {
        $cmd = Get-Command bicep -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
        if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
            $winBin = Join-Path $env:USERPROFILE '.azure' 'bin' 'bicep.exe'
            if (Test-Path -LiteralPath $winBin -PathType Leaf) { return $winBin }
        }
        if (-not [string]::IsNullOrWhiteSpace($HOME)) {
            $unixBin = Join-Path $HOME '.azure' 'bin' 'bicep'
            if (Test-Path -LiteralPath $unixBin -PathType Leaf) { return $unixBin }
        }
        return $null
    }

    function script:Get-PortableBashPath {
        if ($IsWindows) {
            $gitBash = 'C:\Program Files\Git\bin\bash.exe'
            if (Test-Path -LiteralPath $gitBash -PathType Leaf) { return $gitBash }
        }
        $cmd = Get-Command bash -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
        return $null
    }

    function script:Write-Utf8NoBomFile {
        param(
            [Parameter(Mandatory)][string]$Path,
            [Parameter(Mandatory)][string]$Content
        )
        $parent = Split-Path -Parent $Path
        if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $enc = [System.Text.UTF8Encoding]::new($false)
        [System.IO.File]::WriteAllText($Path, $Content, $enc)
    }

    function script:Invoke-RunnerPwsh {
        param(
            [Parameter(Mandatory)][string]$ScriptBody,
            [hashtable]$EnvVars = @{}
        )
        $fullBody = $ScriptBody + "`nif (`$null -ne `$LASTEXITCODE) { exit `$LASTEXITCODE }"
        $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($fullBody))
        $prev = @{}
        foreach ($k in $EnvVars.Keys) {
            $prev[$k] = [Environment]::GetEnvironmentVariable($k)
            [Environment]::SetEnvironmentVariable($k, [string]$EnvVars[$k])
        }
        try {
            $out = & pwsh -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1
            $rc = $LASTEXITCODE
            return [pscustomobject]@{
                ExitCode = $rc
                Output   = (@($out) | ForEach-Object { "$_" }) -join "`n"
            }
        } finally {
            foreach ($k in $EnvVars.Keys) {
                [Environment]::SetEnvironmentVariable($k, $prev[$k])
            }
        }
    }

    function script:New-SyntheticBatchSpec {
        param(
            [string]$BatchId = 'b20261226-1800-wave1',
            [string]$ExecutionMode = 'detached-aci',
            [string]$GuardTopology = 'two-sub',
            [bool]$AllowSingleSubSubscriptionScope = $false,
            [string]$CloudProfile = 'commercial',
            [string]$Region = 'eastus2',
            [string]$GuardSubscriptionId = '11111111-1111-1111-1111-111111111111',
            [string]$TargetSubscriptionId = '22222222-2222-2222-2222-222222222222',
            [string]$ExecutionClass = 'unattended',
            [double]$EstimatedHours = 2.0,
            [int]$TrialsPerArm = 7,
            [bool]$RequiresSidecar = $false,
            [string]$ProbeType = 'standard',
            [hashtable]$AirGapProfile = $null,
            [hashtable]$LifecycleChain = $null,
            [hashtable]$HandoffRef = $null,
            [string[]]$AllowedRepoOwners = @('avd-ops')
        )

        $runnerScript = Join-Path $script:RunnerDir 'Invoke-AvdBenchmarkBatch.ps1'
        $entrypoint = Join-Path $script:RunnerDir 'entrypoint.sh'
        $runnerSha = if (Test-Path -LiteralPath $runnerScript) { Get-RunnerSha256Hex -Path $runnerScript } else { 'a' * 64 }
        $entrySha = if (Test-Path -LiteralPath $entrypoint) { Get-RunnerSha256Hex -Path $entrypoint } else { 'b' * 64 }

        $group = [ordered]@{
            groupId        = 'g1-density'
            executionClass = $ExecutionClass
            region         = $Region
            estimatedHours = $EstimatedHours
            codeHashes     = [ordered]@{
                sourceRepo         = 'avd-ops/avd-benchmark'
                sourceSha          = 'c' * 40
                runnerScriptSha256 = $runnerSha
                entrypointSha256   = $entrySha
            }
            trialParams    = [ordered]@{
                experimentMode  = 'FixedDensityAB'
                trialsPerArm    = $TrialsPerArm
                driverVmSku     = 'Standard_D4s_v5'
                driverCount     = 2
                requiresSidecar = $RequiresSidecar
            }
            steps          = @(
                [ordered]@{
                    stepId     = 'run-batch'
                    scriptPath = 'scripts/runner/Invoke-AvdBenchmarkBatch.ps1'
                    sha256     = $runnerSha
                }
            )
        }
        if ($ProbeType -ne 'standard') {
            $group['probeType'] = $ProbeType
        }

        $batch = [ordered]@{
            schema                         = 'benchmark-batch/v1'
            batchId                        = $BatchId
            executionMode                  = $ExecutionMode
            guardTopology                  = $GuardTopology
            allowSingleSubSubscriptionScope = $AllowSingleSubSubscriptionScope
            cloudProfile                   = $CloudProfile
            maxDriverVms                   = 4
            runnerCommit                   = 'd' * 40
            guardSubscriptionId            = $GuardSubscriptionId
            targetSubscriptionId           = $TargetSubscriptionId
            allowedRepoOwners              = $AllowedRepoOwners
            groups                         = @($group)
        }
        if ($ExecutionMode -eq 'detached-aci') {
            $batch['containerImageDigest'] = 'mcr.microsoft.com/azure-cloudshell@sha256:' + ('e' * 64)
        }
        if ($null -ne $AirGapProfile) {
            $batch['airGapProfile'] = $AirGapProfile
        }
        if ($null -ne $LifecycleChain) {
            $batch['lifecycleChain'] = $LifecycleChain
        }
        if ($null -ne $HandoffRef) {
            $batch['handoffRef'] = $HandoffRef
        }

        $meters = @('vm:Standard_D4s_v5', 'disk:P10_LRS', 'natGateway:Standard', 'natGateway:DataProcessed', 'privateEndpoint:Standard', 'privateEndpoint:DataProcessed', 'privateDnsZone:Zone', 'privateDns:Queries', 'storage:StandardLrsGbMonth', 'storage:BlobWriteOps10k', 'logAnalytics:PerGB2018')
        if ($RequiresSidecar) {
            $meters += @('vm:Standard_B2s', 'disk:E10_LRS')
        }
        if ($ExecutionMode -eq 'detached-aci') {
            $meters += @('aci:vCpuHour', 'aci:MemoryGiBHour', 'acr:StandardDaily', 'acr:DataTransferGb', 'automation:JobMinuteOverage')
        }
        $overrides = $null
        if ($CloudProfile -in @('ussec', 'usnat')) {
            $overrides = @{
                'vm:Standard_D4s_v5'            = 0.192
                'disk:P10_LRS'                  = 19.71
                'vm:Standard_B2s'               = 0.0416
                'disk:E10_LRS'                  = 9.60
                'aci:vCpuHour'                  = 0.0405
                'aci:MemoryGiBHour'             = 0.0044
                'natGateway:Standard'           = 0.045
                'natGateway:DataProcessed'      = 0.045
                'privateEndpoint:Standard'      = 0.01
                'privateEndpoint:DataProcessed' = 0.01
                'privateDnsZone:Zone'           = 0.50
                'privateDns:Queries'            = 0.40
                'acr:StandardDaily'             = 0.667
                'acr:DataTransferGb'            = 0.08
                'automation:JobMinuteOverage'   = 0.002
                'storage:StandardLrsGbMonth'    = 0.018
                'storage:BlobWriteOps10k'       = 0.05
                'logAnalytics:PerGB2018'        = 2.76
            }
        }
        $priceData = Get-RunnerPrices -CloudProfile $CloudProfile -Region $Region -RequiredMeters $meters -OperatorOverrides $overrides
        $estimate = Get-RunnerBatchCostEstimate -BatchConfig $batch -PriceData $priceData
        $batch['writtenCostEstimate'] = $estimate
        if ($ExecutionMode -eq 'detached-aci' -and -not $batch['groups'][0].Contains('runnerMaxUsd')) {
            $batch['groups'][0]['runnerMaxUsd'] = [decimal]$estimate['detachedRunnerUsd']
        }
        $digests = Get-RunnerBatchDigests -BatchObject $batch
        $batch['batchEstimateDigest'] = $digests.BatchEstimateDigest
        $batch['batchHash'] = $digests.BatchHash
        return $batch
    }

    function script:New-ValidAirGapProfile {
        return [ordered]@{
            armEndpoint   = 'https://management.contoso-airgap.local'
            storageSuffix = 'core.contoso-airgap.local'
            keyVaultSuffix = 'vault.contoso-airgap.local'
            mcrMirror     = 'acr.contoso-airgap.local'
            authAuthority = 'https://login.contoso-airgap.local'
            graphEndpoint = 'https://graph.contoso-airgap.local'
        }
    }

    function script:New-CleanGateInputs {
        param(
            [Parameter(Mandatory)][string]$RootDir,
            [Parameter(Mandatory)][System.Collections.IDictionary]$Batch,
            [string]$OperatorObjectId = '33333333-3333-3333-3333-333333333333',
            [datetimeoffset]$NowUtc = [datetimeoffset]::Parse('2026-12-26T18:10:00Z')
        )
        New-Item -ItemType Directory -Path $RootDir -Force | Out-Null
        $batchPath = Join-Path $RootDir 'batch.json'
        $approvalPath = Join-Path $RootDir 'approval.json'
        $attendedDir = Join-Path $RootDir 'records-attended'
        $holdDir = Join-Path $RootDir 'holds'
        New-Item -ItemType Directory -Path $attendedDir -Force | Out-Null
        New-Item -ItemType Directory -Path $holdDir -Force | Out-Null

        $totalUsd = [Math]::Round([decimal]$Batch['writtenCostEstimate']['totalCeilingUsd'], 2)
        $goRef = "go batch $($Batch['batchId']) `$$([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:0.00}', $totalUsd))"
        $approval = New-RunnerApprovalRecord -BatchConfig $Batch -OperatorObjectId $OperatorObjectId -GoBatchRef $goRef -ApprovedUsd $totalUsd -NowUtc $NowUtc

        Write-Utf8NoBomFile -Path $batchPath -Content ($Batch | ConvertTo-Json -Depth 16)
        Write-Utf8NoBomFile -Path $approvalPath -Content ($approval | ConvertTo-Json -Depth 8)

        $grp = $Batch['groups'][0]
        $attendedRec = [ordered]@{
            schema         = 'avd-attended-record/v1'
            batchId        = $Batch['batchId']
            groupId        = $grp['groupId']
            executionMode  = 'local'
            outcome        = 'passed'
            exitCode       = 0
            completedAtUtc = $NowUtc.AddMinutes(-5).ToString('o')
            sourceSha      = $grp['codeHashes']['sourceSha']
            codeHashes     = $grp['codeHashes']
            probeType      = 'standard'
            probePassed    = $true
        }
        $attendedPath = Join-Path $attendedDir 'canary-pass.json'
        Write-Utf8NoBomFile -Path $attendedPath -Content ($attendedRec | ConvertTo-Json -Depth 8)

        $ciPath = Join-Path $RootDir 'ci-checks.json'
        Write-Utf8NoBomFile -Path $ciPath -Content (@(
            @{ name = 'hygiene'; status = 'completed'; conclusion = 'success' },
            @{ name = 'pester'; status = 'completed'; conclusion = 'success' },
            @{ name = 'bicep'; status = 'completed'; conclusion = 'skipped' }
        ) | ConvertTo-Json -Depth 4)

        $whatIfPath = Join-Path $RootDir 'whatif.json'
        Write-Utf8NoBomFile -Path $whatIfPath -Content (@{
            status        = 'Succeeded'
            resourceTypes = @('Microsoft.Compute/virtualMachines', 'Microsoft.Network/networkInterfaces')
        } | ConvertTo-Json -Depth 4)

        $rbacPath = Join-Path $RootDir 'rbac-state.json'
        Write-Utf8NoBomFile -Path $rbacPath -Content (@{
            allowSharedKeyAccess         = $false
            lockedWormEnabled            = $false
            recordsAttendedRunnerDenied  = $true
            recordsDetachedDeleteDenied  = $true
            hostPoolManagement           = 'standard'
            sutRunCommandRoleAssigned    = $false
            runnerGuardSubRolesCount     = 0
            enableChainedSubscriptionScope = $false
            guardResourceGroupLocked     = $true
            unlockedRetentionEnabled     = $true
            policyDenyGuardAutomation    = $true
            policyDenyGuardStorage       = $true
            policyDenyGuardRbac          = $true
            approvedAssigneePrincipalIds = @('44444444-4444-4444-4444-444444444444')
            roleAssignmentSpec           = @{
                roleDefinitionId  = 'b24988ac-6180-42a0-ab88-20f7382dd24c'
                principalType     = 'ServicePrincipal'
                principalId       = '44444444-4444-4444-4444-444444444444'
                principalName     = 'id-avdbm-batch-01'
                runnerPrincipalId = '55555555-5555-5555-5555-555555555555'
                scope             = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/avd-bm-batch-01'
                actions           = @('Microsoft.Authorization/roleAssignments/write')
                conditionVersion  = '2.0'
                condition         = "(!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'}) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {b24988ac-6180-42a0-ab88-20f7382dd24c} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'ServicePrincipal' AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {44444444-4444-4444-4444-444444444444})) AND (!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'}) OR (@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {b24988ac-6180-42a0-ab88-20f7382dd24c} AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'ServicePrincipal' AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {44444444-4444-4444-4444-444444444444}))"
            }
        } | ConvertTo-Json -Depth 8)

        $quotaPath = Join-Path $RootDir 'quota-state.json'
        Write-Utf8NoBomFile -Path $quotaPath -Content (@{
            healthClean                  = $true
            entraAuClean                 = $true
            avdBmTestResidueCount        = 0
            openRunsCount                = 0
            settlementLagHours           = 72
            settledSpendUsd              = 50.00
            unsettledLagEstimateUsd      = 25.00
            monthlyCapUsd                = 500.00
            activeRunsThisMonth          = 0
            monthlyRunCap                = 10
            skuAvailableInZone           = $true
            skuRestricted                = $false
            vcpuQuotaOk                  = $true
            aciQuotaOk                   = $true
            diskQuotaOk                  = $true
            nicQuotaOk                   = $true
            publicIpQuotaOk              = $true
            managedHsmSoftDeleteQuotaOk  = $true
        } | ConvertTo-Json -Depth 6)

        return [pscustomobject]@{
            BatchPath    = $batchPath
            ApprovalPath = $approvalPath
            AttendedDir  = $attendedDir
            HoldDir      = $holdDir
            CiPath       = $ciPath
            WhatIfPath   = $whatIfPath
            RbacPath     = $rbacPath
            QuotaPath    = $quotaPath
        }
    }
}

Describe '1. Safe JSON Parser (Read-RunnerJsonSafe)' {
    It 'Reads valid UTF-8 JSON without BOM from path and raw text' {
        $p = Join-Path $TestDrive 'safe-ok.json'
        Write-Utf8NoBomFile -Path $p -Content '{"alpha":1,"nested":{"beta":"ok"}}'
        $obj = Read-RunnerJsonSafe -Path $p
        $obj['alpha'] | Should -Be 1
        $obj['nested']['beta'] | Should -Be 'ok'

        $rawObj = Read-RunnerJsonSafe -RawText '{"x":true}'
        $rawObj['x'] | Should -BeTrue
    }

    It 'Rejects files exceeding 512 KiB (-MaxBytes)' {
        $p = Join-Path $TestDrive 'too-big.json'
        $bigVal = 'a' * 524300
        Write-Utf8NoBomFile -Path $p -Content "{`"data`":`"$bigVal`"}"
        { Read-RunnerJsonSafe -Path $p } | Should -Throw
    }

    It 'Rejects UTF-8 BOM by default and accepts it only with -AllowBom' {
        $p = Join-Path $TestDrive 'bom.json'
        $encBom = [System.Text.UTF8Encoding]::new($true)
        [System.IO.File]::WriteAllText($p, '{"ok":1}', $encBom)
        { Read-RunnerJsonSafe -Path $p } | Should -Throw
        $parsed = Read-RunnerJsonSafe -Path $p -AllowBom
        $parsed['ok'] | Should -Be 1
    }

    It 'Rejects comments, trailing commas, and MaxDepth > 12' {
        { Read-RunnerJsonSafe -RawText "// comment`n{`"a`":1}" } | Should -Throw
        { Read-RunnerJsonSafe -RawText '{"a":1,}' } | Should -Throw

        $deep = ('{"x":' * 13) + '1' + ('}' * 13)
        { Read-RunnerJsonSafe -RawText $deep } | Should -Throw
    }

    It 'Rejects case-insensitive duplicate keys, non-ASCII keys, and control chars in keys' {
        { Read-RunnerJsonSafe -RawText '{"Item":1,"item":2}' } | Should -Throw
        { Read-RunnerJsonSafe -RawText "{`"k$([char]0x00E9)y`":1}" } | Should -Throw
        { Read-RunnerJsonSafe -RawText "{`"bad\u001bkey`":1}" } | Should -Throw
    }

    It 'Rejects reserved prototype/PowerShell key "<Key>"' -ForEach @(
        @{ Key = '__proto__' }
        @{ Key = 'constructor' }
        @{ Key = 'prototype' }
        @{ Key = 'psobject' }
        @{ Key = 'psbase' }
        @{ Key = 'psadapted' }
        @{ Key = 'psextended' }
        @{ Key = 'pstypenames' }
    ) {
        { Read-RunnerJsonSafe -RawText "{`"$Key`":1}" } | Should -Throw
    }

    It 'Rejects reparse points (junction/symlink) in path chain' {
        $realDir = Join-Path $TestDrive 'reparse-real'
        $linkDir = Join-Path $TestDrive 'reparse-link'
        New-Item -ItemType Directory -Path $realDir -Force | Out-Null
        $realFile = Join-Path $realDir 'data.json'
        Write-Utf8NoBomFile -Path $realFile -Content '{"a":1}'

        $kind = if ($IsWindows) { 'Junction' } else { 'SymbolicLink' }
        New-Item -ItemType $kind -Path $linkDir -Target $realDir | Out-Null
        $linkedFile = Join-Path $linkDir 'data.json'
        { Read-RunnerJsonSafe -Path $linkedFile } | Should -Throw
    }
}

Describe '2. Draft 2020-12 Schema Validator (Test-RunnerJsonSchema)' {
    BeforeAll {
        $script:BatchSchema = Read-RunnerJsonSafe -Path (Join-Path $script:ContractsDir 'benchmark-batch.schema.json')
        $script:ApprovalSchema = Read-RunnerJsonSafe -Path (Join-Path $script:ContractsDir 'approval.schema.json')
    }

    It 'Validates benchmark-batch/v1 positive vectors (detached-aci, local, ussec with airGapProfile)' {
        $b1 = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $r1 = Test-RunnerJsonSchema -Data $b1 -Schema $script:BatchSchema
        $r1.Valid | Should -BeTrue -Because ($r1.Errors -join '; ')

        $b2 = New-SyntheticBatchSpec -ExecutionMode 'local'
        $r2 = Test-RunnerJsonSchema -Data $b2 -Schema $script:BatchSchema
        $r2.Valid | Should -BeTrue -Because ($r2.Errors -join '; ')

        $b3 = New-SyntheticBatchSpec -ExecutionMode 'local' -CloudProfile 'ussec' -Region 'ussecwest' -AirGapProfile (New-ValidAirGapProfile)
        $r3 = Test-RunnerJsonSchema -Data $b3 -Schema $script:BatchSchema
        $r3.Valid | Should -BeTrue -Because ($r3.Errors -join '; ')
    }

    It 'Enforces additionalProperties: false, required fields, if/then conditionals, and \A...\z regex anchoring' {
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $b['unexpectedRootProp'] = 'nope'
        (Test-RunnerJsonSchema -Data $b -Schema $script:BatchSchema).Valid | Should -BeFalse

        $noDigest = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $noDigest.Remove('containerImageDigest')
        (Test-RunnerJsonSchema -Data $noDigest -Schema $script:BatchSchema).Valid | Should -BeFalse

        $ussecNoAirGap = New-SyntheticBatchSpec -ExecutionMode 'local' -CloudProfile 'ussec' -Region 'ussecwest'
        (Test-RunnerJsonSchema -Data $ussecNoAirGap -Schema $script:BatchSchema).Valid | Should -BeFalse

        $trailingNewline = New-SyntheticBatchSpec -ExecutionMode 'local'
        $trailingNewline['runnerCommit'] = ('a' * 40) + "`n"
        (Test-RunnerJsonSchema -Data $trailingNewline -Schema $script:BatchSchema).Valid | Should -BeFalse
    }

    It 'Fails closed on unsupported Draft 2020-12 keywords at schema load time and supports -ThrowOnError' {
        $badSchema = [ordered]@{
            type                 = 'object'
            additionalProperties = $false
            patternProperties    = @{ '^x-' = @{ type = 'string' } }
        }
        { Test-RunnerJsonSchema -Data @{ 'x-a' = 'v' } -Schema $badSchema } | Should -Throw

        $badApproval = [ordered]@{ schema = 'avd-benchmark-approval/v1' }
        { Test-RunnerJsonSchema -Data $badApproval -Schema $script:ApprovalSchema -ThrowOnError } | Should -Throw
    }
}

Describe '3. Canonical Digest Split (ConvertTo-RunnerCanonicalJson & Get-RunnerBatchDigests)' {
    It 'Separates batchHash, batchEstimateDigest, and sutEstimateDigest and ignores derived/volatile fields' {
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $sutCfg = [ordered]@{ schema = 'deploy-config/v1'; region = 'eastus2'; sku = 'Standard_D4s_v5' }
        $sutEst = [ordered]@{
            schema         = 'written-cost-estimate/v2'
            totalCeilingUsd = 42.50
            pricedAtUtc    = '2026-12-26T17:00:00Z'
            estimateDigest = 'f' * 64
            goBatchRef     = 'go batch lab $42.50'
        }

        $d1 = Get-RunnerBatchDigests -BatchObject $b -SutConfigObject $sutCfg -SutWrittenCostEstimate $sutEst
        $d1.BatchHash | Should -Match '^[0-9a-f]{64}$'
        $d1.BatchEstimateDigest | Should -Match '^[0-9a-f]{64}$'
        $d1.SutEstimateDigest | Should -Match '^[0-9a-f]{64}$'
        $d1.BatchHash | Should -Not -Be $d1.BatchEstimateDigest
        $d1.BatchEstimateDigest | Should -Not -Be $d1.SutEstimateDigest

        $bMutated = Read-RunnerJsonSafe -RawText ($b | ConvertTo-Json -Depth 16)
        $bMutated['batchHash'] = '0' * 64
        $bMutated['batchEstimateDigest'] = '1' * 64
        $bMutated['approval'] = @{ nonce = 'ignored' }
        $bMutated['writtenCostEstimate']['pricedAtUtc'] = '2026-12-27T00:00:00Z'
        $sutEst['pricedAtUtc'] = '2026-12-27T00:00:00Z'
        $sutEst['estimateDigest'] = '0' * 64

        $d2 = Get-RunnerBatchDigests -BatchObject $bMutated -SutConfigObject $sutCfg -SutWrittenCostEstimate $sutEst
        $d2.BatchHash | Should -Be $d1.BatchHash
        $d2.BatchEstimateDigest | Should -Be $d1.BatchEstimateDigest
        $d2.SutEstimateDigest | Should -Be $d1.SutEstimateDigest

        $bMutated['groups'][0]['steps'][0]['stepId'] = 'changed-step'
        $d3 = Get-RunnerBatchDigests -BatchObject $bMutated
        $d3.BatchHash | Should -Not -Be $d1.BatchHash
        $d3.BatchEstimateDigest | Should -Be $d1.BatchEstimateDigest
    }

    It 'Isolates lifecycleChain.sutEstimateDigest and writtenCostEstimate.sutEstimateDigest from batchEstimateDigest' {
        $chain = [ordered]@{
            deployConfigDigest = '1' * 64
            sutEstimateDigest  = '2' * 64
            avdOpsCommit       = '3' * 40
            labRunId           = 'lab-run-iso'
            optInLabRgTeardown = $true
        }
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci' -LifecycleChain $chain
        $b['writtenCostEstimate']['sutEstimateDigest'] = '4' * 64
        $dBase = Get-RunnerBatchDigests -BatchObject $b

        $bMutChain = Read-RunnerJsonSafe -RawText ($b | ConvertTo-Json -Depth 16)
        $bMutChain['lifecycleChain']['sutEstimateDigest'] = '9' * 64
        $dMutChain = Get-RunnerBatchDigests -BatchObject $bMutChain
        $dMutChain.BatchHash | Should -Not -Be $dBase.BatchHash
        $dMutChain.BatchEstimateDigest | Should -Be $dBase.BatchEstimateDigest

        $bMutEst = Read-RunnerJsonSafe -RawText ($b | ConvertTo-Json -Depth 16)
        $bMutEst['writtenCostEstimate']['sutEstimateDigest'] = '8' * 64
        $dMutEst = Get-RunnerBatchDigests -BatchObject $bMutEst
        $dMutEst.BatchHash | Should -Not -Be $dBase.BatchHash
        $dMutEst.BatchEstimateDigest | Should -Be $dBase.BatchEstimateDigest
    }

    It 'Normalizes key ordering, numbers, and ECMA-262 escapes in ConvertTo-RunnerCanonicalJson' {
        $obj = [ordered]@{
            z = 'a+b<c>d&e''f'
            a = [ordered]@{ n1 = [decimal]12.50; n2 = [decimal]10.00; n3 = -0.0 }
            m = "`b`f`n`r`t`"\"
        }
        $canon = ConvertTo-RunnerCanonicalJson -InputObject $obj
        $canon | Should -Be '{"a":{"n1":12.5,"n2":10,"n3":0},"m":"\b\f\n\r\t\"\\","z":"a+b<c>d&e''f"}'
        { ConvertTo-RunnerCanonicalJson -InputObject @{ bad = [double]::NaN } } | Should -Throw
        { ConvertTo-RunnerCanonicalJson -InputObject @{ bad = [double]::PositiveInfinity } } | Should -Throw
    }
}

Describe '4. Single-Use Approval Creation & Replay Rejection' {
    It 'Creates schema-valid approval.json and rejects replay, expiry, bare go, insufficient USD, and digest mismatch' {
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $opId = '33333333-3333-3333-3333-333333333333'
        $now = [datetimeoffset]::Parse('2026-12-26T18:00:00Z')
        $usd = [Math]::Round([decimal]$b['writtenCostEstimate']['totalCeilingUsd'], 2)
        $goRef = "go batch $($b['batchId']) `$$([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:0.00}', $usd))"

        $app = New-RunnerApprovalRecord -BatchConfig $b -OperatorObjectId $opId -GoBatchRef $goRef -ApprovedUsd $usd -ExpiresInHours 24 -NowUtc $now
        (Test-RunnerApprovalRecord -Approval $app -BatchConfig $b -NowUtc $now.AddHours(1)) | Should -Not -BeNullOrEmpty

        { New-RunnerApprovalRecord -BatchConfig $b -OperatorObjectId $opId -GoBatchRef 'go' -ApprovedUsd $usd -NowUtc $now } | Should -Throw
        { New-RunnerApprovalRecord -BatchConfig $b -OperatorObjectId $opId -GoBatchRef $goRef -ApprovedUsd ([Math]::Max(0.01, [double]$usd - 1.0)) -NowUtc $now } | Should -Throw

        { Test-RunnerApprovalRecord -Approval $app -BatchConfig $b -ConsumedNonces @($app['nonce']) -NowUtc $now.AddMinutes(5) } | Should -Throw
        { Test-RunnerApprovalRecord -Approval $app -BatchConfig $b -NowUtc $now.AddHours(25) } | Should -Throw

        $consumed = Read-RunnerJsonSafe -RawText ($app | ConvertTo-Json -Depth 8)
        $consumed['consumedAtUtc'] = $now.AddMinutes(2).ToString('o')
        { Test-RunnerApprovalRecord -Approval $consumed -BatchConfig $b -NowUtc $now.AddMinutes(5) } | Should -Throw

        $tamperedBatch = Read-RunnerJsonSafe -RawText ($b | ConvertTo-Json -Depth 16)
        $tamperedBatch['batchHash'] = '0' * 64
        { Test-RunnerApprovalRecord -Approval $app -BatchConfig $tamperedBatch -NowUtc $now.AddMinutes(5) } | Should -Throw

        $tamperedPayload = Read-RunnerJsonSafe -RawText ($b | ConvertTo-Json -Depth 16)
        $tamperedPayload['groups'][0]['steps'][0]['stepId'] = 'tampered-step'
        { Test-RunnerApprovalRecord -Approval $app -BatchConfig $tamperedPayload -NowUtc $now.AddMinutes(5) } | Should -Throw
    }

    It 'Approve-AvdBenchmarkBatch.ps1 CLI writes approval.json and rejects bare go' {
        $work = Join-Path $TestDrive 'approve-cli'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $bPath = Join-Path $work 'batch.json'
        $aPath = Join-Path $work 'approval.json'
        Write-Utf8NoBomFile -Path $bPath -Content ($b | ConvertTo-Json -Depth 16)

        $usd = [Math]::Round([decimal]$b['writtenCostEstimate']['totalCeilingUsd'], 2)
        $goRef = "go batch $($b['batchId']) `$$([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:0.00}', $usd))"
        $approveScript = Join-Path $script:RunnerDir 'Approve-AvdBenchmarkBatch.ps1'

        $okRes = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$approveScript' -BatchFile '$bPath' -GoBatchRef '$goRef' -OperatorObjectId '33333333-3333-3333-3333-333333333333' -ApprovedUsd $usd -ApprovalOutputPath '$aPath' | Out-Null
"@
        $okRes.ExitCode | Should -Be 0 -Because $okRes.Output
        Test-Path -LiteralPath $aPath | Should -BeTrue
        $parsedApp = Read-RunnerJsonSafe -Path $aPath
        $parsedApp['schema'] | Should -Be 'avd-benchmark-approval/v1'

        $badRes = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$approveScript' -BatchFile '$bPath' -GoBatchRef 'go' -OperatorObjectId '33333333-3333-3333-3333-333333333333' -ApprovedUsd $usd -ApprovalOutputPath '$aPath'
"@
        $badRes.ExitCode | Should -Not -Be 0
    }
}

Describe '5. 4-Layer Hour-Unit Cascade (Get-RunnerCascadeSchedule)' {
    It 'Enforces S=0.25 and InternalDeadline precedes T_kill precedes D_fire precedes T_stop precedes L + H_planned_ceiling for <EstimatedHours>h' -ForEach @(
        @{ EstimatedHours = 0.5; ExpectedDeadline = 0.75; ExpectedTeardown = 1.0 }
        @{ EstimatedHours = 2.0; ExpectedDeadline = 3.0; ExpectedTeardown = 1.0 }
        @{ EstimatedHours = 8.0; ExpectedDeadline = 12.0; ExpectedTeardown = 4.0 }
    ) {
        $launch = [datetimeoffset]::Parse('2026-12-26T18:00:00Z')
        $sched = Get-RunnerCascadeSchedule -LaunchTimeUtc $launch -EstimatedHours $EstimatedHours
        $sched.StartupCapHours | Should -Be 0.25
        $sched.DeadlineHours | Should -Be $ExpectedDeadline
        $sched.TeardownBudgetHours | Should -Be $ExpectedTeardown
        $sched.SigkillGraceHours | Should -BeGreaterThan 0.083 -Because '5 min / 60'
        $sched.SigkillGraceHours | Should -BeLessThan 0.084 -Because '5 min / 60'
        $sched.SchedulerJitterHours | Should -Be 0.25

        $sched.InternalDeadlineUtc | Should -BeLessThan $sched.EntrypointKillUtc
        $sched.EntrypointKillUtc | Should -BeLessThan $sched.Layer3FireUtc
        $sched.Layer3FireUtc | Should -BeLessThan $sched.Layer4StopUtc
        $sched.Layer4StopUtc | Should -BeLessThan $launch.AddHours($sched.PlannedCeilingHours)
    }
}

Describe '6. Retail Prices, Cloud Profiles, ABAC Roles & New-AvdBenchmarkBatch' {
    It 'Reads pinned retail snapshot, fails closed on unknown meters, and restricts -LivePricing to commercial' {
        $prices = Get-RunnerPrices -CloudProfile 'commercial' -Region 'eastus2' -RequiredMeters @('vm:Standard_D4s_v5', 'aci:vCpuHour')
        $prices | Should -Not -BeNullOrEmpty

        { Get-RunnerPrices -CloudProfile 'commercial' -Region 'eastus2' -RequiredMeters @('vm:NonExistent_SKU_v99') } | Should -Throw
        { Get-RunnerPrices -CloudProfile 'usgov' -Region 'usgovvirginia' -RequiredMeters @('vm:Standard_D4s_v5') -LivePricing } | Should -Throw
        { Get-RunnerPrices -CloudProfile 'ussec' -Region 'ussecwest' -RequiredMeters @('vm:Standard_D4s_v5') -LivePricing } | Should -Throw

        $mockHttp = { param($Uri) return @{ Items = @(@{ meterKey = 'vm:Standard_D4s_v5'; unit = '1 Hour'; retailPrice = 0.205 }) } }
        $liveRes = Get-RunnerPrices -CloudProfile 'commercial' -Region 'eastus2' -RequiredMeters @('vm:Standard_D4s_v5') -LivePricing -HttpRequester $mockHttp
        $liveRes.UsedLive | Should -BeTrue
        $liveRes.PriceSource | Should -Be 'azure-retail-prices-live'
        $liveRes.Items['vm:Standard_D4s_v5']['retailPrice'] | Should -Be 0.205d

        # Corrected Windows PAYG v5 driver prices and new Dasv6 prices resolve from pinned snapshot
        $snapDasv6 = Get-RunnerPrices -CloudProfile 'commercial' -Region 'eastus2' -RequiredMeters @('vm:Standard_D4s_v5', 'vm:Standard_D4as_v6', 'vm:Standard_D8as_v6', 'vm:Standard_D2as_v6')
        $snapDasv6.Items['vm:Standard_D4s_v5']['retailPrice'] | Should -Be 0.376d
        $snapDasv6.Items['vm:Standard_D4as_v6']['retailPrice'] | Should -Be 0.366d
        $snapDasv6.Items['vm:Standard_D8as_v6']['retailPrice'] | Should -Be 0.731d
        $snapDasv6.Items['vm:Standard_D2as_v6']['retailPrice'] | Should -Be 0.0908d

        # OData quote injection in -Region is rejected
        { Get-RunnerPrices -CloudProfile 'commercial' -Region "eastus2' or true or 'a' eq 'a" -RequiredMeters @('vm:Standard_D4as_v6') } | Should -Throw
    }

    It 'Filters mixed Windows, Linux, Spot, and Low Priority Azure Retail Prices API items by OS' {
        $mixedItems = @(
            @{ currencyCode = 'USD'; isPrimaryMeterRegion = $true; skuName = 'D4as v6 Spot'; productName = 'Virtual Machines Dasv6 Series Windows'; retailPrice = 0.067; unitOfMeasure = '1 Hour' },
            @{ currencyCode = 'USD'; isPrimaryMeterRegion = $true; skuName = 'D4as v6 Low Priority'; productName = 'Virtual Machines Dasv6 Series'; retailPrice = 0.036; unitOfMeasure = '1 Hour' },
            @{ currencyCode = 'EUR'; isPrimaryMeterRegion = $true; skuName = 'D4as v6'; productName = 'Virtual Machines Dasv6 Series Windows'; retailPrice = 0.330; unitOfMeasure = '1 Hour' },
            @{ currencyCode = 'USD'; isPrimaryMeterRegion = $false; skuName = 'D4as v6'; productName = 'Virtual Machines Dasv6 Series Windows'; retailPrice = 0.400; unitOfMeasure = '1 Hour' },
            @{ currencyCode = 'USD'; isPrimaryMeterRegion = $true; skuName = 'D4as v6'; productName = 'Virtual Machines Dasv6 Series'; retailPrice = 0.182; unitOfMeasure = '1 Hour' },
            @{ currencyCode = 'USD'; isPrimaryMeterRegion = $true; skuName = 'D4as v6'; productName = 'Virtual Machines Dasv6 Series Windows'; retailPrice = 0.366; unitOfMeasure = '1 Hour' }
        )
        $winHit = Select-RunnerLiveVmPriceItem -Items $mixedItems
        $winHit | Should -Not -BeNullOrEmpty
        $winHit['retailPrice'] | Should -Be 0.366

        $linHit = Select-RunnerLiveVmPriceItem -Items $mixedItems -IsLinux
        $linHit | Should -Not -BeNullOrEmpty
        $linHit['retailPrice'] | Should -Be 0.182

        (Select-RunnerLiveVmPriceItem -Items @()) | Should -BeNullOrEmpty
    }

    It 'Enforces 6-field airGapProfile on ussec/usnat and evaluates 4-dimension ABAC role policy' {
        { Get-RunnerCloudProfile -CloudProfile 'ussec' } | Should -Throw
        $incompleteAirGap = New-ValidAirGapProfile
        $incompleteAirGap.Remove('graphEndpoint')
        { Get-RunnerCloudProfile -CloudProfile 'ussec' -AirGapProfile $incompleteAirGap } | Should -Throw
        $okAirGap = Get-RunnerCloudProfile -CloudProfile 'ussec' -AirGapProfile (New-ValidAirGapProfile)
        $okAirGap | Should -Not -BeNullOrEmpty

        $goodRole = @{
            roleDefinitionId = 'b24988ac-6180-42a0-ab88-20f7382dd24c'
            principalType    = 'ServicePrincipal'
            principalId      = '44444444-4444-4444-4444-444444444444'
            principalName    = 'id-avdbm-batch-01'
            runnerPrincipalId = '55555555-5555-5555-5555-555555555555'
            scope            = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/avd-bm-batch-01'
            actions          = @('Microsoft.Authorization/roleAssignments/write')
            conditionVersion = '2.0'
            condition        = "(!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'}) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {b24988ac-6180-42a0-ab88-20f7382dd24c} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'ServicePrincipal' AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {44444444-4444-4444-4444-444444444444})) AND (!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'}) OR (@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {b24988ac-6180-42a0-ab88-20f7382dd24c} AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'ServicePrincipal' AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {44444444-4444-4444-4444-444444444444}))"
        }
        $roleOk = Test-RunnerAssignableRolePolicy -RoleAssignmentSpec $goodRole
        $roleOk.Allowed | Should -BeTrue

        $ownerSpec = $goodRole.Clone()
        $ownerSpec['roleDefinitionId'] = '8e3af657-a8ff-443c-a75c-2fe8c4bcb635'
        (Test-RunnerAssignableRolePolicy -RoleAssignmentSpec $ownerSpec).Allowed | Should -BeFalse

        $guardScopeSpec = $goodRole.Clone()
        $guardScopeSpec['scope'] = '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-avdbm-guard'
        (Test-RunnerAssignableRolePolicy -RoleAssignmentSpec $guardScopeSpec).Allowed | Should -BeFalse

        $selfAssignSpec = $goodRole.Clone()
        $selfAssignSpec['principalId'] = $selfAssignSpec['runnerPrincipalId']
        (Test-RunnerAssignableRolePolicy -RoleAssignmentSpec $selfAssignSpec).Allowed | Should -BeFalse

        $chainedNoOptIn = $goodRole.Clone()
        $chainedNoOptIn['roleDefinitionId'] = 'f58310d9-a9f6-439a-9e8d-f62e7b41a168'
        (Test-RunnerAssignableRolePolicy -RoleAssignmentSpec $chainedNoOptIn).Allowed | Should -BeFalse

        $chainedValid = $goodRole.Clone()
        $chainedValid['roleDefinitionId'] = 'f58310d9-a9f6-439a-9e8d-f62e7b41a168'
        $chainedValid['allowChainedRbacAdmin'] = $true
        $chainedValid['condition'] = "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {b24988ac-6180-42a0-ab88-20f7382dd24c} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'ServicePrincipal' AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {44444444-4444-4444-4444-444444444444} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAllValues:GuidNotEquals {55555555-5555-5555-5555-555555555555})) AND ((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR (@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {b24988ac-6180-42a0-ab88-20f7382dd24c} AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'ServicePrincipal' AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {44444444-4444-4444-4444-444444444444} AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAllValues:GuidNotEquals {55555555-5555-5555-5555-555555555555}))"
        (Test-RunnerAssignableRolePolicy -RoleAssignmentSpec $chainedValid).Allowed | Should -BeTrue

        $chainedInvalidGuid = $chainedValid.Clone()
        $chainedInvalidGuid['roleDefinitionId'] = 'f58310d9-a781-492e-8548-55c8020b4f6e'
        (Test-RunnerAssignableRolePolicy -RoleAssignmentSpec $chainedInvalidGuid).Allowed | Should -BeFalse
    }

    It 'New-AvdBenchmarkBatch.ps1 builds schema-valid benchmark-batch/v1 with runnerMaxUsd and separate sutEstimateDigest' {
        $work = Join-Path $TestDrive 'new-batch-cli'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $groupsPath = Join-Path $work 'groups.json'
        $sutCfgPath = Join-Path $work 'sut-cfg.json'
        $sutEstPath = Join-Path $work 'sut-est.json'
        $outPath = Join-Path $work 'batch-out.json'

        $runnerScript = Join-Path $script:RunnerDir 'Invoke-AvdBenchmarkBatch.ps1'
        $entrypoint = Join-Path $script:RunnerDir 'entrypoint.sh'
        $runnerSha = Get-RunnerSha256Hex -Path $runnerScript
        $entrySha = Get-RunnerSha256Hex -Path $entrypoint

        Write-Utf8NoBomFile -Path $groupsPath -Content (@(
            @{
                groupId        = 'g1-density'
                executionClass = 'unattended'
                region         = 'eastus2'
                estimatedHours = 2.0
                codeHashes     = @{
                    sourceRepo         = 'avd-ops/avd-benchmark'
                    sourceSha          = 'c' * 40
                    runnerScriptSha256 = $runnerSha
                    entrypointSha256   = $entrySha
                }
                trialParams    = @{
                    experimentMode  = 'FixedDensityAB'
                    trialsPerArm    = 7
                    driverVmSku     = 'Standard_D4s_v5'
                    driverCount     = 2
                    requiresSidecar = $false
                }
                steps          = @(
                    @{ stepId = 'run-batch'; scriptPath = 'scripts/runner/Invoke-AvdBenchmarkBatch.ps1'; sha256 = $runnerSha }
                )
            }
        ) | ConvertTo-Json -Depth 10)
        Write-Utf8NoBomFile -Path $sutCfgPath -Content (@{ schema = 'deploy-config/v1'; region = 'eastus2' } | ConvertTo-Json)
        Write-Utf8NoBomFile -Path $sutEstPath -Content (@{ schema = 'written-cost-estimate/v2'; totalCeilingUsd = 15.00; pricedAtUtc = '2026-12-26T18:00:00Z' } | ConvertTo-Json)

        $newScript = Join-Path $script:RunnerDir 'New-AvdBenchmarkBatch.ps1'
        $res = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$newScript' -BatchId 'b20261226-1815-cli' -ExecutionMode 'detached-aci' -GuardTopology 'two-sub' -CloudProfile 'commercial' -GuardSubscriptionId '11111111-1111-1111-1111-111111111111' -TargetSubscriptionId '22222222-2222-2222-2222-222222222222' -RunnerCommit ('d' * 40) -ContainerImageDigest ('mcr.microsoft.com/azure-cloudshell@sha256:' + ('e' * 64)) -GroupsJsonPath '$groupsPath' -SutConfigPath '$sutCfgPath' -SutWrittenCostEstimatePath '$sutEstPath' -OutputPath '$outPath' | Out-Null
"@
        $res.ExitCode | Should -Be 0 -Because $res.Output
        $written = Read-RunnerJsonSafe -Path $outPath
        $batchSchema = Read-RunnerJsonSafe -Path (Join-Path $script:ContractsDir 'benchmark-batch.schema.json')
        (Test-RunnerJsonSchema -Data $written -Schema $batchSchema).Valid | Should -BeTrue
        $written['groups'][0].Contains('runnerMaxUsd') | Should -BeTrue
        $written['writtenCostEstimate']['sutEstimateUsd'] | Should -BeGreaterThan 0

        $localSnapPath = Join-Path $work 'local-min-snapshot.json'
        Write-Utf8NoBomFile -Path $localSnapPath -Content (@{
            schema           = 'avd-runner-retail-prices/v1'
            pricedAtUtc      = '2026-12-26T00:00:00Z'
            snapshotWarnDays = 30
            currencyCode     = 'USD'
            priceSource      = 'azure-retail-prices-snapshot'
            regionScope      = @('eastus2')
            items            = @(
                @{ cloud = 'commercial'; region = 'eastus2'; meterKey = 'vm:Standard_D4s_v5'; unit = '1 Hour'; retailPrice = 0.192 },
                @{ cloud = 'commercial'; region = 'eastus2'; meterKey = 'disk:P10_LRS'; unit = '1/Month'; retailPrice = 19.71 },
                @{ cloud = 'commercial'; region = 'eastus2'; meterKey = 'storage:StandardLrsGbMonth'; unit = '1 GB/Month'; retailPrice = 0.018 },
                @{ cloud = 'commercial'; region = 'eastus2'; meterKey = 'storage:BlobWriteOps10k'; unit = '10K'; retailPrice = 0.05 },
                @{ cloud = 'commercial'; region = 'eastus2'; meterKey = 'logAnalytics:PerGB2018'; unit = '1 GB'; retailPrice = 2.76 }
            )
        } | ConvertTo-Json -Depth 6)

        $localOutPath = Join-Path $work 'batch-local.json'
        $localRes = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$newScript' -BatchId 'b20261226-1816-loc' -ExecutionMode 'local' -GuardTopology 'two-sub' -CloudProfile 'commercial' -GuardSubscriptionId '11111111-1111-1111-1111-111111111111' -TargetSubscriptionId '22222222-2222-2222-2222-222222222222' -RunnerCommit ('d' * 40) -GroupsJsonPath '$groupsPath' -SnapshotPath '$localSnapPath' -OutputPath '$localOutPath' | Out-Null
"@
        $localRes.ExitCode | Should -Be 0 -Because $localRes.Output
        $writtenLocal = Read-RunnerJsonSafe -Path $localOutPath
        (Test-RunnerJsonSchema -Data $writtenLocal -Schema $batchSchema).Valid | Should -BeTrue
        $writtenLocal['groups'][0].Contains('runnerMaxUsd') | Should -BeFalse

        $badBatchIdRes = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$newScript' -BatchId ("b20261226-1800" + "`n") -ExecutionMode 'local' -GuardTopology 'two-sub' -CloudProfile 'commercial' -GuardSubscriptionId '11111111-1111-1111-1111-111111111111' -TargetSubscriptionId '22222222-2222-2222-2222-222222222222' -RunnerCommit ('d' * 40) -GroupsJsonPath '$groupsPath' -SnapshotPath '$localSnapPath' -OutputPath '$localOutPath'
"@
        $badBatchIdRes.ExitCode | Should -Not -Be 0
    }
}

Describe '7. Pre-Flight $0 Gate P1-P10 (Test-AvdDetachedGate.ps1)' {
    BeforeAll {
        $script:GateScript = Join-Path $script:RunnerDir 'Test-AvdDetachedGate.ps1'
        $script:FastGateRepoRoot = Join-Path $TestDrive 'gate-fast-repo'
        $fastRunnerDir = Join-Path $script:FastGateRepoRoot 'scripts' 'runner'
        New-Item -ItemType Directory -Path $fastRunnerDir -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $script:RunnerDir 'Invoke-AvdBenchmarkBatch.ps1') -Destination (Join-Path $fastRunnerDir 'Invoke-AvdBenchmarkBatch.ps1') -Force
    }

    It 'Passes all P1-P10 checks, writes redacted gate JSON, and never writes approval.json' {
        $dir = Join-Path $TestDrive 'gate-pass'
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $gateOut = Join-Path $dir 'gate-out.json'
        $approvalBefore = Get-Content -LiteralPath $inp.ApprovalPath -Raw

        $r = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$ci = Get-Content -Raw '$($inp.CiPath)' | ConvertFrom-Json -AsHashtable
`$wi = Get-Content -Raw '$($inp.WhatIfPath)' | ConvertFrom-Json -AsHashtable
`$rbac = Get-Content -Raw '$($inp.RbacPath)' | ConvertFrom-Json -AsHashtable
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:GateScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RepoRoot '$($script:RepoRoot)' -AttendedRecordsPath '$($inp.AttendedDir)' -HoldDirectory '$($inp.HoldDir)' -CiCheckRuns `$ci -WhatIfResult `$wi -RbacTopologyState `$rbac -LiveQuotaHealthState `$quota -GateOutputPath '$gateOut' -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z')) | Out-Null
"@
        $r.ExitCode | Should -Be 0 -Because $r.Output
        Test-Path -LiteralPath $gateOut | Should -BeTrue
        $gate = Read-RunnerJsonSafe -Path $gateOut
        $gate['schema'] | Should -Be 'avd-detached-gate/v1'
        $gate['passed'] | Should -BeTrue
        (Get-Content -LiteralPath $inp.ApprovalPath -Raw) | Should -Be $approvalBefore
    }

    It 'Fails closed on P2 empty/failed CI checks and restricts -AirGapOfflineChecks to ussec/usnat' {
        $dir = Join-Path $TestDrive 'gate-p2'
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci' -CloudProfile 'commercial'
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $gateOut = Join-Path $dir 'gate-p2.json'

        $rEmptyCi = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$wi = Get-Content -Raw '$($inp.WhatIfPath)' | ConvertFrom-Json -AsHashtable
`$rbac = Get-Content -Raw '$($inp.RbacPath)' | ConvertFrom-Json -AsHashtable
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:GateScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RepoRoot '$($script:FastGateRepoRoot)' -AttendedRecordsPath '$($inp.AttendedDir)' -HoldDirectory '$($inp.HoldDir)' -CiCheckRuns @() -WhatIfResult `$wi -RbacTopologyState `$rbac -LiveQuotaHealthState `$quota -GateOutputPath '$gateOut' -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rEmptyCi.ExitCode | Should -Be 1

        $rAirGapOnComm = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$wi = Get-Content -Raw '$($inp.WhatIfPath)' | ConvertFrom-Json -AsHashtable
`$rbac = Get-Content -Raw '$($inp.RbacPath)' | ConvertFrom-Json -AsHashtable
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:GateScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RepoRoot '$($script:FastGateRepoRoot)' -AttendedRecordsPath '$($inp.AttendedDir)' -HoldDirectory '$($inp.HoldDir)' -AirGapOfflineChecks -AirGapAttestation 'offline-signed' -WhatIfResult `$wi -RbacTopologyState `$rbac -LiveQuotaHealthState `$quota -GateOutputPath '$gateOut' -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rAirGapOnComm.ExitCode | Should -Be 1
    }

    It 'Enforces P6 canary matching, G2 probe-specific pass, and P7 hold blocking' {
        $dir = Join-Path $TestDrive 'gate-p6-p7'
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci' -ProbeType 'G2'
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $gateOut = Join-Path $dir 'gate-p6.json'

        $g2Record = Read-RunnerJsonSafe -Path (Join-Path $inp.AttendedDir 'canary-pass.json')
        $g2Record['exitCode'] = 124
        $g2Record['outcome'] = 'failed'
        $g2Record['probeType'] = 'G2'
        $g2Record['probePassed'] = $true
        Write-Utf8NoBomFile -Path (Join-Path $inp.AttendedDir 'canary-pass.json') -Content ($g2Record | ConvertTo-Json -Depth 8)

        $rG2 = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$ci = Get-Content -Raw '$($inp.CiPath)' | ConvertFrom-Json -AsHashtable
`$wi = Get-Content -Raw '$($inp.WhatIfPath)' | ConvertFrom-Json -AsHashtable
`$rbac = Get-Content -Raw '$($inp.RbacPath)' | ConvertFrom-Json -AsHashtable
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:GateScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RepoRoot '$($script:FastGateRepoRoot)' -AttendedRecordsPath '$($inp.AttendedDir)' -HoldDirectory '$($inp.HoldDir)' -CiCheckRuns `$ci -WhatIfResult `$wi -RbacTopologyState `$rbac -LiveQuotaHealthState `$quota -GateOutputPath '$gateOut' -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z')) | Out-Null
"@
        $rG2.ExitCode | Should -Be 0 -Because $rG2.Output

        Write-Utf8NoBomFile -Path (Join-Path $inp.HoldDir 'hold-g1-density.json') -Content (@{
            schema      = 'avd-detached-hold/v1'
            item        = 'g1-density'
            batchId     = $b['batchId']
            groupId     = 'g1-density'
            failedAtUtc = '2026-12-26T18:08:00Z'
            reason      = 'prior-failure'
            codeHashes  = $b['groups'][0]['codeHashes']
        } | ConvertTo-Json -Depth 6)

        $rHold = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$ci = Get-Content -Raw '$($inp.CiPath)' | ConvertFrom-Json -AsHashtable
`$wi = Get-Content -Raw '$($inp.WhatIfPath)' | ConvertFrom-Json -AsHashtable
`$rbac = Get-Content -Raw '$($inp.RbacPath)' | ConvertFrom-Json -AsHashtable
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:GateScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RepoRoot '$($script:FastGateRepoRoot)' -AttendedRecordsPath '$($inp.AttendedDir)' -HoldDirectory '$($inp.HoldDir)' -CiCheckRuns `$ci -WhatIfResult `$wi -RbacTopologyState `$rbac -LiveQuotaHealthState `$quota -GateOutputPath '$gateOut' -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rHold.ExitCode | Should -Be 1
    }

    It 'Enforces P8 single-sub Policy Deny + ABAC and P9 settlement lag / SKU checks' {
        $dir = Join-Path $TestDrive 'gate-p8-p9'
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci' -GuardTopology 'single-sub' -AllowSingleSubSubscriptionScope $true -TargetSubscriptionId '11111111-1111-1111-1111-111111111111'
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $gateOut = Join-Path $dir 'gate-p8.json'

        $rbacBad = Read-RunnerJsonSafe -Path $inp.RbacPath
        $rbacBad['policyDenyGuardStorage'] = $false
        $rbacBadPath = Join-Path $dir 'rbac-bad.json'
        Write-Utf8NoBomFile -Path $rbacBadPath -Content ($rbacBad | ConvertTo-Json -Depth 8)

        $rP8 = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$ci = Get-Content -Raw '$($inp.CiPath)' | ConvertFrom-Json -AsHashtable
`$wi = Get-Content -Raw '$($inp.WhatIfPath)' | ConvertFrom-Json -AsHashtable
`$rbac = Get-Content -Raw '$rbacBadPath' | ConvertFrom-Json -AsHashtable
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:GateScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RepoRoot '$($script:FastGateRepoRoot)' -AttendedRecordsPath '$($inp.AttendedDir)' -HoldDirectory '$($inp.HoldDir)' -CiCheckRuns `$ci -WhatIfResult `$wi -RbacTopologyState `$rbac -LiveQuotaHealthState `$quota -GateOutputPath '$gateOut' -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rP8.ExitCode | Should -Be 1

        $rbacOwner = Read-RunnerJsonSafe -Path $inp.RbacPath
        $rbacOwner['roleAssignmentSpec']['roleDefinitionId'] = '8e3af657-a8ff-443c-a75c-2fe8c4bcb635'
        $rbacOwnerPath = Join-Path $dir 'rbac-owner.json'
        Write-Utf8NoBomFile -Path $rbacOwnerPath -Content ($rbacOwner | ConvertTo-Json -Depth 8)

        $rP8Owner = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$ci = Get-Content -Raw '$($inp.CiPath)' | ConvertFrom-Json -AsHashtable
`$wi = Get-Content -Raw '$($inp.WhatIfPath)' | ConvertFrom-Json -AsHashtable
`$rbac = Get-Content -Raw '$rbacOwnerPath' | ConvertFrom-Json -AsHashtable
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:GateScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RepoRoot '$($script:FastGateRepoRoot)' -AttendedRecordsPath '$($inp.AttendedDir)' -HoldDirectory '$($inp.HoldDir)' -CiCheckRuns `$ci -WhatIfResult `$wi -RbacTopologyState `$rbac -LiveQuotaHealthState `$quota -GateOutputPath '$gateOut' -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rP8Owner.ExitCode | Should -Be 1
        (Read-RunnerJsonSafe -Path $gateOut)['checks']['P8']['passed'] | Should -BeFalse

        $rbacGuardScope = Read-RunnerJsonSafe -Path $inp.RbacPath
        $rbacGuardScope['roleAssignmentSpec']['scope'] = '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-avdbm-guard'
        $rbacGuardScopePath = Join-Path $dir 'rbac-guard-scope.json'
        Write-Utf8NoBomFile -Path $rbacGuardScopePath -Content ($rbacGuardScope | ConvertTo-Json -Depth 8)

        $rP8GuardScope = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$ci = Get-Content -Raw '$($inp.CiPath)' | ConvertFrom-Json -AsHashtable
`$wi = Get-Content -Raw '$($inp.WhatIfPath)' | ConvertFrom-Json -AsHashtable
`$rbac = Get-Content -Raw '$rbacGuardScopePath' | ConvertFrom-Json -AsHashtable
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:GateScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RepoRoot '$($script:FastGateRepoRoot)' -AttendedRecordsPath '$($inp.AttendedDir)' -HoldDirectory '$($inp.HoldDir)' -CiCheckRuns `$ci -WhatIfResult `$wi -RbacTopologyState `$rbac -LiveQuotaHealthState `$quota -GateOutputPath '$gateOut' -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rP8GuardScope.ExitCode | Should -Be 1
        (Read-RunnerJsonSafe -Path $gateOut)['checks']['P8']['passed'] | Should -BeFalse

        $quotaLag = Read-RunnerJsonSafe -Path $inp.QuotaPath
        $quotaLag['settledSpendUsd'] = 460.00
        $quotaLag['unsettledLagEstimateUsd'] = 60.00
        $quotaLagPath = Join-Path $dir 'quota-lag.json'
        Write-Utf8NoBomFile -Path $quotaLagPath -Content ($quotaLag | ConvertTo-Json -Depth 6)

        $rP9 = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$ci = Get-Content -Raw '$($inp.CiPath)' | ConvertFrom-Json -AsHashtable
`$wi = Get-Content -Raw '$($inp.WhatIfPath)' | ConvertFrom-Json -AsHashtable
`$rbac = Get-Content -Raw '$($inp.RbacPath)' | ConvertFrom-Json -AsHashtable
`$quota = Get-Content -Raw '$quotaLagPath' | ConvertFrom-Json -AsHashtable
& '$($script:GateScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RepoRoot '$($script:FastGateRepoRoot)' -AttendedRecordsPath '$($inp.AttendedDir)' -HoldDirectory '$($inp.HoldDir)' -CiCheckRuns `$ci -WhatIfResult `$wi -RbacTopologyState `$rbac -LiveQuotaHealthState `$quota -GateOutputPath '$gateOut' -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rP9.ExitCode | Should -Be 1
    }
}

Describe '8. Detached Launcher (Start-AvdDetachedRun.ps1)' {
    BeforeAll {
        $script:StartScript = Join-Path $script:RunnerDir 'Start-AvdDetachedRun.ps1'
    }

    It 'Pre-arms Layer 3 and Layer 4 BEFORE ACI creation, passes non-secret AVDBM_* env vars, and rejects tag-only override' {
        $dir = Join-Path $TestDrive 'start-run'
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $gatePath = Join-Path $dir 'gate.json'
        $now = [datetimeoffset]::Parse('2026-12-26T18:10:00Z')
        Write-Utf8NoBomFile -Path $gatePath -Content (@{
            schema       = 'avd-detached-gate/v1'
            batchId      = $b['batchId']
            groupId      = 'g1-density'
            batchHash    = $b['batchHash']
            issuedAtUtc  = $now.AddMinutes(-5).ToString('o')
            expiresAtUtc = $now.AddHours(23).ToString('o')
            passed       = $true
            checks       = @{}
        } | ConvertTo-Json -Depth 6)

        $tracePath = Join-Path $dir 'call-trace.json'
        $outPath = Join-Path $dir 'start-out.json'
        $rOk = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$events = [System.Collections.Generic.List[object]]::new()
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
`$l3 = { param(`$ctx) `$events.Add(@{ step = 'layer3' }); return @{ armed = `$true; scheduleName = 'l3-sched' } }
`$l4 = { param(`$ctx) `$events.Add(@{ step = 'layer4' }); return @{ armed = `$true; scheduleName = 'l4-sched' } }
`$aci = { param(`$spec) `$events.Add(@{ step = 'aci'; spec = `$spec }); return @{ resourceGroupName = 'rg-avdbm-runner-g1'; containerGroupName = 'cg-g1' } }
`$hb = { param(`$ctx) `$events.Add(@{ step = 'heartbeat' }); return @{ schema = 'avd-detached-heartbeat/v1'; batchId = '$($b['batchId'])'; groupId = 'g1-density'; runnerCommit = '$($b['runnerCommit'])'; timestampUtc = '2026-12-26T18:11:00Z'; state = 'started' } }
& '$($script:StartScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GateFile '$gatePath' -GroupId 'g1-density' -VnetSubnetId '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet/subnets/aci' -DnsNameServers @('10.0.0.2') -LiveHealthQuotaState `$quota -Layer3Armer `$l3 -Layer4Armer `$l4 -AciLauncher `$aci -HeartbeatPoller `$hb -OutputPath '$outPath' -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z')) | Out-Null
`$events | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath '$tracePath' -Encoding utf8
"@
        $rOk.ExitCode | Should -Be 0 -Because $rOk.Output
        $trace = Read-RunnerJsonSafe -Path $tracePath
        $steps = @($trace | ForEach-Object { $_['step'] })
        $aciIdx = [Array]::IndexOf($steps, 'aci')
        [Array]::IndexOf($steps, 'layer3') | Should -BeLessThan $aciIdx
        [Array]::IndexOf($steps, 'layer4') | Should -BeLessThan $aciIdx

        $aciEnv = $trace[$aciIdx]['spec']['environmentVariables']
        ($aciEnv.Keys | Where-Object { $_ -match 'SECRET|PASSWORD|SAS|TOKEN|KEY' }) | Should -BeNullOrEmpty

        $vnetSubnet = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet/subnets/aci'
        $rTag = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:StartScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GateFile '$gatePath' -GroupId 'g1-density' -ContainerImageOverride 'acr.contoso.io/runner:latest' -VnetSubnetId '$vnetSubnet' -DnsNameServers @('10.0.0.2') -LiveHealthQuotaState `$quota -Layer3Armer { @{ armed = `$true } } -Layer4Armer { @{ armed = `$true } } -AciLauncher { @{} } -HeartbeatPoller { @{} } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rTag.ExitCode | Should -Be 1
        $rTag.Output | Should -Match 'digest-pinned'

        $rArmFail = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
`$aciCalledPath = Join-Path '$dir' 'aci-called.flag'
& '$($script:StartScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GateFile '$gatePath' -GroupId 'g1-density' -VnetSubnetId '$vnetSubnet' -DnsNameServers @('10.0.0.2') -LiveHealthQuotaState `$quota -Layer3Armer { throw 'arm failure' } -Layer4Armer { @{ armed = `$true } } -AciLauncher { Set-Content -LiteralPath `$aciCalledPath -Value 'called'; @{} } -HeartbeatPoller { @{} } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rArmFail.ExitCode | Should -Be 1
        $rArmFail.Output | Should -Match 'arm failure'
        Test-Path -LiteralPath (Join-Path $dir 'aci-called.flag') | Should -BeFalse

        $rHbTimeout = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:StartScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GateFile '$gatePath' -GroupId 'g1-density' -VnetSubnetId '$vnetSubnet' -DnsNameServers @('10.0.0.2') -LiveHealthQuotaState `$quota -Layer3Armer { @{ armed = `$true } } -Layer4Armer { @{ armed = `$true } } -AciLauncher { @{ resourceGroupName = 'rg-r'; containerGroupName = 'cg-r' } } -HeartbeatPoller { return `$null } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rHbTimeout.ExitCode | Should -Be 1
        $rHbTimeout.Output | Should -Match 'heartbeat'
    }
}

Describe '9. Dual-Mode Batch Engine & Reverse Step D Teardown (Invoke-AvdBenchmarkBatch.ps1)' {
    BeforeAll {
        $script:EngineScript = Join-Path $script:RunnerDir 'Invoke-AvdBenchmarkBatch.ps1'
    }

    It 'Rejects duplicate claims, respects ExternalAttach boundary, and enforces reverse Step D order + exit 2 on leftovers' {
        $dir = Join-Path $TestDrive 'batch-engine'
        $chain = [ordered]@{
            deployConfigDigest   = '1' * 64
            sutEstimateDigest    = '2' * 64
            avdOpsCommit         = '3' * 40
            labRunId             = 'lab-run-01'
            optInLabRgTeardown   = $true
        }
        $bChained = New-SyntheticBatchSpec -ExecutionMode 'detached-aci' -LifecycleChain $chain
        $inp = New-CleanGateInputs -RootDir $dir -Batch $bChained

        $rDup = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:EngineScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RequireUnattended -ClaimHandler { return `$false } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rDup.ExitCode | Should -Not -Be 0

        $extDir = Join-Path $TestDrive 'batch-ext'
        $bExt = New-SyntheticBatchSpec -ExecutionMode 'local'
        $inpExt = New-CleanGateInputs -RootDir $extDir -Batch $bExt
        $extTrace = Join-Path $extDir 'ext-trace.json'
        $extArtDir = Join-Path $extDir 'artifacts'
        $extMan = Join-Path $extDir 'manifest.json'
        New-Item -ItemType Directory -Path $extArtDir -Force | Out-Null

        $rExt = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$ops = [System.Collections.Generic.List[string]]::new()
`$claim = { `$ops.Add('claim'); return `$true }
`$reg = { param(`$rgs) `$ops.Add('register'); return `$true }
`$work = { param(`$ctx) `$ops.Add('workload'); Set-Content -LiteralPath (Join-Path '$extArtDir' 'result.json') -Value '{"ok":true}' -Encoding utf8; return @{ exitCode = 0 } }
`$uninst = { `$ops.Add('uninstall'); return `$true }
`$dealloc = { `$ops.Add('sut-deallocate'); return `$true }
`$kql = { `$ops.Add('kql'); return @{} }
`$tear = { param(`$args) `$ops.Add('teardown'); return `$true }
`$rgdiff = { `$ops.Add('rg-diff'); return @{ leftovers = @() } }
& '$($script:EngineScript)' -BatchFile '$($inpExt.BatchPath)' -ApprovalFile '$($inpExt.ApprovalPath)' -GroupId 'g1-density' -ManifestOutputPath '$extMan' -RedactedArtifactDir '$extArtDir' -ClaimHandler `$claim -StageRegistrar `$reg -WorkloadExecutor `$work -SutUninstaller `$uninst -SutDeallocator `$dealloc -KqlCollector `$kql -TeardownExecutor `$tear -ResourceGraphDiffer `$rgdiff -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z')) | Out-Null
`$ops | ConvertTo-Json | Set-Content -LiteralPath '$extTrace' -Encoding utf8
"@
        $rExt.ExitCode | Should -Be 0 -Because $rExt.Output
        [object[]]$extOps = Read-RunnerJsonSafe -Path $extTrace
        $extOps | Should -Contain 'uninstall'
        $extOps | Should -Not -Contain 'sut-deallocate'

        $chTrace = Join-Path $dir 'chain-trace.json'
        $chArtDir = Join-Path $dir 'artifacts'
        $chMan = Join-Path $dir 'manifest.json'
        New-Item -ItemType Directory -Path $chArtDir -Force | Out-Null

        $rMissingTenant = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:EngineScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RequireUnattended -ManifestOutputPath '$chMan' -RedactedArtifactDir '$chArtDir' -ClaimHandler { `$true } -StageRegistrar { `$true } -WorkloadExecutor { Set-Content -LiteralPath (Join-Path '$chArtDir' 'r.json') -Value '{"ok":true}'; @{ exitCode = 0 } } -SutUninstaller { `$true } -SutDeallocator { `$true } -KqlCollector { @{ WVDConnections = 'ok' } } -TeardownExecutor { `$true } -ResourceGraphDiffer { @{ leftovers = @() } } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rMissingTenant.ExitCode | Should -Not -Be 0

        $rLeftover = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$ops = [System.Collections.Generic.List[string]]::new()
`$work = { Set-Content -LiteralPath (Join-Path '$chArtDir' 'r.json') -Value '{"ok":true}' -Encoding utf8; `$ops.Add('workload'); return @{ exitCode = 0 } }
`$uninst = { `$ops.Add('d2-uninstall'); return `$true }
`$dealloc = { `$ops.Add('d3-deallocate'); return `$true }
`$kql = { `$ops.Add('d3-kql'); return @{ WVDConnections = 'row1' } }
`$tear = { param(`$ctx) `$ops.Add("d`$(if (`$ctx['scope'] -eq 'batch-rg') { '4' } else { '5' })-`$(`$ctx['scope'])"); return `$true }
`$rgdiff = { `$ops.Add('d6-rgdiff'); return @{ leftovers = @('/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/avd-bm-batch-leftover') } }
& '$($script:EngineScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RequireUnattended -TenantId '66666666-6666-6666-6666-666666666666' -ApprovedSubscriptions @('22222222-2222-2222-2222-222222222222') -ManifestOutputPath '$chMan' -RedactedArtifactDir '$chArtDir' -ClaimHandler { `$ops.Add('claim'); `$true } -StageRegistrar { `$ops.Add('register'); `$true } -WorkloadExecutor `$work -SutUninstaller `$uninst -SutDeallocator `$dealloc -KqlCollector `$kql -TeardownExecutor `$tear -ResourceGraphDiffer `$rgdiff -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
`$rc = `$LASTEXITCODE
`$ops | ConvertTo-Json | Set-Content -LiteralPath '$chTrace' -Encoding utf8
exit `$rc
"@
        $rLeftover.ExitCode | Should -Be 2 -Because $rLeftover.Output
        [object[]]$chOps = Read-RunnerJsonSafe -Path $chTrace
        [Array]::IndexOf($chOps, 'd2-uninstall') | Should -BeLessThan ([Array]::IndexOf($chOps, 'd3-deallocate'))
        [Array]::IndexOf($chOps, 'd3-deallocate') | Should -BeLessThan ([Array]::IndexOf($chOps, 'd3-kql'))
        [Array]::IndexOf($chOps, 'd3-kql') | Should -BeLessThan ([Array]::IndexOf($chOps, 'd4-batch-rg'))
        [Array]::IndexOf($chOps, 'd4-batch-rg') | Should -BeLessThan ([Array]::IndexOf($chOps, 'd5-chained-sut'))
        [Array]::IndexOf($chOps, 'd5-chained-sut') | Should -BeLessThan ([Array]::IndexOf($chOps, 'd6-rgdiff'))
        (Read-RunnerJsonSafe -Path $chMan)['inventoryOutcome'] | Should -Be 'leftovers'
    }
}

Describe '10. Closeout & Hold Clearance (Complete-AvdDetachedRun.ps1 & Clear-AvdDetachedHold.ps1)' {
    BeforeAll {
        $script:CompleteScript = Join-Path $script:RunnerDir 'Complete-AvdDetachedRun.ps1'
        $script:ClearScript = Join-Path $script:RunnerDir 'Clear-AvdDetachedHold.ps1'
    }

    It 'Requires outcome == passed, verifies chunk SHA-256, redacts stdout, and preserves RG on corrupt manifest' {
        $dir = Join-Path $TestDrive 'complete-run'
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $logDir = Join-Path $dir 'logs'
        $holdDir = Join-Path $dir 'holds-out'
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        New-Item -ItemType Directory -Path $holdDir -Force | Out-Null

        $chunkPath = Join-Path $logDir 'chunk-0001.log'
        Write-Utf8NoBomFile -Path $chunkPath -Content 'clean chunk log'
        $chunkSha = Get-RunnerSha256Hex -Path $chunkPath

        $stdoutPath = Join-Path $dir 'aci-stdout.txt'
        $canaryIp = @('198', '51', '100', '9') -join '.'
        Write-Utf8NoBomFile -Path $stdoutPath -Content "stdout line from $canaryIp"

        $killedManifest = Join-Path $dir 'manifest-killed.json'
        Write-Utf8NoBomFile -Path $killedManifest -Content (@{
            schema               = 'avd-detached-manifest/v1'
            batchId              = $b['batchId']
            groupId              = 'g1-density'
            executionMode        = 'detached-aci'
            outcome              = 'deadline-terminated'
            exitCode             = 0
            completedAtUtc       = '2026-12-26T19:00:00Z'
            redactedArtifactSha256 = $null
            inventoryOutcome     = 'unknown'
            logChunks            = @(@{ name = 'chunk-0001.log'; sha256 = $chunkSha })
        } | ConvertTo-Json -Depth 6)

        $outKilled = Join-Path $dir 'complete-killed.json'
        $rKilled = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:CompleteScript)' -BatchFile '$($inp.BatchPath)' -GroupId 'g1-density' -ManifestPath '$killedManifest' -LogChunkDirectory '$logDir' -AciStdoutPath '$stdoutPath' -HoldDirectory '$holdDir' -RunnerResourceGroupName 'rg-avdbm-runner-g1' -StorageOperator { param(`$op) return `$true } -DisarmOperator { return `$true } -RbacRevoker { return `$true } -OutputPath '$outKilled'
"@
        $rKilled.ExitCode | Should -Not -Be 0
        (Get-ChildItem -LiteralPath $holdDir -Filter 'hold-*.json').Count | Should -BeGreaterThan 0

        $missingMan = Join-Path $dir 'missing-manifest.json'
        $deletedFlag = Join-Path $dir 'rg-deleted.flag'
        $rMissing = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:CompleteScript)' -BatchFile '$($inp.BatchPath)' -GroupId 'g1-density' -ManifestPath '$missingMan' -LogChunkDirectory '$logDir' -AciStdoutPath '$stdoutPath' -HoldDirectory '$holdDir' -RunnerResourceGroupName 'rg-avdbm-runner-g1' -StorageOperator { param(`$op) if (`$op['action'] -eq 'delete-runner-rg') { Set-Content -LiteralPath '$deletedFlag' -Value 'deleted' }; return `$true } -DisarmOperator { return `$true } -RbacRevoker { return `$true }
"@
        $rMissing.ExitCode | Should -Not -Be 0
        Test-Path -LiteralPath $deletedFlag | Should -BeFalse

        $emptyChunksManifest = Join-Path $dir 'manifest-empty-chunks.json'
        Write-Utf8NoBomFile -Path $emptyChunksManifest -Content (@{
            schema                 = 'avd-detached-manifest/v1'
            batchId                = $b['batchId']
            groupId                = 'g1-density'
            executionMode          = 'detached-aci'
            outcome                = 'passed'
            exitCode               = 0
            completedAtUtc         = '2026-12-26T19:00:00Z'
            redactedArtifactSha256 = 'a' * 64
            inventoryOutcome       = 'clean'
            logChunks              = @()
        } | ConvertTo-Json -Depth 6)

        $emptyChunksDeletedFlag = Join-Path $dir 'rg-deleted-empty-chunks.flag'
        $rEmptyChunks = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:CompleteScript)' -BatchFile '$($inp.BatchPath)' -GroupId 'g1-density' -ManifestPath '$emptyChunksManifest' -LogChunkDirectory '$logDir' -AciStdoutPath '$stdoutPath' -HoldDirectory '$holdDir' -RunnerResourceGroupName 'rg-avdbm-runner-g1' -StorageOperator { param(`$op) if (`$op['action'] -eq 'delete-runner-rg') { Set-Content -LiteralPath '$emptyChunksDeletedFlag' -Value 'deleted' }; return `$true } -DisarmOperator { return `$true } -RbacRevoker { return `$true }
"@
        $rEmptyChunks.ExitCode | Should -Not -Be 0
        Test-Path -LiteralPath $emptyChunksDeletedFlag | Should -BeFalse

        $passedManifest = Join-Path $dir 'manifest-passed.json'
        Write-Utf8NoBomFile -Path $passedManifest -Content (@{
            schema                 = 'avd-detached-manifest/v1'
            batchId                = $b['batchId']
            groupId                = 'g1-density'
            executionMode          = 'detached-aci'
            outcome                = 'passed'
            exitCode               = 0
            completedAtUtc         = '2026-12-26T19:00:00Z'
            redactedArtifactSha256 = 'a' * 64
            inventoryOutcome       = 'clean'
            logChunks              = @(@{ name = 'chunk-0001.log'; sha256 = $chunkSha })
        } | ConvertTo-Json -Depth 6)

        $passedOutDir = Join-Path $dir 'complete-passed-out'
        $passedOpsPath = Join-Path $dir 'complete-passed-ops.json'
        $rPassed = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$cOps = [System.Collections.Generic.List[string]]::new()
& '$($script:CompleteScript)' -BatchFile '$($inp.BatchPath)' -GroupId 'g1-density' -ManifestPath '$passedManifest' -LogChunkDirectory '$logDir' -AciStdoutPath '$stdoutPath' -HoldDirectory '$holdDir' -RunnerResourceGroupName 'rg-avdbm-runner-g1' -StorageOperator { param(`$op) `$cOps.Add("storage:`$(`$op['action'])"); return `$true } -DisarmOperator { param(`$op) `$cOps.Add('disarm'); return `$true } -RbacRevoker { param(`$op) `$cOps.Add('rbac-revoke'); return `$true } -OutputPath '$passedOutDir' | Out-Null
`$cOps | ConvertTo-Json | Set-Content -LiteralPath '$passedOpsPath' -Encoding utf8
"@
        $rPassed.ExitCode | Should -Be 0 -Because $rPassed.Output
        [object[]]$passedOps = Read-RunnerJsonSafe -Path $passedOpsPath
        $passedOps | Should -Contain 'storage:delete-runner-rg'
        $passedOps | Should -Contain 'disarm'
        $passedOps | Should -Contain 'rbac-revoke'
        $redactedStdoutFile = Join-Path $passedOutDir "aci-stdout-$($b['batchId'])-g1-density.redacted.txt"
        Test-Path -LiteralPath $redactedStdoutFile | Should -BeTrue
        (Get-Content -LiteralPath $redactedStdoutFile -Raw) | Should -Not -Match ([regex]::Escape($canaryIp))
    }

    It 'Clear-AvdDetachedHold.ps1 clears hold only for newer matching local canary pass' {
        $dir = Join-Path $TestDrive 'clear-hold'
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $holdFile = Join-Path $dir 'hold-g1-density.json'
        $archiveDir = Join-Path $dir 'hold-archive'

        Write-Utf8NoBomFile -Path $holdFile -Content (@{
            schema      = 'avd-detached-hold/v1'
            item        = 'g1-density'
            batchId     = $b['batchId']
            groupId     = 'g1-density'
            failedAtUtc = '2026-12-26T18:02:00Z'
            reason      = 'timeout'
            codeHashes  = $b['groups'][0]['codeHashes']
        } | ConvertTo-Json -Depth 6)

        $staleRec = Join-Path $dir 'stale-rec.json'
        Write-Utf8NoBomFile -Path $staleRec -Content (@{
            schema         = 'avd-attended-record/v1'
            batchId        = $b['batchId']
            groupId        = 'g1-density'
            executionMode  = 'local'
            outcome        = 'passed'
            exitCode       = 0
            completedAtUtc = '2026-12-26T18:00:00Z'
            sourceSha      = $b['groups'][0]['codeHashes']['sourceSha']
            codeHashes     = $b['groups'][0]['codeHashes']
            probeType      = 'standard'
            probePassed    = $true
        } | ConvertTo-Json -Depth 6)

        $rStale = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:ClearScript)' -HoldFile '$holdFile' -AttendedRecordFile '$staleRec' -BatchFile '$($inp.BatchPath)' -GroupId 'g1-density' -ArchiveDirectory '$archiveDir'
"@
        $rStale.ExitCode | Should -Not -Be 0
        Test-Path -LiteralPath $holdFile | Should -BeTrue

        $rNew = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:ClearScript)' -HoldFile '$holdFile' -AttendedRecordFile '$(Join-Path $inp.AttendedDir 'canary-pass.json')' -BatchFile '$($inp.BatchPath)' -GroupId 'g1-density' -ArchiveDirectory '$archiveDir' | Out-Null
"@
        $rNew.ExitCode | Should -Be 0 -Because $rNew.Output
        Test-Path -LiteralPath $holdFile | Should -BeFalse
    }
}

Describe '11. Track B Layer 3 & Layer 4 Automation Runbooks' {
    BeforeAll {
        $script:DeadlineScript = Join-Path $script:AutomationDir 'Invoke-AvdBenchmarkDeadline.ps1'
        $script:GuardStopScript = Join-Path $script:AutomationDir 'Invoke-AvdBenchmarkGuardStop.ps1'
    }

    It 'Layer 3 rejects rg-avdbm-guard/non-ARM IDs and preserves RGs (deallocated) with exit 3 on export failure' {
        $dir = Join-Path $TestDrive 'layer3'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $badGuardRg = '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-avdbm-guard'

        $rGuard = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:DeadlineScript)' -BatchId 'b20261226-1800-wave1' -GroupId 'g1-density' -RegisteredResourceGroupIds @('$badGuardRg') -GuardStorageAccountName 'stavdbmguard' -GuardSubscriptionId '11111111-1111-1111-1111-111111111111'
"@
        $rGuard.ExitCode | Should -Not -Be 0

        $batchRg = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/avd-bm-batch-01'
        $deallocFlag = Join-Path $dir 'dealloc.flag'
        $deleteFlag = Join-Path $dir 'deleted.flag'

        $rPreserve = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:DeadlineScript)' -BatchId 'b20261226-1800-wave1' -GroupId 'g1-density' -RegisteredResourceGroupIds @('$batchRg') -GuardStorageAccountName 'stavdbmguard' -GuardSubscriptionId '11111111-1111-1111-1111-111111111111' -MockComputeOperator { Set-Content -LiteralPath '$deallocFlag' -Value 'deallocated' } -MockArtifactExporter { throw 'storage unreachable' } -MockRgDeleter { Set-Content -LiteralPath '$deleteFlag' -Value 'deleted' }
"@
        $rPreserve.ExitCode | Should -Be 3 -Because $rPreserve.Output
        Test-Path -LiteralPath $deallocFlag | Should -BeTrue
        Test-Path -LiteralPath $deleteFlag | Should -BeFalse
    }

    It 'Layer 4 stop-only guard retries 409 ContainerGroupTransitioning and exits 1 when exhausted without deleting' {
        $rRetryOk = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$attempt = 0
& '$($script:GuardStopScript)' -SubscriptionId '22222222-2222-2222-2222-222222222222' -ResourceGroupName 'rg-avdbm-runner-g1' -ContainerGroupName 'cg-g1' -MaxRetries 4 -BaseDelaySeconds 1 -SleepFn { param(`$s) } -MockStopInvoker { `$script:attempt++; if (`$script:attempt -lt 3) { return @{ statusCode = 409; code = 'ContainerGroupTransitioning' } }; return @{ statusCode = 200; code = 'Stopped' } }
"@
        $rRetryOk.ExitCode | Should -Be 0 -Because $rRetryOk.Output

        $rExhausted = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:GuardStopScript)' -SubscriptionId '22222222-2222-2222-2222-222222222222' -ResourceGroupName 'rg-avdbm-runner-g1' -ContainerGroupName 'cg-g1' -MaxRetries 3 -BaseDelaySeconds 1 -SleepFn { param(`$s) } -MockStopInvoker { return @{ statusCode = 409; code = 'ContainerGroupTransitioning' } }
"@
        $rExhausted.ExitCode | Should -Be 1
    }
}

Describe '12. Allowlisted In-Batch Redactor & Archive Scanner' {
    It 'Scrubs canary secrets across UTF-8, UTF-16LE, UTF-16BE, KQL, and ACI stdout' {
        $upn = @('benchuser', 'contoso.com') -join '@'
        $ip4 = @('192', '0', '2', '42') -join '.'
        $ip6 = @('2001', 'db8', '0', '0', '0', '0', '0', '1') -join ':'
        $guid = @('11111111', '2222', '3333', '4444', '555555555555') -join '-'
        $sid = @('S', '1', '5', '21', '100', '200', '300', '1001') -join '-'
        $unc = @('', '', 'fs01', 'profiles', 'alice') -join [char]92
        $winUser = @('C:', 'Users', 'alice', 'AppData') -join [char]92
        $sas = '?sv=2023-01-03&se=2026-12-27T00%3A00%3A00Z&sig=AbCdEf123456%3D'
        $encSas = '?sv%3D2022-11-02%26sig%3D' + 'abc%252Bdef%253D'
        $uncWithSpaces = @('', '', ('srv01.contoso.onmicrosoft.' + 'us'), 'share with spaces', 'sub.dir', 'a.vhdx') -join [char]92
        $quotedUnc = '"' + (@('', '', 'fs01', 'My Share', 'alice', 'v.vhdx') -join [char]92) + '"'
        $jwt = 'eyJhbGciOiJIUzI1NiJ9.' + 'eyJzdWIiOiJ0ZXN0In0.' + 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
        $pem = ('-----BEGIN PRIVATE ' + 'KEY-----') + "`nAAAA`n" + ('-----END PRIVATE ' + 'KEY-----')
        $acctKey = 'AccountKey=' + 'dGVzdC1rZXktMDAwMQ=='
        $dns = @('stlab01', 'blob', 'core', 'usgovcloudapi', 'net') -join '.'

        $rawText = "upn=$upn ip=$ip4 ip6=$ip6 guid=$guid sid=$sid unc=$unc unc2=$uncWithSpaces unc3=$quotedUnc path=$winUser $sas $encSas jwt=$jwt $pem $acctKey dns=$dns"
        $redacted = Protect-RunnerRedactedText -Text $rawText
        foreach ($canary in @($upn, $ip4, $guid, $sid, 'alice', 'fs01', 'srv01', 'share with spaces', 'My Share', 'a.vhdx', 'v.vhdx', 'AbCdEf123456', 'abc%252Bdef%253D', 'eyJhbGciOiJIUzI1NiJ9', 'dGVzdC1rZXktMDAwMQ==', 'usgovcloudapi')) {
            $redacted | Should -Not -Match ([regex]::Escape($canary))
        }

        foreach ($enc in @(
            [System.Text.UTF8Encoding]::new($false),
            [System.Text.UnicodeEncoding]::new($false, $true),
            [System.Text.UnicodeEncoding]::new($true, $true)
        )) {
            $cleanBytes = $enc.GetBytes($redacted)
            { Test-RunnerRedactedBytes -Bytes $cleanBytes -ContextLabel 'clean-check' } | Should -Not -Throw

            $dirtyBytes = $enc.GetBytes($rawText)
            { Test-RunnerRedactedBytes -Bytes $dirtyBytes -ContextLabel 'dirty-check' } | Should -Throw
        }
    }

    It 'Allowlists extensions, drops screenshots/binaries, unpacks nested zip/gz, and fails closed on scanner crash' {
        $src = Join-Path $TestDrive 'redact-src'
        $out = Join-Path $TestDrive 'redact-out'
        $nestedWork = Join-Path $TestDrive 'redact-work'
        New-Item -ItemType Directory -Path $src, $nestedWork -Force | Out-Null

        $canaryEmail = @('secretuser', 'contoso.com') -join '@'
        Write-Utf8NoBomFile -Path (Join-Path $src 'summary.json') -Content "{`"note`":`"$canaryEmail`"}"
        Write-Utf8NoBomFile -Path (Join-Path $src 'query.kql') -Content "// host $canaryEmail`nWVDConnections | count"
        [System.IO.File]::WriteAllBytes((Join-Path $src 'capture.png'), [byte[]]@(0x89, 0x50, 0x4E, 0x47))
        [System.IO.File]::WriteAllBytes((Join-Path $src 'unknown.bin'), [byte[]]@(1, 2, 3, 4))

        $innerLog = Join-Path $nestedWork 'inner.log'
        Write-Utf8NoBomFile -Path $innerLog -Content "inner line for $canaryEmail"
        $gzPath = Join-Path $nestedWork 'inner.log.gz'
        $gzStream = [System.IO.File]::Create($gzPath)
        try {
            $gzip = [System.IO.Compression.GZipStream]::new($gzStream, [System.IO.Compression.CompressionMode]::Compress)
            try {
                $inBytes = [System.Text.Encoding]::UTF8.GetBytes("gzip line for $canaryEmail")
                $gzip.Write($inBytes, 0, $inBytes.Length)
            } finally {
                $gzip.Dispose()
            }
        } finally {
            $gzStream.Dispose()
        }
        $zipPath = Join-Path $src 'bundle.zip'
        Compress-Archive -Path $innerLog, $gzPath -DestinationPath $zipPath -Force

        $res = Invoke-RunnerArchiveRedaction -SourceDirectory $src -OutputDirectory $out
        $res | Should -Not -BeNullOrEmpty
        Test-Path -LiteralPath (Join-Path $out 'summary.json') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $out 'query.kql') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $out 'capture.png') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $out 'unknown.bin') | Should -BeFalse

        $allOutText = (Get-ChildItem -LiteralPath $out -Recurse -File | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw }) -join "`n"
        $allOutText | Should -Not -Match ([regex]::Escape($canaryEmail))

        $crashOut = Join-Path $TestDrive 'redact-crash-out'
        { Invoke-RunnerArchiveRedaction -SourceDirectory $src -OutputDirectory $crashOut -ScannerHook { throw 'scanner crashed' } } | Should -Throw
        $remaining = if (Test-Path -LiteralPath $crashOut) { @(Get-ChildItem -LiteralPath $crashOut -Recurse -File) } else { @() }
        $remaining.Count | Should -Be 0

        $corruptSrc = Join-Path $TestDrive 'redact-corrupt'
        $corruptOut = Join-Path $TestDrive 'redact-corrupt-out'
        New-Item -ItemType Directory -Path $corruptSrc -Force | Out-Null
        [System.IO.File]::WriteAllBytes((Join-Path $corruptSrc 'broken.zip'), [byte[]]@(0x50, 0x4B, 0x00, 0x00))
        { Invoke-RunnerArchiveRedaction -SourceDirectory $corruptSrc -OutputDirectory $corruptOut } | Should -Throw
    }

    It 'Preserves unquoted JSON boolean and null literals while redacting quoted and unquoted secrets' {
        $rawJson = '{"noWinlogonPassword":true,"hasSecret":false,"clientSecret":null,"password":"real-secret-value","quotedTruePassword":"true","ok":true}'
        $redactedJson = Protect-RunnerRedactedText -Text $rawJson
        $parsed = $redactedJson | ConvertFrom-Json
        $parsed.noWinlogonPassword | Should -BeTrue
        $parsed.hasSecret | Should -BeFalse
        ($null -eq $parsed.clientSecret) | Should -BeTrue
        $parsed.ok | Should -BeTrue
        $parsed.password | Should -Be '<secret>'
        $parsed.quotedTruePassword | Should -Be '<secret>'
        $redactedJson | Should -Not -Match 'real-secret-value'

        { Test-RunnerRedactedBytes -Bytes ([System.Text.UTF8Encoding]::new($false).GetBytes($redactedJson)) -ContextLabel 'json-bool-null-check' } | Should -Not -Throw

        $unquotedSecrets = 'password=trueSecret123 password=SuperSecret! AccountKey=dGVzdC1rZXktMDAwMQ=='
        $redactedUnquoted = Protect-RunnerRedactedText -Text $unquotedSecrets
        $redactedUnquoted | Should -Be 'password=<secret> password=<secret> AccountKey=<secret>'
    }
}

Describe '13. Portable Toolchain, Help Parity, Encoding & Untouched-File Hygiene' {
    It 'Compiles infra/guard/*.bicep cleanly with zero hardcoded commercial endpoints' {
        $bicepBin = Get-PortableBicepPath
        $bicepBin | Should -Not -BeNullOrEmpty -Because 'bicep CLI must resolve on PATH or ~/.azure/bin'

        foreach ($rel in @(
            'infra/guard/main.bicep',
            'infra/guard/runner-target.bicep',
            'infra/guard/modules/rg-role-assignment.bicep',
            'infra/guard/modules/rg-policy-assignment.bicep'
        )) {
            $full = Join-Path $script:RepoRoot $rel
            Test-Path -LiteralPath $full | Should -BeTrue
            $raw = Get-Content -LiteralPath $full -Raw
            $raw | Should -Not -Match 'core\.windows\.net|vault\.azure\.net|management\.azure\.com|opinsights\.azure\.com|wvd\.microsoft\.com|azurecr\.io|azurewebsites\.net|database\.windows\.net|servicebus\.windows\.net|cloudapp\.azure\.com'
            $null = & $bicepBin build $full --stdout
            $LASTEXITCODE | Should -Be 0 -Because "bicep build failed for $rel"
        }
    }

    It 'Emits valid nested deployment schemas and resourceGroups IDs from runner-target.bicep' {
        $bicepBin = Get-PortableBicepPath
        $bicepBin | Should -Not -BeNullOrEmpty -Because 'bicep CLI must resolve on PATH or ~/.azure/bin'

        $rtPath = Join-Path $script:RepoRoot 'infra/guard/runner-target.bicep'
        $raw = Get-Content -LiteralPath $rtPath -Raw
        $raw | Should -Not -Match "subscriptionResourceId\(\s*'Microsoft\.Resources/subscriptions/resourceGroups'"

        $compiledText = (& $bicepBin build $rtPath --stdout) -join "`n"
        $LASTEXITCODE | Should -Be 0 -Because 'bicep build failed for infra/guard/runner-target.bicep'
        $compiledText | Should -Not -Match "subscriptionResourceId\('Microsoft\.Resources/subscriptions/resourceGroups'"

        $compiled = $compiledText | ConvertFrom-Json -Depth 64
        $nested = @($compiled.resources | Where-Object { $_.type -eq 'Microsoft.Resources/deployments' })
        $nested.Count | Should -BeGreaterOrEqual 1
        foreach ($dep in $nested) {
            $schemaVal = $dep.properties.template.'$schema'
            $schemaVal | Should -Not -BeNullOrEmpty -Because "Nested deployment '$($dep.name)' must include template `$schema"
        }
    }

    It 'Constrains main.bicep ABAC noBlobDeleteCondition to Storage Blob Data Contributor dataActions and supports automationLocation' {
        $mainPath = Join-Path $script:RepoRoot 'infra/guard/main.bicep'
        $raw = Get-Content -LiteralPath $mainPath -Raw

        $condMatch = [regex]::Match($raw, "(?m)^var\s+noBlobDeleteCondition\s*=\s*'(.+)'\s*$")
        $condMatch.Success | Should -BeTrue -Because 'main.bicep must declare var noBlobDeleteCondition'
        $condExpr = $condMatch.Groups[1].Value

        $allowedDataActions = @(
            'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete',
            'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read',
            'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write',
            'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/move/action',
            'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action'
        )
        $actionMatches = @([regex]::Matches($condExpr, "ActionMatches\{\\'([^']+)\\'\}") | ForEach-Object { $_.Groups[1].Value })
        $actionMatches.Count | Should -BeGreaterOrEqual 1
        foreach ($act in $actionMatches) {
            ($allowedDataActions -contains $act) | Should -BeTrue -Because "Action '$act' is not in Storage Blob Data Contributor dataActions"
        }
        $actionMatches | Should -Contain 'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete'
        $condExpr | Should -Not -Match 'permanentDelete/action'
        $condExpr | Should -Not -Match 'deleteBlobVersion/action'

        $raw | Should -Match '(?m)^param\s+automationLocation\s+string\s*=\s*location\s*$'
        $raw | Should -Match '(?s)resource\s+runsAutomationAccount\s+.*?location:\s*automationLocation'
        $raw | Should -Match '(?s)resource\s+guardAutomationAccount\s+.*?location:\s*automationLocation'
    }

    It 'Grants detached-logs RBAC to operator and runsAutomationAccount and keeps public network access opt-in in main.bicep' {
        $mainPath = Join-Path $script:RepoRoot 'infra/guard/main.bicep'
        $raw = Get-Content -LiteralPath $mainPath -Raw

        $raw | Should -Match '(?m)^param\s+allowCloudAutomationAndLocalAccess\s+bool\s*=\s*false\s*$'
        $raw | Should -Match "publicNetworkAccess:\s*\(allowCloudAutomationAndLocalAccess \|\| !empty\(allowedSubnetIds\)\) \? 'Enabled' : 'Disabled'"
        $raw | Should -Match "defaultAction:\s*allowCloudAutomationAndLocalAccess \? 'Allow' : 'Deny'"
        $raw | Should -Match '(?s)resource\s+operatorDetachedLogsRbac\s+.*?scope:\s*detachedLogsContainer.*?principalId:\s*operatorObjectId'
        $raw | Should -Match '(?s)resource\s+runsDetachedLogsAbacRbac\s+.*?scope:\s*detachedLogsContainer.*?principalId:\s*runsAutomationAccount\.identity\.principalId.*?conditionVersion:\s*''2\.0''.*?condition:\s*noBlobDeleteCondition'

        $bicepBin = Get-PortableBicepPath
        $bicepBin | Should -Not -BeNullOrEmpty -Because 'bicep CLI must resolve on PATH or ~/.azure/bin'
        $null = & $bicepBin build $mainPath --stdout
        $LASTEXITCODE | Should -Be 0 -Because 'bicep build failed for infra/guard/main.bicep'
    }

    It 'Passes bash -n, strictly LF line endings, and hardened contract checks on scripts/runner/entrypoint.sh' {
        $entryPath = Join-Path $script:RunnerDir 'entrypoint.sh'
        Test-Path -LiteralPath $entryPath | Should -BeTrue
        $bytes = [System.IO.File]::ReadAllBytes($entryPath)
        ($bytes -contains 0x0D) | Should -BeFalse -Because 'entrypoint.sh must have strictly LF line endings'
        $hasUtf8Bom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
        $hasUtf8Bom | Should -BeFalse

        $text = [System.Text.Encoding]::UTF8.GetString($bytes)
        $text | Should -Match 'GIT_CONFIG_NOSYSTEM=1'
        $text | Should -Match 'T_KILL_SECONDS'
        $text | Should -Match 'deadline-terminated'

        $bashBin = Get-PortableBashPath
        $bashBin | Should -Not -BeNullOrEmpty -Because 'bash must resolve on Git Bash (Windows) or PATH'
        & $bashBin -n $entryPath
        $LASTEXITCODE | Should -Be 0
    }

    It 'Enforces strict ASCII and UTF-8 no BOM across all scripts/runner files and tests/AvdBenchmarkRunner.Tests.ps1' {
        $queueTestPath = Join-Path $script:RepoRoot 'tests' 'AvdSandboxQueueBatch.Tests.ps1'
        $psFiles = @(Get-ChildItem -Path $script:RunnerDir -Recurse -File -Include '*.ps1', '*.psm1') + @(Get-Item -LiteralPath $script:SelfTestPath) + @(Get-Item -LiteralPath $queueTestPath)
        $psFiles.Count | Should -BeGreaterOrEqual 11
        foreach ($f in $psFiles) {
            $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $hasBom | Should -BeFalse -Because "UTF-8 BOM prohibited in $($f.Name)"
            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            ($text -match '[^\x00-\x7F]') | Should -BeFalse -Because "Non-ASCII char found in $($f.FullName)"
        }
    }

    It 'Enforces AST validity and Check-PsHelpParity rules on all scripts/runner/*.ps1 and exported AvdBenchmarkRunner.psm1 functions' {
        $runnerScripts = @(Get-ChildItem -Path $script:RunnerDir -Recurse -File -Filter '*.ps1' | Sort-Object FullName)
        $runnerScripts.Count | Should -Be 12

        foreach ($s in $runnerScripts) {
            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($s.FullName, [ref]$tokens, [ref]$errors)
            @($errors).Count | Should -Be 0 -Because "AST parse error in $($s.Name)"

            $headerEnd = if ($ast.ParamBlock) { $ast.ParamBlock.Extent.StartOffset } else { $ast.Extent.Text.Length }
            $headerText = $ast.Extent.Text.Substring(0, $headerEnd)
            ($headerText -match '(?m)^[ \t]*#[^\r\n]*\r?\n[ \t]*<#') | Should -BeFalse -Because "Blank line required before <# in $($s.Name)"

            $help = Get-Help -Name $s.FullName -Full
            $synopsis = if ($help.PSObject.Properties['Synopsis'] -and $help.Synopsis) { "$($help.Synopsis)".Trim() } else { '' }
            $synopsis | Should -Not -BeNullOrEmpty -Because "Missing .SYNOPSIS in $($s.Name)"
            $synopsis | Should -Not -Match '\.ps1(\s|$)' -Because "Unparsed .SYNOPSIS in $($s.Name)"

            $declared = @()
            if ($ast.ParamBlock -and $ast.ParamBlock.Parameters) {
                $declared = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
            }
            $rawDocParams = @([regex]::Matches($headerText, '(?im)^\s*\.PARAMETER\s+([A-Za-z0-9_]+)') | ForEach-Object { $_.Groups[1].Value })
            foreach ($name in $declared) {
                ($rawDocParams -contains $name) | Should -BeTrue -Because "Missing .PARAMETER $name in $($s.Name)"
            }
            foreach ($docParam in $rawDocParams) {
                ($declared -contains $docParam) | Should -BeTrue -Because "Orphaned .PARAMETER $docParam in $($s.Name)"
            }
        }

        foreach ($modPath in @($script:RunnerModulePath, (Join-Path $script:RunnerDir 'AvdBenchmarkAzureHandlers.psm1'), (Join-Path $script:RunnerDir 'GuardBackendAdapter.psm1'))) {
            $modTokens = $null
            $modErrors = $null
            $modAst = [System.Management.Automation.Language.Parser]::ParseFile($modPath, [ref]$modTokens, [ref]$modErrors)
            @($modErrors).Count | Should -Be 0 -Because "AST parse error in $modPath"
            Import-Module -Name $modPath -Global -Force -ErrorAction Stop
            $modBaseName = [System.IO.Path]::GetFileNameWithoutExtension($modPath)
            $exportedNames = @((Get-Module -Name $modBaseName).ExportedFunctions.Keys)
            if ($modBaseName -in @('AvdBenchmarkRunner', 'AvdBenchmarkAzureHandlers')) {
                $exportedNames.Count | Should -BeGreaterOrEqual 11
            }
            else {
                $exportedNames.Count | Should -BeGreaterOrEqual 1
            }

            $fnAsts = $modAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
            $fnByName = @{}
            foreach ($fn in $fnAsts) { $fnByName[$fn.Name] = $fn }

            foreach ($fnName in $exportedNames) {
                $fnByName.ContainsKey($fnName) | Should -BeTrue -Because "Exported function $fnName AST missing in $modBaseName"
                $fnAst = $fnByName[$fnName]
                $help = Get-Help -Name $fnName -Full
                $synopsis = if ($help.PSObject.Properties['Synopsis'] -and $help.Synopsis) { "$($help.Synopsis)".Trim() } else { '' }
                $synopsis | Should -Not -BeNullOrEmpty -Because "Missing .SYNOPSIS for exported function $fnName"

                $declared = @()
                if ($fnAst.Body.ParamBlock -and $fnAst.Body.ParamBlock.Parameters) {
                    $declared = @($fnAst.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
                }
                $rawDocParams = @([regex]::Matches($fnAst.Extent.Text, '(?im)^\s*\.PARAMETER\s+([A-Za-z0-9_]+)') | ForEach-Object { $_.Groups[1].Value })
                foreach ($name in $declared) {
                    ($rawDocParams -contains $name) | Should -BeTrue -Because "Missing .PARAMETER $name in $fnName"
                }
                foreach ($docParam in $rawDocParams) {
                    ($declared -contains $docParam) | Should -BeTrue -Because "Orphaned .PARAMETER $docParam in $fnName"
                }
            }
        }
        Import-Module -Name $script:RunnerModulePath -Global -Force -ErrorAction Stop
    }

    It 'Leaves pinned and deferred files untouched (benchmark-result, PINS.json, sbom.spdx.json)' {
        $pins = Read-RunnerJsonSafe -Path (Join-Path $script:RepoRoot 'PINS.json')
        $pins['release'] | Should -Be 'v5.5.0'
        $schemaRel = $pins['artifacts']['schema']
        $actualSchemaHash = Get-RunnerSha256Hex -Path (Join-Path $script:RepoRoot $schemaRel)
        $actualSchemaHash | Should -Be $pins['hashes'][$schemaRel]

        $protected = @(
            'contracts/benchmark-result.schema.json',
            'PINS.json',
            'sbom.spdx.json'
        )
        $dirty = @(& git -C $script:RepoRoot status --porcelain -- @protected)
        $dirty.Count | Should -Be 0 -Because "Protected files must have zero uncommitted edits: $($dirty -join '; ')"

        $hasOriginMain = $false
        $null = & git -C $script:RepoRoot rev-parse --verify origin/main 2>$null
        if ($LASTEXITCODE -eq 0) { $hasOriginMain = $true }
        if ($hasOriginMain) {
            $diffFiles = @(& git -C $script:RepoRoot diff --name-only origin/main -- @protected)
            $diffFiles.Count | Should -Be 0 -Because "Protected files must not differ from origin/main: $($diffFiles -join '; ')"
        }
    }
}

Describe '14. Option 2 Wave 2 Runner Contracts, Live Handlers, G4 Reaper & Bicep' {
    BeforeAll {
        $script:HandlersModulePath = Join-Path $script:RunnerDir 'AvdBenchmarkAzureHandlers.psm1'
        $script:EngineScript = Join-Path $script:RunnerDir 'Invoke-AvdBenchmarkBatch.ps1'
        $script:StartScript = Join-Path $script:RunnerDir 'Start-AvdDetachedRun.ps1'
        $script:CompleteScript = Join-Path $script:RunnerDir 'Complete-AvdDetachedRun.ps1'
        $script:DeadlineScript = Join-Path $script:AutomationDir 'Invoke-AvdBenchmarkDeadline.ps1'
        $script:NewBatchScript = Join-Path $script:RunnerDir 'New-AvdBenchmarkBatch.ps1'
        $script:EnrollScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Enroll-AvdAutomatedHostMtls.ps1'
        if (Test-Path -LiteralPath $script:HandlersModulePath) {
            Import-Module -Name $script:HandlersModulePath -Global -Force -ErrorAction Stop
        }
        Import-Module -Name $script:RunnerModulePath -Global -Force -ErrorAction Stop
    }

    It 'Validates ParameterSet ASTs on Start-AvdDetachedRun, Enroll-AvdAutomatedHostMtls, and -UseLiveAzureHandlers flags' {
        foreach ($runnerPath in @($script:EngineScript, $script:StartScript, $script:CompleteScript)) {
            $cmdInfo = Get-Command -Name $runnerPath
            $cmdInfo.Parameters.ContainsKey('UseLiveAzureHandlers') | Should -BeTrue -Because "$runnerPath must declare -UseLiveAzureHandlers"
            $cmdInfo.Parameters['UseLiveAzureHandlers'].SwitchParameter | Should -BeTrue
        }

        $startInfo = Get-Command -Name $script:StartScript
        foreach ($optParam in @('Layer3Armer', 'Layer4Armer', 'AciLauncher', 'HeartbeatPoller')) {
            $pMeta = $startInfo.Parameters[$optParam]
            $pMeta | Should -Not -BeNullOrEmpty
            $isMand = @($pMeta.Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] -and $_.Mandatory }).Count -gt 0
            $isMand | Should -BeFalse -Because "$optParam must be optional so -UseLiveAzureHandlers can supply defaults"
        }

        # Start-AvdDetachedRun fails closed when -UseLiveAzureHandlers is omitted and any of the 4 handlers is null
        $dir = Join-Path $TestDrive 'start-missing-handlers'
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $gatePath = Join-Path $dir 'gate.json'
        $now = [datetimeoffset]::Parse('2026-12-26T18:10:00Z')
        Write-Utf8NoBomFile -Path $gatePath -Content (@{
            schema = 'avd-detached-gate/v1'; batchId = $b['batchId']; groupId = 'g1-density'; batchHash = $b['batchHash']
            issuedAtUtc = $now.AddMinutes(-5).ToString('o'); expiresAtUtc = $now.AddHours(23).ToString('o'); passed = $true; checks = @{}
        } | ConvertTo-Json -Depth 4)
        $rNoHandlers = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:StartScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GateFile '$gatePath' -GroupId 'g1-density' -VnetSubnetId '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet/subnets/aci' -DnsNameServers @('10.0.0.2') -LiveHealthQuotaState `$quota -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rNoHandlers.ExitCode | Should -Not -Be 0
        $rNoHandlers.Output | Should -Match 'Layer3Armer'

        $enrollInfo = Get-Command -Name $script:EnrollScript
        ($enrollInfo.ParameterSets | Where-Object { $_.Name -eq 'Enroll' }) | Should -Not -BeNullOrEmpty
        ($enrollInfo.ParameterSets | Where-Object { $_.Name -eq 'Purge' }) | Should -Not -BeNullOrEmpty
    }

    It 'Enforces Step A Config-legal params, deploy-config/v2 + CustomerManagedHSM rejection, Step B handoffs, and Step D.5 Teardown without -FederalAvdPath' {
        $dir = Join-Path $TestDrive 'step-abd5'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $sutCfgPath = Join-Path $dir 'sut-config.json'
        $mockDeployPath = Join-Path $dir 'Mock-FederalAvdDeploy.ps1'
        $capturedPath = Join-Path $dir 'captured-deploy-calls.jsonl'
        $artDir = Join-Path $dir 'artifacts'
        $manPath = Join-Path $dir 'manifest.json'
        New-Item -ItemType Directory -Path $artDir -Force | Out-Null

        Write-Utf8NoBomFile -Path $mockDeployPath -Content @"
param(
    [string]`$ConfigFile,
    [switch]`$Unattended,
    [decimal]`$ApproveEstimate,
    [string]`$ApproveEstimateDigest,
    [string]`$GoBatchRef,
    [string]`$OutputPath,
    [string]`$FederalAvdPath,
    [switch]`$Teardown,
    [string]`$Resume,
    [string]`$TenantId,
    [string[]]`$ApprovedSubscriptions,
    [switch]`$Execute,
    [switch]`$DiscardLastCopy
)
`$entry = [ordered]@{
    mode = if (`$Teardown) { 'teardown' } else { 'config' }
    hasFederalAvdPath = (-not [string]::IsNullOrWhiteSpace(`$FederalAvdPath))
    outputPath = `$OutputPath
    configFile = `$ConfigFile
    unattended = [bool]`$Unattended
    resume = `$Resume
    tenantId = `$TenantId
    execute = [bool]`$Execute
    discardLastCopy = [bool]`$DiscardLastCopy
} | ConvertTo-Json -Compress
[System.IO.File]::AppendAllText('$($capturedPath.Replace("'", "''"))', `$entry + "`n", [System.Text.UTF8Encoding]::new(`$false))
if (-not `$Teardown) {
    New-Item -ItemType Directory -Path `$OutputPath -Force | Out-Null
    `$cp = @{ createdResourceGroups = @('/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-avd-lab-01') } | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText((Join-Path `$OutputPath 'deploy-checkpoint.json'), `$cp, [System.Text.UTF8Encoding]::new(`$false))
    `$handoff = @{
        schema = 'federalavd-handoff/v1'
        exportMode = 'local-attach'
        path = 'automated'
        cloud = 'commercial'
        identitySolution = 'ADDS'
        isLab = `$true
        outputs = @{
            hostPoolResourceId = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-avd-lab-01/providers/Microsoft.DesktopVirtualization/hostPools/hp-lab'
            hostResourceGroupId = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-avd-lab-01'
            createdResourceGroups = @('/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-avd-lab-01')
            logAnalyticsWorkspaceResourceId = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-avd-lab-01/providers/Microsoft.OperationalInsights/workspaces/la-lab'
        }
    } | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText((Join-Path `$OutputPath 'federalavd-handoff-local-attach.json'), `$handoff, [System.Text.UTF8Encoding]::new(`$false))
}
exit 0
"@

        $sutCfg = [ordered]@{
            schema = 'deploy-config/v2'
            path = 'automated'
            labRunId = 'lab-run-v2-01'
            tenantId = '66666666-6666-6666-6666-666666666666'
            targetSubscriptionId = '22222222-2222-2222-2222-222222222222'
            approvedSubscriptions = @('22222222-2222-2222-2222-222222222222')
            isLab = $true
            keyManagementDisks = 'CustomerManaged'
            fslogixKeyManagementStorage = 'PlatformManaged'
        }
        Write-Utf8NoBomFile -Path $sutCfgPath -Content ($sutCfg | ConvertTo-Json -Depth 6)
        $cfgDigest = Get-RunnerSha256Hex -Path $sutCfgPath

        $chain = [ordered]@{
            deployConfigDigest = $cfgDigest
            sutEstimateDigest  = '2' * 64
            avdOpsCommit       = '3' * 40
            labRunId           = 'lab-run-v2-01'
            optInLabRgTeardown = $true
        }
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci' -LifecycleChain $chain
        $b['writtenCostEstimate']['sutEstimateUsd'] = 12.34
        $b['writtenCostEstimate']['totalCeilingUsd'] = [Math]::Round([decimal]$b['writtenCostEstimate']['totalCeilingUsd'] + 12.34, 2)
        $digs = Get-RunnerBatchDigests -BatchObject $b
        $b['batchEstimateDigest'] = $digs.BatchEstimateDigest
        $b['batchHash'] = $digs.BatchHash
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b

        $outDir = Join-Path $dir 'run-out'
        $rOk = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:EngineScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RequireUnattended -SutConfigPath '$sutCfgPath' -FederalAvdPath 'C:\nonexistent-fedavd-ref' -FederalAvdDeployScript '$mockDeployPath' -TenantId '66666666-6666-6666-6666-666666666666' -ApprovedSubscriptions @('22222222-2222-2222-2222-222222222222') -OutputPath '$outDir' -ManifestOutputPath '$manPath' -RedactedArtifactDir '$artDir' -ClaimHandler { `$true } -WorkloadExecutor { param(`$ctx) if (`$ctx['handoffMetadata']['hostPoolManagement'] -ne 'automated') { throw 'handoff mismatch' }; Set-Content -LiteralPath (Join-Path '$artDir' 'out.json') -Value '{"ok":true}' -Encoding utf8; @{ exitCode = 0 } } -SutUninstaller { `$true } -SutDeallocator { `$true } -KqlCollector { @{ WVDConnections = 'r1' } } -ResourceGraphDiffer { @{ leftovers = @() } } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z')) | Out-Null
"@
        $rOk.ExitCode | Should -Be 0 -Because $rOk.Output
        $calls = @(Get-Content -LiteralPath $capturedPath | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable })
        $calls.Count | Should -Be 2
        $calls[0]['mode'] | Should -Be 'config'
        $calls[0]['hasFederalAvdPath'] | Should -BeTrue
        $calls[0]['outputPath'] | Should -Be (Join-Path $outDir 'federalavd-deploy')
        $calls[1]['mode'] | Should -Be 'teardown'
        $calls[1]['hasFederalAvdPath'] | Should -BeFalse -Because 'Step D.5 Teardown ParameterSet forbids -FederalAvdPath'
        $calls[1]['outputPath'] | Should -Be (Join-Path $outDir 'federalavd-deploy')
        $calls[1]['execute'] | Should -BeTrue
        $calls[1]['discardLastCopy'] | Should -BeTrue

        $man = Read-RunnerJsonSafe -Path $manPath
        $man['redactedArtifactSha256'] | Should -Match '^[0-9a-f]{64}$'
        $man['kqlRedactedSha256'] | Should -Match '^[0-9a-f]{64}$'

        # Reject CustomerManagedHSM across poc/standard/automated & wrong schema deploy-config/v1
        foreach ($badCase in @(
            @{ path = 'poc'; kmd = 'CustomerManagedHSM'; fsk = 'PlatformManaged'; schema = 'deploy-config/v2' },
            @{ path = 'standard'; kmd = 'PlatformManaged'; fsk = 'CustomerManagedHSM'; schema = 'deploy-config/v2' },
            @{ path = 'automated'; kmd = 'CustomerManagedHSM'; fsk = 'PlatformManaged'; schema = 'deploy-config/v2' },
            @{ path = 'automated'; kmd = 'CustomerManaged'; fsk = 'PlatformManaged'; schema = 'deploy-config/v1' }
        )) {
            $badCfgPath = Join-Path $dir "bad-$($badCase.path)-$($badCase.schema -replace '/','_').json"
            $badCfg = [ordered]@{
                schema                      = $badCase.schema
                path                        = $badCase.path
                labRunId                    = 'lab-run-v2-01'
                tenantId                    = '66666666-6666-6666-6666-666666666666'
                targetSubscriptionId        = '22222222-2222-2222-2222-222222222222'
                approvedSubscriptions       = @('22222222-2222-2222-2222-222222222222')
                isLab                       = $true
                keyManagementDisks          = $badCase.kmd
                fslogixKeyManagementStorage = $badCase.fsk
            }
            Write-Utf8NoBomFile -Path $badCfgPath -Content ($badCfg | ConvertTo-Json -Depth 6)
            $badDig = Get-RunnerSha256Hex -Path $badCfgPath
            $bBad = New-SyntheticBatchSpec -ExecutionMode 'detached-aci' -LifecycleChain @{
                deployConfigDigest = $badDig; sutEstimateDigest = '2' * 64; avdOpsCommit = '3' * 40; labRunId = 'lab-run-v2-01'; optInLabRgTeardown = $true
            }
            $badDir = Join-Path $dir "badrun-$($badCase.path)-$($badCase.schema -replace '/','_')"
            $badInp = New-CleanGateInputs -RootDir $badDir -Batch $bBad
            $rBad = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:EngineScript)' -BatchFile '$($badInp.BatchPath)' -ApprovalFile '$($badInp.ApprovalPath)' -GroupId 'g1-density' -RequireUnattended -SutConfigPath '$badCfgPath' -FederalAvdDeployScript '$mockDeployPath' -TenantId '66666666-6666-6666-6666-666666666666' -ApprovedSubscriptions @('22222222-2222-2222-2222-222222222222') -ClaimHandler { `$true } -WorkloadExecutor { @{ exitCode = 0 } } -TeardownExecutor { `$true } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
            $rBad.ExitCode | Should -Not -Be 0 -Because "Expected rejection for $($badCase | ConvertTo-Json -Compress)"
        }

        # Resolve-RunnerHandoffMetadata supports both federalavd-handoff/v1 and avd-federalavd-handoff/v1
        $metaOnly = [ordered]@{
            schema                 = 'avd-federalavd-handoff/v1'
            cloud                  = 'commercial'
            hostPoolManagement     = 'standard'
            poolType               = 'pooled'
            identitySolution       = 'ActiveDirectoryDomainServices'
            fslogixContainerType   = 'ProfileContainer'
            fslogixStorageService  = 'AzureFiles'
            securityType           = 'TrustedLaunch'
            diskEncryption         = 'pmk'
            avdPublicNetworkAccess = 'Enabled'
            monitoringTopology     = 'single-subscription'
            amplsPrivateMonitoring = $false
            stigBaseline           = 'none'
            osOptimizer            = 'none'
            vmSku                  = 'Standard_D4s_v5'
            osDiskType             = 'Premium_LRS'
            airGapped              = $false
        }
        $normMeta = Resolve-RunnerHandoffMetadata -Handoff $metaOnly -ContractRoot $script:RepoRoot
        $normMeta['hostPoolManagement'] | Should -Be 'standard'
        { Resolve-RunnerHandoffMetadata -Handoff $metaOnly -ContractRoot $script:RepoRoot -RequireLocalAttach } | Should -Throw
    }

    It 'Enforces -UseLiveAzureHandlers context/endpoint drift fail-closed and zero hardcoded commercial endpoints' {
        $handlerRaw = Get-Content -LiteralPath $script:HandlersModulePath -Raw
        $handlerRaw | Should -Not -Match 'core\.windows\.net|vault\.azure\.net|opinsights\.azure\.com|api\.loganalytics\.io|management\.azure\.com|storage\.azure\.com'

        $commCtx = [pscustomobject]@{
            Tenant       = [pscustomobject]@{ Id = '66666666-6666-6666-6666-666666666666' }
            Subscription = [pscustomobject]@{ Id = '22222222-2222-2222-2222-222222222222' }
            Environment  = [pscustomobject]@{
                Name                             = 'AzureCloud'
                ResourceManagerUrl               = 'https://management.azure.com/'
                StorageEndpointSuffix            = 'core.windows.net'
                AzureKeyVaultDnsSuffix           = 'vault.azure.net'
                AzureOperationalInsightsEndpoint = 'https://api.loganalytics.io/v1'
            }
        }
        $ep = Resolve-AvdCloudEndpoints -CloudProfile 'commercial' -StorageAccountName 'stavdbmguard' -Context $commCtx -RepoRoot $script:RepoRoot
        $ep.BlobEndpointSuffix | Should -Be 'blob.core.windows.net'
        $ep.LogAnalyticsApiEndpoint | Should -Be 'https://api.loganalytics.io/v1'

        { Assert-AvdAzureLiveContext -ExpectedTenantId '77777777-7777-7777-7777-777777777777' -CloudProfile 'commercial' -Context $commCtx -RepoRoot $script:RepoRoot } | Should -Throw '*tenant drift*'
        { Assert-AvdAzureLiveContext -ExpectedSubscriptionId '11111111-1111-1111-1111-111111111111' -CloudProfile 'commercial' -Context $commCtx -RepoRoot $script:RepoRoot } | Should -Throw '*subscription drift*'
        { Assert-AvdAzureLiveContext -ApprovedSubscriptions @('11111111-1111-1111-1111-111111111111') -CloudProfile 'commercial' -Context $commCtx -RepoRoot $script:RepoRoot } | Should -Throw '*ApprovedSubscriptions*'
        { Assert-AvdAzureLiveContext -CloudProfile 'usgov' -Context $commCtx -RepoRoot $script:RepoRoot } | Should -Throw '*cloud drift*'

        # Live flag fails closed when Get-AzContext is absent in an isolated PowerShell process
        $dir = Join-Path $TestDrive 'live-ctx-missing'
        $b = New-SyntheticBatchSpec -ExecutionMode 'local'
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $rNoAz = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
function Get-AzContext { return `$null }
& '$($script:EngineScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -UseLiveAzureHandlers -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rNoAz.ExitCode | Should -Not -Be 0
        $rNoAz.Output | Should -Match 'Get-AzContext'
    }

    It 'Enforces runner-target.bicep per-RG deadlineAssignableScopes default, opt-in subscription scope, and teardown API-to-role-action mapping' {
        $bicepBin = Get-PortableBicepPath
        $bicepBin | Should -Not -BeNullOrEmpty
        $rtPath = Join-Path $script:RepoRoot 'infra' 'guard' 'runner-target.bicep'
        $rtRaw = Get-Content -LiteralPath $rtPath -Raw
        $compiledJson = ((& $bicepBin build $rtPath --stdout) -join "`n") | ConvertFrom-Json -Depth 64

        $rtRaw | Should -Match "param\s+enableChainedSubscriptionScope\s+bool\s*=\s*false"
        $rtRaw | Should -Match "var\s+deployChainedDeadlineSubScope\s*=\s*enableChainedSubscriptionScope\s*&&\s*includeChainedFederalAvdTeardown\s*&&\s*\(guardTopology\s*==\s*'two-sub'\s*\|\|\s*allowSingleSubSubscriptionScope\)"
        $rtRaw | Should -Match "var\s+deadlineAssignableScopes\s*=\s*deployChainedDeadlineSubScope\s*\?\s*\[\s*subscription\(\)\.id\s*\]\s*:\s*perRgDeadlineScopes"

        $roleDef = @($compiledJson.resources | Where-Object { $_.type -eq 'Microsoft.Authorization/roleDefinitions' -and $_.properties.roleName -match 'Layer 3' }) | Select-Object -First 1
        $roleDef | Should -Not -BeNullOrEmpty
        $roleDef.properties.assignableScopes | Should -Match 'deadlineAssignableScopes'

        $rtRaw | Should -Match "(?s)var\s+baseDeadlineActions\s*=\s*\[[^\]]*'Microsoft\.Resources/subscriptions/resourceGroups/resources/read'" -Because "runner-target.bicep baseDeadlineActions must include resources/read for Get-AzResource in Invoke-AvdBenchmarkDeadline.ps1"

        $requiredTeardownActions = @(
            'Microsoft.Authorization/locks/read',
            'Microsoft.Authorization/locks/delete',
            'Microsoft.RecoveryServices/vaults/read',
            'Microsoft.RecoveryServices/vaults/delete',
            'Microsoft.DataProtection/backupVaults/read',
            'Microsoft.DataProtection/backupVaults/delete',
            'Microsoft.DataProtection/backupVaults/backupInstances/read',
            'Microsoft.DataProtection/backupVaults/backupInstances/delete',
            'Microsoft.DesktopVirtualization/hostPools/read',
            'Microsoft.DesktopVirtualization/hostPools/delete',
            'Microsoft.DesktopVirtualization/applicationGroups/read',
            'Microsoft.DesktopVirtualization/applicationGroups/delete',
            'Microsoft.DesktopVirtualization/scalingPlans/read',
            'Microsoft.DesktopVirtualization/scalingPlans/delete',
            'Microsoft.DesktopVirtualization/hostPools/sessionHostConfigurations/read',
            'Microsoft.DesktopVirtualization/hostPools/sessionHostConfigurations/delete',
            'Microsoft.DesktopVirtualization/hostPools/sessionHostManagements/read',
            'Microsoft.DesktopVirtualization/hostPools/sessionHostManagements/controlSessionHostProvisioning/action',
            'Microsoft.DesktopVirtualization/hostPools/sessionHostManagements/controlSessionHostUpdate/action',
            'Microsoft.OperationalInsights/workspaces/read',
            'Microsoft.OperationalInsights/workspaces/delete',
            'Microsoft.KeyVault/vaults/read',
            'Microsoft.KeyVault/vaults/delete',
            'Microsoft.KeyVault/locations/deletedVaults/read',
            'Microsoft.KeyVault/locations/deletedVaults/purge/action',
            'Microsoft.KeyVault/managedHSMs/read',
            'Microsoft.KeyVault/managedHSMs/delete',
            'Microsoft.Authorization/policyAssignments/read',
            'Microsoft.Authorization/policyAssignments/delete',
            'Microsoft.Authorization/policyDefinitions/read',
            'Microsoft.Authorization/policyDefinitions/delete'
        )
        foreach ($act in $requiredTeardownActions) {
            $rtRaw | Should -Match ([regex]::Escape($act)) -Because "runner-target.bicep chainedFederalAvdTeardownActions missing '$act'"
        }
        foreach ($invalidAct in @(
            'Microsoft.DesktopVirtualization/hostPools/sessionHostManagement/read',
            'Microsoft.DesktopVirtualization/hostPools/sessionHostManagement/delete'
        )) {
            $rtRaw | Should -Not -Match ([regex]::Escape($invalidAct)) -Because "runner-target.bicep must not reference invalid singular action '$invalidAct'"
        }
    }

    It 'Enforces G4 rg-registry positive ownership, pre-run RG snapshot admission, bounded blobs/chunks, avd-deadline-export/v1 read-back & Step 7.2-7.7 progress' {
        $commCtx = [pscustomobject]@{
            Tenant       = [pscustomobject]@{ Id = '66666666-6666-6666-6666-666666666666' }
            Subscription = [pscustomobject]@{ Id = '22222222-2222-2222-2222-222222222222' }
            Environment  = [pscustomobject]@{
                Name                             = 'AzureCloud'
                ResourceManagerUrl               = 'https://management.azure.com/'
                StorageEndpointSuffix            = 'core.windows.net'
                AzureKeyVaultDnsSuffix           = 'vault.azure.net'
                AzureOperationalInsightsEndpoint = 'https://api.loganalytics.io/v1'
            }
        }

        # Invoke-AvdAzureClaim 201 -> true, 409/412 -> false, 500 -> throw
        (Invoke-AvdAzureClaim -StorageAccountName 'stavdbmguard' -ContainerName 'detached-logs' -BlobName 'b1/g1/claim.json' -ClaimPayload @{ b = 1 } -Context $commCtx -RepoRoot $script:RepoRoot -HttpRequester { param($r) @{ StatusCode = 201 } }) | Should -BeTrue
        (Invoke-AvdAzureClaim -StorageAccountName 'stavdbmguard' -ContainerName 'detached-logs' -BlobName 'b1/g1/claim.json' -ClaimPayload @{ b = 1 } -Context $commCtx -RepoRoot $script:RepoRoot -HttpRequester { param($r) @{ StatusCode = 409 } }) | Should -BeFalse
        (Invoke-AvdAzureClaim -StorageAccountName 'stavdbmguard' -ContainerName 'detached-logs' -BlobName 'b1/g1/claim.json' -ClaimPayload @{ b = 1 } -Context $commCtx -RepoRoot $script:RepoRoot -HttpRequester { param($r) @{ StatusCode = 412 } }) | Should -BeFalse
        { Invoke-AvdAzureClaim -StorageAccountName 'stavdbmguard' -ContainerName 'detached-logs' -BlobName 'b1/g1/claim.json' -ClaimPayload @{ b = 1 } -Context $commCtx -RepoRoot $script:RepoRoot -HttpRequester { param($r) @{ StatusCode = 500 } } } | Should -Throw

        # Register-AvdAzureStageRgs CandidatePreStepA emits candidate=true, predicted=true chunks <= 64 KB
        $writtenChunks = [System.Collections.Generic.List[object]]::new()
        $candRg = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/avd-bm-batch-b20261228-0900'
        $regRes = Register-AvdAzureStageRgs -Mode 'CandidatePreStepA' -BatchId 'b20261228-0900' -GroupId 'g1-density' -StorageAccountName 'stavdbmguard' -CandidateResourceGroupIds @($candRg) -Context $commCtx -RepoRoot $script:RepoRoot -BlobWriter { param($w) $writtenChunks.Add($w) }
        $regRes.WrittenBlobs.Count | Should -Be 1
        $chunkObj = Read-RunnerJsonSafe -RawText $writtenChunks[0]['Content']
        $chunkObj['candidate'] | Should -BeTrue
        $chunkObj['predicted'] | Should -BeTrue

        # Deadline G4: reject RG present in pre-run RG snapshot and candidate-only rg-registry without positive ownership
        $sutRg = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-avd-lab-01'
        $rPreRunReject = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:DeadlineScript)' -BatchId 'b20261228-0900' -GroupId 'g1-density' -TargetSubscriptionId '22222222-2222-2222-2222-222222222222' -AllowedSutRgPrefix 'rg-avd-lab-' -RegisteredResourceGroupIds @('$sutRg') -PreRunResourceGroupIds @('$sutRg') -GuardStorageAccountName 'stavdbmguard' -GuardSubscriptionId '11111111-1111-1111-1111-111111111111' -DryRun
"@
        $rPreRunReject.ExitCode | Should -Not -Be 0
        $rPreRunReject.Output | Should -Match 'Refusing pre-existing resource group'

        $rCandOnlyReject = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:DeadlineScript)' -BatchId 'b20261228-0900' -GroupId 'g1-density' -TargetSubscriptionId '22222222-2222-2222-2222-222222222222' -AllowedSutRgPrefix 'rg-avd-lab-' -RegisteredResourceGroupIds @('$sutRg') -GuardStorageAccountName 'stavdbmguard' -GuardSubscriptionId '11111111-1111-1111-1111-111111111111' -MockBlobDownloader {
    param(`$req)
    if (`$req['BlobName'] -like '*/rg-0.json') {
        return (@{ schema = 'avd-rg-registry/v1'; candidate = `$true; resourceGroupIds = @('$sutRg') } | ConvertTo-Json -Compress)
    }
    if (`$req['BlobName'] -like '*/pre-run-rg-snapshot.json') {
        return (@{ resourceGroupIds = @() } | ConvertTo-Json -Compress)
    }
    return `$null
} -DryRun
"@
        $rCandOnlyReject.ExitCode | Should -Not -Be 0
        $rCandOnlyReject.Output | Should -Match 'positive ownership'

        # Bounded blob (> 64 KB) rejected
        $rBigBlob = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:DeadlineScript)' -BatchId 'b20261228-0900' -GroupId 'g1-density' -TargetSubscriptionId '22222222-2222-2222-2222-222222222222' -RegisteredResourceGroupIds @('$candRg') -GuardStorageAccountName 'stavdbmguard' -GuardSubscriptionId '11111111-1111-1111-1111-111111111111' -MockBlobDownloader {
    param(`$req)
    return ('A' * 70000)
} -DryRun
"@
        $rBigBlob.ExitCode | Should -Not -Be 0
        $rBigBlob.Output | Should -Match '65536'

        # Azure-side avd-deadline-export/v1 read-back SHA-256 mismatch -> exit 3 preserve-and-alert
        $rReadbackFail = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:DeadlineScript)' -BatchId 'b20261228-0900' -GroupId 'g1-density' -TargetSubscriptionId '22222222-2222-2222-2222-222222222222' -RegisteredResourceGroupIds @('$candRg') -PreRunResourceGroupIds @() -GuardStorageAccountName 'stavdbmguard' -GuardSubscriptionId '11111111-1111-1111-1111-111111111111' -MockOwnershipChecker { `$true } -MockComputeOperator { @{} } -MockAzInventoryReader { param(`$rg) @{ resourceGroupId = `$rg.ResourceGroupId; resources = @() } } -MockBlobUploader { param(`$u) } -MockBlobDownloader {
    param(`$req)
    if (`$req['ContainerName'] -eq 'records-detached') { return 'corrupt-readback' }
    return `$null
} -MockRgDeleter { throw 'must not delete when read-back mismatches' }
"@
        $rReadbackFail.ExitCode | Should -Be 3 -Because $rReadbackFail.Output
        $rReadbackFail.Output | Should -Match 'preserve-and-alert'

        # Matching read-back persists Step 7.2-7.7 progress and completes exit 0
        $progOut = Join-Path $TestDrive 'deadline-progress-steps.json'
        $rStepProgress = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$uploaded = @{}
`$steps = [System.Collections.Generic.List[string]]::new()
& '$($script:DeadlineScript)' -BatchId 'b20261228-0900' -GroupId 'g1-density' -TargetSubscriptionId '22222222-2222-2222-2222-222222222222' -RegisteredResourceGroupIds @('$candRg') -PreRunResourceGroupIds @() -GuardStorageAccountName 'stavdbmguard' -GuardSubscriptionId '11111111-1111-1111-1111-111111111111' -MockOwnershipChecker { `$true } -MockComputeOperator { @{} } -MockAzInventoryReader { param(`$rg) @{ resourceGroupId = `$rg.ResourceGroupId; resources = @() } } -MockBlobUploader { param(`$u) `$uploaded[`$u['BlobName']] = `$u['Bytes'] } -MockBlobDownloader {
    param(`$req)
    if (`$req['ContainerName'] -eq 'records-detached' -and `$uploaded.ContainsKey(`$req['BlobName'])) { return `$uploaded[`$req['BlobName']] }
    return `$null
} -MockRgDeleter { param(`$rg) } -MockProgressWriter { param(`$st) foreach (`$s in `$st['completedSteps']) { if (-not `$steps.Contains(`$s)) { `$steps.Add(`$s) } } } | Out-Null
`$steps | ConvertTo-Json | Set-Content -LiteralPath '$progOut' -Encoding utf8
"@
        $rStepProgress.ExitCode | Should -Be 0 -Because $rStepProgress.Output
        [object[]]$progSteps = Read-RunnerJsonSafe -Path $progOut
        foreach ($expectedStep in @('step7_2_locks', 'step7_3_backup_and_anf', 'step7_4_avd_and_la', 'step7_5_delete_rgs', 'step7_6_purge_kv', 'step7_7_policies_and_rbac')) {
            $progSteps | Should -Contain $expectedStep
        }
    }

    It 'Reconciles ambiguous AciLauncher errors and keeps Layer 3 armed until ACI is confirmed absent or stopped' {
        $dir = Join-Path $TestDrive 'start-reconcile'
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $gatePath = Join-Path $dir 'gate.json'
        $now = [datetimeoffset]::Parse('2026-12-26T18:10:00Z')
        Write-Utf8NoBomFile -Path $gatePath -Content (@{
            schema = 'avd-detached-gate/v1'; batchId = $b['batchId']; groupId = 'g1-density'; batchHash = $b['batchHash']
            issuedAtUtc = $now.AddMinutes(-5).ToString('o'); expiresAtUtc = $now.AddHours(23).ToString('o'); passed = $true; checks = @{}
        } | ConvertTo-Json -Depth 4)
        $vnetSubnet = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet/subnets/aci'

        # Case 1: ACI status uncertain (absentOrStopped = false) -> Layer 3 stays armed (DisarmOperator NOT called)
        $disarmKeepFlag = Join-Path $dir 'disarm-keep.flag'
        $rKeepArmed = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:StartScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GateFile '$gatePath' -GroupId 'g1-density' -VnetSubnetId '$vnetSubnet' -DnsNameServers @('10.0.0.2') -LiveHealthQuotaState `$quota -Layer3Armer { @{ armed = `$true } } -Layer4Armer { @{ armed = `$true } } -AciLauncher { throw 'ARM HTTP timeout' } -HeartbeatPoller { `$null } -AciReconciler { param(`$req) return @{ absentOrStopped = `$false } } -DisarmOperator { Set-Content -LiteralPath '$disarmKeepFlag' -Value 'disarmed' } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rKeepArmed.ExitCode | Should -Be 1
        $rKeepArmed.Output | Should -Match 'Keeping Layer 3 armed'
        Test-Path -LiteralPath $disarmKeepFlag | Should -BeFalse

        # Case 2: ACI confirmed absent/stopped -> DisarmOperator IS invoked
        $disarmDoneFlag = Join-Path $dir 'disarm-done.flag'
        $rDisarm = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
& '$($script:StartScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GateFile '$gatePath' -GroupId 'g1-density' -VnetSubnetId '$vnetSubnet' -DnsNameServers @('10.0.0.2') -LiveHealthQuotaState `$quota -Layer3Armer { @{ armed = `$true } } -Layer4Armer { @{ armed = `$true } } -AciLauncher { throw 'ARM HTTP timeout' } -HeartbeatPoller { `$null } -AciReconciler { param(`$req) return @{ absentOrStopped = `$true } } -DisarmOperator { param(`$op) Set-Content -LiteralPath '$disarmDoneFlag' -Value (`$op['layers'] -join ',') } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rDisarm.ExitCode | Should -Be 1
        Test-Path -LiteralPath $disarmDoneFlag | Should -BeTrue
        (Get-Content -LiteralPath $disarmDoneFlag -Raw) | Should -Match 'layer3-aa-avdbm-runs'
    }

    It 'Paginates Resource Graph ($skipToken) + soft-deleted vaults/HSMs (nextLink) across PreRun/PostRun baseline diff' {
        $sub = '22222222-2222-2222-2222-222222222222'
        $preGraph = {
            param($req)
            if ($req['Page'] -eq 1) {
                return @{ data = @(@{ id = "/subscriptions/$sub/resourceGroups/rg-pre" }); '$skipToken' = 'tok-p2' }
            }
            return @{ data = @(@{ id = "/subscriptions/$sub/resourceGroups/rg-pre/providers/Microsoft.Compute/virtualMachines/vm-pre" }) }
        }
        $preVaults = {
            param($req)
            if ($req['Kind'] -eq 'deletedVaults' -and $req['Page'] -eq 1) {
                return @{ value = @(@{ name = 'kv-pre-1' }); nextLink = '/page2' }
            }
            if ($req['Kind'] -eq 'deletedVaults' -and $req['Page'] -eq 2) {
                return @{ value = @(@{ name = 'kv-pre-2' }) }
            }
            return @{ value = @() }
        }
        $baseline = Invoke-AvdAzureResourceGraphDiff -Phase 'PreRun' -SubscriptionIds @($sub) -BatchId 'b20261228-0900' -GraphRequester $preGraph -VaultListRequester $preVaults
        $baseline.SoftDeletedVaultIds.Count | Should -Be 2

        # PostRun with identical pre-existing resources is clean
        $cleanDiff = Invoke-AvdAzureResourceGraphDiff -Phase 'PostRun' -SubscriptionIds @($sub) -BatchId 'b20261228-0900' -BaselineSnapshot $baseline -GraphRequester $preGraph -VaultListRequester $preVaults
        $cleanDiff.inventoryOutcome | Should -Be 'clean'
        $cleanDiff.leftovers.Count | Should -Be 0

        # PostRun with new soft-deleted vault leftover flags inventoryOutcome = 'leftovers'
        $postVaultsLeak = {
            param($req)
            if ($req['Kind'] -eq 'deletedVaults' -and $req['Page'] -eq 1) {
                return @{ value = @(@{ name = 'kv-pre-1' }, @{ name = 'kv-pre-2' }, @{ name = 'kv-leaked-batch' }) }
            }
            return @{ value = @() }
        }
        $leakDiff = Invoke-AvdAzureResourceGraphDiff -Phase 'PostRun' -SubscriptionIds @($sub) -BatchId 'b20261228-0900' -BaselineSnapshot $baseline -GraphRequester $preGraph -VaultListRequester $postVaultsLeak
        $leakDiff.inventoryOutcome | Should -Be 'leftovers'
        $leakDiff.softDeletedLeftovers | Should -Contain "/subscriptions/$sub/providers/Microsoft.KeyVault/deletedVaults/kv-leaked-batch"
    }

    It 'Enforces automated zero-RunCommand uninstall and Invoke-AvdAzureKqlCollect 7-table convergence + 0-row fail-closed' {
        $sub = '22222222-2222-2222-2222-222222222222'
        $hpId = "/subscriptions/$sub/resourceGroups/rg-sut/providers/Microsoft.DesktopVirtualization/hostPools/hp-auto"
        $vmCmdCalls = [System.Collections.Generic.List[object]]::new()
        $armCalls = [System.Collections.Generic.List[object]]::new()

        # ExternalAttach automated: zero RunCommand, zero ARM mutations
        $extAuto = Invoke-AvdAzureSutUninstall -BatchId 'b20261228-0900' -GroupId 'g1' -HostPoolManagement 'automated' -HostPoolResourceId $hpId `
            -VmCommandInvoker { param($c) $vmCmdCalls.Add($c) } -ArmInvoker { param($a) $armCalls.Add($a) }
        $extAuto.Status | Should -Be 'operator-managed-vmapp-policy'
        $extAuto.RunCommandCalls | Should -Be 0
        $vmCmdCalls.Count | Should -Be 0
        $armCalls.Count | Should -Be 0

        # Chained automated: zero RunCommand, removes/updates ONLY AvdBenchmarkGuest / avd-sh-vm-applications
        $paKeep = "/subscriptions/$sub/resourceGroups/rg-sut/providers/Microsoft.Authorization/policyAssignments/other-policy"
        $paDel = "/subscriptions/$sub/resourceGroups/rg-sut/providers/Microsoft.Authorization/policyAssignments/avd-sh-vm-applications"
        $chAuto = Invoke-AvdAzureSutUninstall -BatchId 'b20261228-0900' -GroupId 'g1' -HostPoolManagement 'automated' -ChainedMode -HostPoolResourceId $hpId `
            -PolicyAssignmentIds @($paKeep, $paDel) -VmCommandInvoker { param($c) $vmCmdCalls.Add($c) } `
            -ArmInvoker {
                param($a)
                $armCalls.Add($a)
                if ($a['Method'] -eq 'GET') {
                    return @{ properties = @{ vmApplications = @(
                        @{ packageReferenceId = "/subscriptions/$sub/resourceGroups/rg-img/providers/Microsoft.Compute/galleries/g/applications/OtherApp/versions/1.0.0" },
                        @{ packageReferenceId = "/subscriptions/$sub/resourceGroups/rg-img/providers/Microsoft.Compute/galleries/g/applications/AvdBenchmarkGuest/versions/1.0.0" }
                    ) } }
                }
                return @{}
            }
        $chAuto.Status | Should -Be 'chained-vmapp-uninstalled'
        $chAuto.RunCommandCalls | Should -Be 0
        $vmCmdCalls.Count | Should -Be 0
        $chAuto.RemovedPolicyAssignments | Should -Contain $paDel
        $chAuto.RemovedPolicyAssignments | Should -Not -Contain $paKeep
        $chAuto.UpdatedSessionHostConfiguration | Should -BeTrue
        $patchCall = @($armCalls | Where-Object { $_['Method'] -eq 'PATCH' }) | Select-Object -First 1
        $patchCall | Should -Not -BeNullOrEmpty
        $patchCall['Payload'].properties.vmApplications.Count | Should -Be 1

        # Standard host pool uses bounded RunCommand
        $stdRes = Invoke-AvdAzureSutUninstall -BatchId 'b20261228-0900' -GroupId 'g1' -HostPoolManagement 'standard' -SessionHostResourceGroupId "/subscriptions/$sub/resourceGroups/rg-sut" -SessionHostVmNames @('vm-1') -VmCommandInvoker { param($c) $vmCmdCalls.Add($c) }
        $stdRes.RunCommandCalls | Should -Be 1
        $vmCmdCalls.Count | Should -Be 1

        # KQL 7-table convergence + 0-row fail-closed + read-back SHA-256
        $wsId = "/subscriptions/$sub/resourceGroups/rg-sut/providers/Microsoft.OperationalInsights/workspaces/la-lab"
        $commCtx = [pscustomobject]@{
            Tenant = [pscustomobject]@{ Id = '66666666-6666-6666-6666-666666666666' }
            Subscription = [pscustomobject]@{ Id = $sub }
            Environment = [pscustomobject]@{ Name = 'AzureCloud'; ResourceManagerUrl = 'https://management.azure.com/'; StorageEndpointSuffix = 'core.windows.net'; AzureKeyVaultDnsSuffix = 'vault.azure.net'; AzureOperationalInsightsEndpoint = 'https://api.loganalytics.io/v1' }
        }
        $seenTables = [System.Collections.Generic.HashSet[string]]::new()
        $kqlOutDir = Join-Path $TestDrive 'kql-out'
        $kqlOk = Invoke-AvdAzureKqlCollect -WorkspaceResourceId $wsId -DeallocatedAtUtc ([datetimeoffset]::UtcNow.AddMinutes(-5)) -MinFlushWaitSeconds 0 -PollIntervalSeconds 1 -RedactedOutputDir $kqlOutDir -BatchId 'b20261228-0900' -GroupId 'g1' -Context $commCtx -RepoRoot $script:RepoRoot -SleepFn { param($s) } -KqlRequester {
            param($q)
            [void]$seenTables.Add($q['Table'])
            if ($q['Table'] -eq 'WVDConnections') { return @(@('row1'), @('row2')) }
            return @()
        }
        $seenTables.Count | Should -Be 7
        $kqlOk.Converged | Should -BeTrue
        $kqlOk.KqlRedactedSha256 | Should -Match '^[0-9a-f]{64}$'
        Test-Path -LiteralPath $kqlOk.OutputPath -PathType Leaf | Should -BeTrue

        { Invoke-AvdAzureKqlCollect -WorkspaceResourceId $wsId -DeallocatedAtUtc ([datetimeoffset]::UtcNow.AddMinutes(-1)) -IngestionFlushTimeoutMinutes 1 -MinFlushWaitSeconds 0 -PollIntervalSeconds 30 -BatchId 'b20261228-0900' -GroupId 'g1' -Context $commCtx -RepoRoot $script:RepoRoot -SleepFn { param($s) } -KqlRequester { param($q) return @() } } | Should -Throw '*0 total rows*'
    }

    It 'Isolates Step D.1-D.6 inside finally and verifies Complete-AvdDetachedRun kqlRedactedSha256 + independent Disarm/RbacRevoker' {
        # Isolated Step D try/catch: D.1-D.3 failing never skips D.4/D.5/D.6
        $dir = Join-Path $TestDrive 'isolated-stepd'
        $chain = [ordered]@{ deployConfigDigest = '1' * 64; sutEstimateDigest = '2' * 64; avdOpsCommit = '3' * 40; labRunId = 'lab-run-iso'; optInLabRgTeardown = $true }
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci' -LifecycleChain $chain
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $artDir = Join-Path $dir 'dirty-art'
        New-Item -ItemType Directory -Path $artDir -Force | Out-Null
        # Force D.1 redaction failure via surviving GUID in pre-redacted dir
        Write-Utf8NoBomFile -Path (Join-Path $artDir 'dirty.json') -Content '{"leakedGuid":"11111111-2222-3333-4444-555555555555"}'
        $stepTrace = Join-Path $dir 'iso-steps.json'
        $rIso = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Continue'
`$ops = [System.Collections.Generic.List[string]]::new()
`$rc = 1
try {
    & '$($script:EngineScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RequireUnattended -TenantId '66666666-6666-6666-6666-666666666666' -ApprovedSubscriptions @('22222222-2222-2222-2222-222222222222') -RedactedArtifactDir '$artDir' -ClaimHandler { `$true } -StageRegistrar { `$true } -WorkloadExecutor { @{ exitCode = 0 } } -SutUninstaller { `$ops.Add('d2'); throw 'd2 boom' } -SutDeallocator { `$ops.Add('d3-dealloc'); throw 'd3 dealloc boom' } -KqlCollector { `$ops.Add('d3-kql'); throw 'd3 kql boom' } -TeardownExecutor { param(`$ctx) `$ops.Add("d-`$(`$ctx['scope'])"); `$true } -ResourceGraphDiffer { `$ops.Add('d6'); @{ leftovers = @() } } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
    `$rc = `$LASTEXITCODE
}
finally {
    `$ops | ConvertTo-Json | Set-Content -LiteralPath '$stepTrace' -Encoding utf8
}
exit `$rc
"@
        $rIso.ExitCode | Should -Be 1 -Because $rIso.Output
        Test-Path -LiteralPath $stepTrace -PathType Leaf | Should -BeTrue -Because $rIso.Output
        [object[]]$isoOps = Read-RunnerJsonSafe -Path $stepTrace
        $isoOps | Should -Contain 'd-batch-rg'
        $isoOps | Should -Contain 'd-chained-sut'
        $isoOps | Should -Contain 'd6'

        # Complete-AvdDetachedRun: lifecycleChain requires kqlRedactedSha256; independent DisarmOperator / RbacRevoker try/catch
        $cDir = Join-Path $TestDrive 'complete-kql'
        $inpC = New-CleanGateInputs -RootDir $cDir -Batch $b
        $logDir = Join-Path $cDir 'logs'
        $holdDir = Join-Path $cDir 'holds'
        $redDir = Join-Path $cDir 'redacted'
        New-Item -ItemType Directory -Path $logDir, $holdDir, $redDir -Force | Out-Null
        $chunkFile = Join-Path $logDir 'chunk-0001.log'
        Write-Utf8NoBomFile -Path $chunkFile -Content 'ok log'
        $chunkSha = Get-RunnerSha256Hex -Path $chunkFile
        $kqlFile = Join-Path $redDir "kql-$($b['batchId'])-g1-density.redacted.json"
        Write-Utf8NoBomFile -Path $kqlFile -Content '{"tables":{}}'
        $kqlSha = Get-RunnerSha256Hex -Path $kqlFile

        $noKqlMan = Join-Path $cDir 'manifest-no-kql.json'
        Write-Utf8NoBomFile -Path $noKqlMan -Content (@{
            schema = 'avd-detached-manifest/v1'; batchId = $b['batchId']; groupId = 'g1-density'; executionMode = 'detached-aci'
            outcome = 'passed'; exitCode = 0; completedAtUtc = '2026-12-26T19:00:00Z'; redactedArtifactSha256 = 'a' * 64
            kqlRedactedSha256 = $null; inventoryOutcome = 'clean'; logChunks = @(@{ name = 'chunk-0001.log'; sha256 = $chunkSha })
        } | ConvertTo-Json -Depth 6)

        $sumNoKql = Join-Path $cDir 'sum-no-kql'
        $rbacCalled = Join-Path $cDir 'rbac-called.flag'
        $rNoKql = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:CompleteScript)' -BatchFile '$($inpC.BatchPath)' -GroupId 'g1-density' -ManifestPath '$noKqlMan' -LogChunkDirectory '$logDir' -RedactedArtifactDir '$redDir' -HoldDirectory '$holdDir' -RunnerResourceGroupName 'rg-avdbm-runner-g1' -StorageOperator { param(`$op) return `$true } -DisarmOperator { throw 'disarm transient error' } -RbacRevoker { Set-Content -LiteralPath '$rbacCalled' -Value 'revoked'; return `$true } -OutputPath '$sumNoKql'
"@
        $rNoKql.ExitCode | Should -Not -Be 0
        Test-Path -LiteralPath $rbacCalled | Should -BeTrue -Because 'DisarmOperator failure must not skip RbacRevoker'
        $sumObj = Read-RunnerJsonSafe -Path (Join-Path $sumNoKql "closeout-$($b['batchId'])-g1-density.json")
        $sumObj['preserveAndAlert'] | Should -BeTrue
        $sumObj['preservedUntilUtc'] | Should -Not -BeNullOrEmpty
        $sumObj['runnerRgDeleted'] | Should -BeFalse

        # Valid kqlRedactedSha256 passes
        $okKqlMan = Join-Path $cDir 'manifest-ok-kql.json'
        Write-Utf8NoBomFile -Path $okKqlMan -Content (@{
            schema = 'avd-detached-manifest/v1'; batchId = $b['batchId']; groupId = 'g1-density'; executionMode = 'detached-aci'
            outcome = 'passed'; exitCode = 0; completedAtUtc = '2026-12-26T19:00:00Z'; redactedArtifactSha256 = 'a' * 64
            kqlRedactedSha256 = $kqlSha; inventoryOutcome = 'clean'; logChunks = @(@{ name = 'chunk-0001.log'; sha256 = $chunkSha })
        } | ConvertTo-Json -Depth 6)
        $rOkKql = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:CompleteScript)' -BatchFile '$($inpC.BatchPath)' -GroupId 'g1-density' -ManifestPath '$okKqlMan' -LogChunkDirectory '$logDir' -RedactedArtifactDir '$redDir' -HoldDirectory '$holdDir' -RunnerResourceGroupName 'rg-avdbm-runner-g1' -StorageOperator { param(`$op) return `$true } -DisarmOperator { return `$true } -RbacRevoker { return `$true }
"@
        $rOkKql.ExitCode | Should -Be 0 -Because $rOkKql.Output
    }

    It 'Enforces per-region batch pricing, multi-region fail-closed, 30d/90d guard Storage, and chained NAT/PE/contingency' {
        $work = Join-Path $TestDrive 'pricing-parity'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $groupsMulti = Join-Path $work 'groups-multi.json'
        $runnerSha = Get-RunnerSha256Hex -Path $script:EngineScript
        $entrySha = Get-RunnerSha256Hex -Path (Join-Path $script:RunnerDir 'entrypoint.sh')
        $mkGroup = {
            param([string]$gid, [string]$reg)
            return @{
                groupId = $gid; executionClass = 'local'; region = $reg; estimatedHours = 1.0
                codeHashes = @{ sourceRepo = 'avd-ops/avd-benchmark'; sourceSha = 'c' * 40; runnerScriptSha256 = $runnerSha; entrypointSha256 = $entrySha }
                trialParams = @{ experimentMode = 'FixedDensityAB'; trialsPerArm = 7; driverVmSku = 'Standard_D4s_v5'; driverCount = 1; requiresSidecar = $false }
                steps = @(@{ stepId = 'run-batch'; scriptPath = 'scripts/runner/Invoke-AvdBenchmarkBatch.ps1'; sha256 = $runnerSha })
            }
        }
        Write-Utf8NoBomFile -Path $groupsMulti -Content (@((& $mkGroup 'g1' 'eastus2'), (& $mkGroup 'g2' 'westus2')) | ConvertTo-Json -Depth 10)
        $rMulti = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:NewBatchScript)' -BatchId 'b20261228-0900' -ExecutionMode 'local' -GuardTopology 'two-sub' -CloudProfile 'commercial' -GuardSubscriptionId '11111111-1111-1111-1111-111111111111' -TargetSubscriptionId '22222222-2222-2222-2222-222222222222' -RunnerCommit ('d' * 40) -GroupsJsonPath '$groupsMulti' -OutputPath (Join-Path '$work' 'out.json')
"@
        $rMulti.ExitCode | Should -Not -Be 0
        $rMulti.Output | Should -Match 'Multi-region'

        $bBase = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $bChained = New-SyntheticBatchSpec -ExecutionMode 'detached-aci' -LifecycleChain @{
            deployConfigDigest = '1' * 64; sutEstimateDigest = '2' * 64; avdOpsCommit = '3' * 40; labRunId = 'lab-run-iso'; optInLabRgTeardown = $true
        }
        [decimal]$bChained['writtenCostEstimate']['networkingAndRegistryUsd'] | Should -BeGreaterThan ([decimal]$bBase['writtenCostEstimate']['networkingAndRegistryUsd'])
        [decimal]$bChained['writtenCostEstimate']['automationAndStandingGuardUsd'] | Should -BeGreaterThan ([decimal]$bBase['writtenCostEstimate']['automationAndStandingGuardUsd'])
        [decimal]$bChained['writtenCostEstimate']['monitoringAndOverrunUsd'] | Should -BeGreaterThan ([decimal]$bBase['writtenCostEstimate']['monitoringAndOverrunUsd'])
        $guardLine = @($bBase['writtenCostEstimate']['lines'] | Where-Object { $_['meterKey'] -eq 'storage:StandardLrsGbMonth' }) | Select-Object -First 1
        [double]$guardLine['hours'] | Should -BeGreaterOrEqual 2160

        # Region mismatch in PriceData fails closed
        $wrongRegionPrices = [ordered]@{
            Region      = 'westus2'
            PriceSource = 'azure-retail-prices-snapshot'
            PricedAtUtc = '2026-12-26T00:00:00Z'
            Items       = @{
                'vm:Standard_D4s_v5'         = @{ unit = '1 Hour'; retailPrice = 0.376; region = 'westus2' }
                'disk:P10_LRS'               = @{ unit = '1/Month'; retailPrice = 19.71; region = 'westus2' }
                'storage:StandardLrsGbMonth' = @{ unit = '1 GB/Month'; retailPrice = 0.018; region = 'westus2' }
                'storage:BlobWriteOps10k'    = @{ unit = '10K'; retailPrice = 0.05; region = 'westus2' }
                'logAnalytics:PerGB2018'     = @{ unit = '1 GB'; retailPrice = 2.76; region = 'westus2' }
            }
        }
        $bLocalEast = New-SyntheticBatchSpec -ExecutionMode 'local' -Region 'eastus2'
        { Get-RunnerBatchCostEstimate -BatchConfig $bLocalEast -PriceData $wrongRegionPrices } | Should -Throw '*region*'
    }

    It 'Verifies RunStepAWithWatcher, Layer 3/4 BasicRegionalAutomationAccounts quota, Start-AvdAzureAciContainer, Wait-AvdAzureHeartbeat, and BatchRgTeardown' {
        $sub = '22222222-2222-2222-2222-222222222222'
        $guardSub = '11111111-1111-1111-1111-111111111111'
        $commCtx = [pscustomobject]@{
            Tenant = [pscustomobject]@{ Id = '66666666-6666-6666-6666-666666666666' }
            Subscription = [pscustomobject]@{ Id = $sub }
            Environment = [pscustomobject]@{ Name = 'AzureCloud'; ResourceManagerUrl = 'https://management.azure.com/'; StorageEndpointSuffix = 'core.windows.net'; AzureKeyVaultDnsSuffix = 'vault.azure.net'; AzureOperationalInsightsEndpoint = 'https://api.loganalytics.io/v1' }
        }

        # RunStepAWithWatcher tolerates partial JSON and propagates child exit code
        $cpDir = Join-Path $TestDrive 'watcher-cp'
        New-Item -ItemType Directory -Path $cpDir -Force | Out-Null
        $cpPath = Join-Path $cpDir 'deploy-checkpoint.json'
        Write-Utf8NoBomFile -Path $cpPath -Content '{"createdResourceGroups":['
        $childScript = Join-Path $cpDir 'child-deploy.ps1'
        $rgDisc = "/subscriptions/$sub/resourceGroups/rg-avd-lab-watch"
        Write-Utf8NoBomFile -Path $childScript -Content @"
Start-Sleep -Milliseconds 150
[System.IO.File]::WriteAllText('$($cpPath.Replace("'", "''"))', '{"createdResourceGroups":["$rgDisc"]}', [System.Text.UTF8Encoding]::new(`$false))
exit 0
"@
        $watchBlobs = [System.Collections.Generic.List[object]]::new()
        $wRes = Register-AvdAzureStageRgs -Mode 'RunStepAWithWatcher' -BatchId 'b20261228-0900' -GroupId 'g1-density' -StorageAccountName 'stavdbmguard' -DeployScriptPath $childScript -CheckpointPath $cpPath -PollIntervalSeconds 1 -Context $commCtx -RepoRoot $script:RepoRoot -BlobWriter { param($w) $watchBlobs.Add($w) } -SleepFn { param($s) Start-Sleep -Milliseconds 50 }
        $wRes.ExitCode | Should -Be 0
        $wRes.RegisteredResourceGroupIds | Should -Contain $rgDisc
        $watchBlobs.Count | Should -BeGreaterOrEqual 1

        # Layer 3 & Layer 4 schedules check BasicRegionalAutomationAccounts (2/region) quota
        $l3 = New-AvdAzureLayer3Schedule -BatchId 'b20261228-0900' -GroupId 'g1' -GuardSubscriptionId $guardSub -AutomationLocation 'eastus2' -FireAtUtc '2026-12-28T12:00:00Z' -Parameters @{ BatchId = 'b20261228-0900' } -Context $commCtx -ArmInvoker {
            param($a)
            if ($a['Method'] -eq 'GET') { return @{ value = @(@{ name = @{ value = 'BasicRegionalAutomationAccounts' }; currentValue = 2; limit = 2 }) } }
            return @{}
        }
        $l3.armed | Should -BeTrue
        $l3.quotaChecked | Should -BeTrue
        { New-AvdAzureLayer4Schedule -BatchId 'b20261228-0900' -GroupId 'g1' -GuardSubscriptionId $guardSub -AutomationLocation 'eastus2' -FireAtUtc '2026-12-28T13:00:00Z' -Parameters @{ BatchId = 'b20261228-0900' } -Context $commCtx -ArmInvoker {
            param($a)
            if ($a['Method'] -eq 'GET') { return @{ value = @(@{ name = @{ value = 'BasicRegionalAutomationAccounts' }; currentValue = 3; limit = 2 }) } }
            return @{}
        } } | Should -Throw '*quota*'

        # Start-AvdAzureAciContainer & Wait-AvdAzureHeartbeat & Invoke-AvdAzureBatchRgTeardown
        $idResId = "/subscriptions/$sub/resourceGroups/rg-avdbm-guard/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-avdbm-runner"
        $aciSpec = @{
            resourceGroupName = 'rg-avdbm-runner-b1-g1'; containerGroupName = 'aci-b1-g1'; location = 'eastus2'
            image = 'mcr.microsoft.com/azure-cloudshell@sha256:' + ('e' * 64); restartPolicy = 'Never'; publicIp = $false
            subnetIds = @("/subscriptions/$sub/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet/subnets/aci")
            dnsConfig = @{ nameServers = @('10.0.0.2') }; environmentVariables = @{ AVDBM_BATCH_ID = 'b20261228-0900' }
        }
        $aciOut = Start-AvdAzureAciContainer -AciSpec $aciSpec -IdentityResourceId $idResId -SubscriptionId $sub -Context $commCtx -AciInvoker { param($x) return @{ provisioningState = 'Succeeded' } }
        $aciOut.provisioningState | Should -Be 'Succeeded'

        $hbRes = Wait-AvdAzureHeartbeat -StorageAccountName 'stavdbmguard' -BatchId 'b20261228-0900' -GroupId 'g1' -RunnerCommit ('d' * 40) -TimeoutMinutes 1 -PollIntervalSeconds 1 -Context $commCtx -RepoRoot $script:RepoRoot -SleepFn { param($s) } -BlobReader {
            return (@{ schema = 'avd-detached-heartbeat/v1'; batchId = 'b20261228-0900'; groupId = 'g1'; runnerCommit = ('d' * 40); state = 'started'; timestampUtc = '2026-12-28T12:00:00Z' } | ConvertTo-Json -Compress)
        }
        $hbRes['state'] | Should -Be 'started'

        $tdRes = Invoke-AvdAzureBatchRgTeardown -BatchId 'b20261228-0900' -SubscriptionId $sub -Context $commCtx -ArmInvoker {
            param($a)
            if ($a['Path'] -like '*/locks*') { return @{ value = @(@{ id = "/subscriptions/$sub/resourceGroups/avd-bm-batch-b20261228-0900/providers/Microsoft.Authorization/locks/lk1" }) } }
            if ($a['Path'] -like '*/vaults*') { return @{ value = @(@{ name = 'kv-batch-1'; location = 'eastus2'; id = 'id1'; properties = @{ enablePurgeProtection = $false } }) } }
            if ($a['Path'] -like '*/deletedVaults*') { return @{ value = @(@{ name = 'kv-batch-1'; properties = @{ vaultId = "/subscriptions/$sub/resourceGroups/avd-bm-batch-b20261228-0900/providers/Microsoft.KeyVault/vaults/kv-batch-1"; location = 'eastus2'; purgeProtectionEnabled = $false } }) } }
            return @{}
        }
        $tdRes.DeletedRg | Should -BeTrue
        $tdRes.PurgedKeyVaults | Should -Contain 'kv-batch-1'
    }

    It 'Normalizes absolute ARM nextLink URLs (preserving percent-encoding), paginates deletedVaults purge, enforces sovereign host, and rejects foreign/non-HTTPS URIs' {
        $sub = '22222222-2222-2222-2222-222222222222'
        $commCtx = @{ Environment = @{ Name = 'AzureCloud'; ResourceManagerUrl = 'https://management.azure.com/' } }
        $govCtx = @{ Environment = @{ Name = 'AzureUSGovernment'; ResourceManagerUrl = 'https://management.usgovcloudapi.net/' } }
        $expectedRelP2 = "/subscriptions/$sub/providers/Microsoft.KeyVault/deletedVaults?api-version=2023-07-01&%24skiptoken=abc%2Fdef%2B123%3D"
        $absP2 = "https://management.azure.com$expectedRelP2"
        $seenPaths = [System.Collections.Generic.List[string]]::new()

        $tdPaged = Invoke-AvdAzureBatchRgTeardown -BatchId 'b20261228-0900' -SubscriptionId $sub -Context $commCtx -ArmInvoker {
            param($a)
            $seenPaths.Add([string]$a['Path'])
            if ($a['Path'] -like '*/locks*') { return @{ value = @() } }
            if ($a['Path'] -like '*/vaults*') { return @{ value = @(@{ name = 'kv-batch-p2'; location = 'centralus'; id = 'id2'; properties = @{ enablePurgeProtection = $false } }) } }
            if ($a['Method'] -eq 'GET' -and $a['Path'] -ceq "/subscriptions/$sub/providers/Microsoft.KeyVault/deletedVaults?api-version=2023-07-01") {
                return @{ value = @(); nextLink = $absP2 }
            }
            if ($a['Method'] -eq 'GET' -and $a['Path'] -ceq $expectedRelP2) {
                return @{ value = @(@{ name = 'kv-batch-p2'; properties = @{ vaultId = "/subscriptions/$sub/resourceGroups/avd-bm-batch-b20261228-0900/providers/Microsoft.KeyVault/vaults/kv-batch-p2"; location = 'centralus'; purgeProtectionEnabled = $false } }) }
            }
            return @{}
        }
        $tdPaged.DeletedRg | Should -BeTrue
        $tdPaged.PurgedKeyVaults | Should -Contain 'kv-batch-p2'
        ($seenPaths -ccontains $expectedRelP2) | Should -BeTrue

        # Sovereign cloud accepts matching sovereign host and rejects commercial host fail-closed
        $govSeen = [System.Collections.Generic.List[string]]::new()
        $govP2 = "https://management.usgovcloudapi.net$expectedRelP2"
        $tdGov = Invoke-AvdAzureBatchRgTeardown -BatchId 'b20261228-0900' -SubscriptionId $sub -Context $govCtx -ArmInvoker {
            param($a)
            $govSeen.Add([string]$a['Path'])
            if ($a['Path'] -like '*/locks*') { return @{ value = @() } }
            if ($a['Path'] -like '*/vaults*') { return @{ value = @() } }
            if ($a['Method'] -eq 'GET' -and $a['Path'] -ceq "/subscriptions/$sub/providers/Microsoft.KeyVault/deletedVaults?api-version=2023-07-01") {
                return @{ value = @(); nextLink = $govP2 }
            }
            return @{ value = @() }
        }
        $tdGov.DeletedRg | Should -BeTrue
        ($govSeen -ccontains $expectedRelP2) | Should -BeTrue

        {
            Invoke-AvdAzureBatchRgTeardown -BatchId 'b20261228-0900' -SubscriptionId $sub -Context $govCtx -ArmInvoker {
                param($a)
                if ($a['Path'] -like '*/locks*') { return @{ value = @() } }
                if ($a['Path'] -like '*/vaults*') { return @{ value = @() } }
                if ($a['Method'] -eq 'DELETE') { return @{} }
                if ($a['Method'] -eq 'GET' -and $a['Path'] -ceq "/subscriptions/$sub/providers/Microsoft.KeyVault/deletedVaults?api-version=2023-07-01") {
                    return @{ value = @(); nextLink = $absP2 }
                }
                throw "Unexpected page-2 ARM call: $($a['Path'])"
            }
        } | Should -Throw '*does not match expected ARM host*'

        # Reject foreign host and non-HTTPS URIs before invoking page 2
        foreach ($badNext in @("https://evil.example$expectedRelP2", "http://management.azure.com$expectedRelP2")) {
            $badPage2Called = $false
            {
                Invoke-AvdAzureBatchRgTeardown -BatchId 'b20261228-0900' -SubscriptionId $sub -Context $commCtx -ArmInvoker {
                    param($a)
                    if ($a['Path'] -like '*/locks*') { return @{ value = @() } }
                    if ($a['Path'] -like '*/vaults*') { return @{ value = @() } }
                    if ($a['Method'] -eq 'DELETE') { return @{} }
                    if ($a['Method'] -eq 'GET' -and $a['Path'] -ceq "/subscriptions/$sub/providers/Microsoft.KeyVault/deletedVaults?api-version=2023-07-01") {
                        return @{ value = @(); nextLink = $badNext }
                    }
                    $badPage2Called = $true
                    return @{ value = @() }
                }
            } | Should -Throw '*fail-closed*'
            $badPage2Called | Should -BeFalse
        }
    }

    It 'Validates entrypoint.sh 8 AVDBM_* env vars, zero bash->pwsh interpolation, and timeout digest preservation (124/137/143)' {
        $entryPath = Join-Path $script:RunnerDir 'entrypoint.sh'
        $entryText = Get-Content -LiteralPath $entryPath -Raw
        foreach ($vName in @(
            'AVDBM_TENANT_ID', 'AVDBM_APPROVED_SUBSCRIPTIONS', 'AVDBM_HANDOFF_BLOB', 'AVDBM_SUT_CONFIG_BLOB',
            'AVDBM_AVDOPS_REPO_URL', 'AVDBM_AVDOPS_COMMIT', 'AVDBM_FEDERALAVD_REPO_URL', 'AVDBM_FEDERALAVD_COMMIT'
        )) {
            $entryText | Should -Match ([regex]::Escape($vName))
        }
        $entryText | Should -Match 'GIT_HARDENED_ARGS'
        $entryText | Should -Match 'AVDBM_RECORDS_CONTAINER'

        # Extract the final flush PWSH_EOF block from entrypoint.sh and verify 124/137/143 preserve redactedArtifactSha256 and kqlRedactedSha256
        $m = [regex]::Match($entryText, "(?s)# Scrub final raw log chunk.*?cat <<'PWSH_EOF' > ""\$\{tmp_ps1\}""\r?\n(.*?)\r?\nPWSH_EOF")
        $m.Success | Should -BeTrue
        $flushScript = "`$global:LASTEXITCODE = 0`n" + $m.Groups[1].Value

        foreach ($rcVal in @(124, 137, 143)) {
            $tDir = Join-Path $TestDrive "timeout-preserve-$rcVal"
            $logDir = Join-Path $tDir 'logs'
            New-Item -ItemType Directory -Path $logDir -Force | Out-Null
            $rawLog = Join-Path $tDir 'raw.log'
            $finalLog = Join-Path $logDir 'chunk-final.log'
            $manFile = Join-Path $tDir 'runner-g1-density.manifest.json'
            Write-Utf8NoBomFile -Path $rawLog -Content 'timeout output'
            $keepRedSha = 'a' * 64
            $keepKqlSha = 'b' * 64
            Write-Utf8NoBomFile -Path $manFile -Content (@{
                schema = 'avd-detached-manifest/v1'; batchId = 'b20261228-0900'; groupId = 'g1-density'; executionMode = 'detached-aci'
                outcome = 'passed'; exitCode = 0; completedAtUtc = '2026-12-26T19:00:00Z'
                redactedArtifactSha256 = $keepRedSha; kqlRedactedSha256 = $keepKqlSha; inventoryOutcome = 'clean'; logChunks = @()
            } | ConvertTo-Json -Depth 4)

            $rFlush = Invoke-RunnerPwsh -ScriptBody $flushScript -EnvVars @{
                WORK_DIR            = $script:RepoRoot
                RAW_LOG_PATH        = $rawLog
                FINAL_LOG_CHUNK     = $finalLog
                LOG_CHUNK_DIR       = $logDir
                MANIFEST_LOCAL_PATH = $manFile
                RUNNER_RC           = "$rcVal"
                AVDBM_BATCH_ID      = 'b20261228-0900'
                AVDBM_GROUP_ID      = 'g1-density'
            }
            $rFlush.ExitCode | Should -Be 0 -Because $rFlush.Output
            $outMan = Read-RunnerJsonSafe -Path $manFile
            $outMan['outcome'] | Should -Be 'deadline-terminated'
            $outMan['exitCode'] | Should -Be $rcVal
            $outMan['redactedArtifactSha256'] | Should -Be $keepRedSha
            $outMan['kqlRedactedSha256'] | Should -Be $keepKqlSha
        }
    }

    It 'Regression: Importing AvdBenchmarkAzureHandlers.psm1 after AvdBenchmarkRunner.psm1 preserves AvdBenchmarkRunner exports in caller scope' {
        $dir = Join-Path $TestDrive 'reg-live-shadow'
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci'
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $logDir = Join-Path $dir 'logs'
        $holdDir = Join-Path $dir 'holds'
        $outDir = Join-Path $dir 'out'
        New-Item -ItemType Directory -Path $logDir, $holdDir, $outDir -Force | Out-Null
        $chunkFile = Join-Path $logDir 'chunk-0001.log'
        Write-Utf8NoBomFile -Path $chunkFile -Content 'clean log'
        $chunkSha = Get-RunnerSha256Hex -Path $chunkFile
        $manPath = Join-Path $dir 'manifest.json'
        Write-Utf8NoBomFile -Path $manPath -Content (@{
            schema = 'avd-detached-manifest/v1'; batchId = $b['batchId']; groupId = 'g1-density'; executionMode = 'detached-aci'
            outcome = 'passed'; exitCode = 0; completedAtUtc = '2026-12-26T19:00:00Z'
            redactedArtifactSha256 = 'a' * 64; inventoryOutcome = 'clean'
            logChunks = @(@{ name = 'chunk-0001.log'; sha256 = $chunkSha })
        } | ConvertTo-Json -Depth 6)

        $rShadow = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
function global:Get-AzContext {
    return [pscustomobject]@{
        Tenant = [pscustomobject]@{ Id = '66666666-6666-6666-6666-666666666666' }
        Subscription = [pscustomobject]@{ Id = '$($b['targetSubscriptionId'])' }
        Environment = [pscustomobject]@{
            Name = 'AzureCloud'
            ResourceManagerUrl = 'https://management.azure.com/'
            StorageEndpointSuffix = 'core.windows.net'
            AzureKeyVaultDnsSuffix = 'vault.azure.net'
            AzureOperationalInsightsEndpoint = 'https://api.loganalytics.io/v1'
        }
    }
}
function global:Set-AzContext { return (Get-AzContext) }
function global:Remove-AzResourceGroup { return `$true }
function global:Remove-AzAutomationSchedule { return `$true }
function global:Get-AzRoleAssignment { return @() }
& '$($script:CompleteScript)' -BatchFile '$($inp.BatchPath)' -GroupId 'g1-density' -ManifestPath '$manPath' -LogChunkDirectory '$logDir' -HoldDirectory '$holdDir' -RunnerResourceGroupName 'rg-avdbm-runner-g1' -StorageOperator { param(`$op) if (`$op['action'] -eq 'verify-log-chunk') { return @{ sha256 = '$chunkSha'; verified = `$true } }; return `$true } -OutputPath '$outDir' -UseLiveAzureHandlers
"@
        $rShadow.ExitCode | Should -Be 0 -Because $rShadow.Output
    }

    It 'Regression: entrypoint.sh validate_rel_blob_path accepts valid blob paths under bash RE_DUP_MAX=255' {
        $bashBin = Get-PortableBashPath
        $bashBin | Should -Not -BeNullOrEmpty

        $entryPath = Join-Path $script:RunnerDir 'entrypoint.sh'
        $entryText = Get-Content -LiteralPath $entryPath -Raw

        $fnMatch = [regex]::Match($entryText, '(?s)validate_rel_blob_path\(\)\s*\{.*?\r?\n\}')
        $fnMatch.Success | Should -BeTrue
        $fnScript = ($fnMatch.Value -replace "`r`n", "`n") + "`nvalidate_rel_blob_path AVDBM_APPROVAL_BLOB approval.json`n"
        $dir = Join-Path $TestDrive 'reg-ep-bash-blob'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $fnFile = Join-Path $dir 'val_blob.sh'
        Write-Utf8NoBomFile -Path $fnFile -Content $fnScript
        $valOut = & $bashBin $fnFile 2>&1
        $LASTEXITCODE | Should -Be 0 -Because (($valOut | ForEach-Object { "$_" }) -join "`n")
    }

    It 'Regression: entrypoint.sh pwsh heredoc executes multi-line timeout manifest preservation when run through bash' {
        $bashBin = Get-PortableBashPath
        $bashBin | Should -Not -BeNullOrEmpty

        $entryPath = Join-Path $script:RunnerDir 'entrypoint.sh'
        $entryText = Get-Content -LiteralPath $entryPath -Raw

        $flushMatch = [regex]::Match($entryText, "(?s)# Scrub final raw log chunk[^\r\n]*\r?\n(tmp_ps1=""\$\(mktemp ""\$\{TMPDIR:-/tmp\}/avdbm_pwsh\.XXXXXX\.ps1""\)""\r?\ncat <<'PWSH_EOF' > ""\$\{tmp_ps1\}"".*?rm -f ""\$\{tmp_ps1\}""\r?\nif \[ ""\$\{pwsh_rc\}"" -ne 0 \]; then\r?\n  exit ""\$\{pwsh_rc\}""\r?\nfi)")
        $flushMatch.Success | Should -BeTrue
        $dir = Join-Path $TestDrive 'reg-ep-bash-flush'
        $logDir = Join-Path $dir 'logs'
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        $rawLog = Join-Path $dir 'raw.log'
        $finalLog = Join-Path $logDir 'chunk-final.log'
        $manFile = Join-Path $dir 'runner-g1-density.manifest.json'
        Write-Utf8NoBomFile -Path $rawLog -Content 'timeout output'
        $keepRedSha = 'a' * 64
        $keepKqlSha = 'b' * 64
        Write-Utf8NoBomFile -Path $manFile -Content (@{
            schema = 'avd-detached-manifest/v1'; batchId = 'b20261228-0900'; groupId = 'g1-density'; executionMode = 'detached-aci'
            outcome = 'passed'; exitCode = 0; completedAtUtc = '2026-12-26T19:00:00Z'
            redactedArtifactSha256 = $keepRedSha; kqlRedactedSha256 = $keepKqlSha; inventoryOutcome = 'clean'; logChunks = @()
        } | ConvertTo-Json -Depth 4)

        $toUnix = { param([string]$p) [regex]::Replace(($p -replace '\\', '/'), '^([A-Za-z]):', { param($m) '/' + $m.Groups[1].Value.ToLowerInvariant() }) }
        $flushSh = @"
set -euo pipefail
export WORK_DIR='$(& $toUnix $script:RepoRoot)'
export RAW_LOG_PATH='$(& $toUnix $rawLog)'
export FINAL_LOG_CHUNK='$(& $toUnix $finalLog)'
export LOG_CHUNK_DIR='$(& $toUnix $logDir)'
export MANIFEST_LOCAL_PATH='$(& $toUnix $manFile)'
export AVDBM_BATCH_ID='b20261228-0900'
export AVDBM_GROUP_ID='g1-density'
rc=124
$($flushMatch.Groups[1].Value -replace "`r`n", "`n")
"@
        $flushFile = Join-Path $dir 'flush_test.sh'
        Write-Utf8NoBomFile -Path $flushFile -Content ($flushSh -replace "`r`n", "`n")
        $flushOut = & $bashBin $flushFile 2>&1
        $LASTEXITCODE | Should -Be 0 -Because (($flushOut | ForEach-Object { "$_" }) -join "`n")
        $outMan = Read-RunnerJsonSafe -Path $manFile
        $outMan['outcome'] | Should -Be 'deadline-terminated'
        $outMan['redactedArtifactSha256'] | Should -Be $keepRedSha
        $outMan['kqlRedactedSha256'] | Should -Be $keepKqlSha
    }

    It 'Regression: Start-AvdDetachedRun -UseLiveAzureHandlers forwards exact Deadline/GuardStop params and uploads pre-run-rg-snapshot.json' {
        $dir = Join-Path $TestDrive 'reg-start-live-params'
        $chain = [ordered]@{ deployConfigDigest = '1' * 64; sutEstimateDigest = '2' * 64; avdOpsCommit = '3' * 40; labRunId = 'lab-run-01'; optInLabRgTeardown = $true }
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci' -LifecycleChain $chain
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b
        $gatePath = Join-Path $dir 'gate.json'
        $now = [datetimeoffset]::Parse('2026-12-26T18:10:00Z')
        Write-Utf8NoBomFile -Path $gatePath -Content (@{
            schema = 'avd-detached-gate/v1'; batchId = $b['batchId']; groupId = 'g1-density'; batchHash = $b['batchHash']
            issuedAtUtc = $now.AddMinutes(-5).ToString('o'); expiresAtUtc = $now.AddHours(23).ToString('o'); passed = $true; checks = @{}
        } | ConvertTo-Json -Depth 4)

        $capPath = Join-Path $dir 'captured-live-start.json'
        $guardStopScript = Join-Path $script:AutomationDir 'Invoke-AvdBenchmarkGuardStop.ps1'
        $deadlineDeclared = @((Get-Command -Name $script:DeadlineScript).Parameters.Keys)
        $guardStopDeclared = @((Get-Command -Name $guardStopScript).Parameters.Keys)
        $sub1 = [string]$b['targetSubscriptionId']
        $sub2 = '77777777-7777-7777-7777-777777777777'
        $vnetSubnet = "/subscriptions/$sub1/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet/subnets/aci"
        $idResId = "/subscriptions/$sub1/resourceGroups/rg-avdbm-guard/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-avdbm-runner"

        $rLiveStart = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$captured = [ordered]@{ snapUploads = @(); jobSchedules = @(); diffSubs = @() }
`$quota = Get-Content -Raw '$($inp.QuotaPath)' | ConvertFrom-Json -AsHashtable
`$quota['runnerIdentityResourceId'] = '$idResId'
`$quota['allowedSutRgPrefix'] = 'rg-avd-lab-'
`$quota['preRunSnapshotUploader'] = { param(`$u) `$captured['snapUploads'] += `$u }
function global:Get-AzContext {
    return [pscustomobject]@{
        Tenant       = [pscustomobject]@{ Id = '66666666-6666-6666-6666-666666666666' }
        Subscription = [pscustomobject]@{ Id = '$sub1' }
        AccessToken  = 'mock-oauth-token'
        Environment  = [pscustomobject]@{
            Name                             = 'AzureCloud'
            ResourceManagerUrl               = 'https://management.azure.com/'
            StorageEndpointSuffix            = 'core.windows.net'
            AzureKeyVaultDnsSuffix           = 'vault.azure.net'
            AzureOperationalInsightsEndpoint = 'https://api.loganalytics.io/v1'
        }
    }
}
function global:Get-AzAccessToken { param(`$ResourceUrl, `$DefaultProfile) return [pscustomobject]@{ Token = 'mock-oauth-token' } }
function global:Invoke-AzRestMethod {
    param([string]`$Method, [string]`$Path, [string]`$Payload, `$DefaultProfile)
    if (`$Path -like '*Microsoft.ResourceGraph/resources*') {
        `$pObj = `$Payload | ConvertFrom-Json -AsHashtable
        `$captured['diffSubs'] = @(`$pObj['subscriptions'])
        return @{ StatusCode = 200; Content = (@{ data = @(@{ id = "/subscriptions/$sub1/resourceGroups/rg-existing" }) } | ConvertTo-Json -Depth 4 -Compress) }
    }
    if (`$Path -like '*/deletedVaults*' -or `$Path -like '*/deletedManagedHSMs*') {
        return @{ StatusCode = 200; Content = '{"value":[]}' }
    }
    if (`$Path -like '*Microsoft.Automation/locations/*/usages*') {
        return @{ StatusCode = 200; Content = '{"value":[{"name":{"value":"BasicRegionalAutomationAccounts"},"currentValue":1,"limit":2}]}' }
    }
    if (`$Method -eq 'PUT' -and `$Path -like '*/jobSchedules/*') {
        `$jsObj = `$Payload | ConvertFrom-Json -AsHashtable
        `$captured['jobSchedules'] += [ordered]@{
            path = `$Path
            parameters = `$jsObj['properties']['parameters']
        }
        return @{ StatusCode = 200; Content = '{}' }
    }
    if (`$Method -eq 'PUT' -and `$Path -like '*Microsoft.ContainerInstance/containerGroups/*') {
        return @{ StatusCode = 200; Content = '{"properties":{"provisioningState":"Succeeded"}}' }
    }
    return @{ StatusCode = 200; Content = '{}' }
}
function global:Invoke-WebRequest {
    param([string]`$Method, [string]`$Uri, `$Headers, `$Body)
    if (`$Method -eq 'Get' -and `$Uri -like '*/heartbeat.json') {
        return [pscustomobject]@{
            StatusCode = 200
            Content    = (@{ schema = 'avd-detached-heartbeat/v1'; batchId = '$($b['batchId'])'; groupId = 'g1-density'; runnerCommit = '$($b['runnerCommit'])'; timestampUtc = '2026-12-26T18:11:00Z'; state = 'started' } | ConvertTo-Json -Compress)
        }
    }
    return [pscustomobject]@{ StatusCode = 200; Content = '{}' }
}
& '$($script:StartScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GateFile '$gatePath' -GroupId 'g1-density' -VnetSubnetId '$vnetSubnet' -DnsNameServers @('10.0.0.2') -LiveHealthQuotaState `$quota -TenantId '66666666-6666-6666-6666-666666666666' -ApprovedSubscriptions @('$sub1', '$sub2', '$sub1') -UseLiveAzureHandlers -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z')) | Out-Null
`$captured | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath '$capPath' -Encoding utf8
"@
        $rLiveStart.ExitCode | Should -Be 0 -Because $rLiveStart.Output
        $cap = Read-RunnerJsonSafe -Path $capPath
        $cap['snapUploads'].Count | Should -Be 1
        $cap['snapUploads'][0]['BlobName'] | Should -Be "$($b['batchId'])/g1-density/pre-run-rg-snapshot.json"
        ($cap['snapUploads'][0]['Content'] | ConvertFrom-Json).resourceGroupIds | Should -Contain "/subscriptions/$sub1/resourceGroups/rg-existing"

        $l3Entry = @($cap['jobSchedules'] | Where-Object { $_['path'] -like '*aa-avdbm-runs*' }) | Select-Object -First 1
        $l4Entry = @($cap['jobSchedules'] | Where-Object { $_['path'] -like '*aa-avdbm-guard*' }) | Select-Object -First 1
        $l3Entry | Should -Not -BeNullOrEmpty
        $l4Entry | Should -Not -BeNullOrEmpty

        $l3Keys = @($l3Entry['parameters'].Keys)
        $l3Keys | Should -Contain 'guardStorageAccountName'
        $l3Keys | Should -Not -Contain 'fireAtUtc'
        $l3Keys | Should -Not -Contain 'automationAccountName'
        foreach ($k in $l3Keys) {
            ($deadlineDeclared -contains $k) | Should -BeTrue -Because "L3 runbook param '$k' must exist on Invoke-AvdBenchmarkDeadline.ps1"
        }

        $l4Keys = @($l4Entry['parameters'].Keys)
        foreach ($reqL4 in @('subscriptionId', 'resourceGroupName', 'containerGroupName', 'cloudProfile')) {
            ($l4Keys -contains $reqL4) | Should -BeTrue -Because "L4 runbook param '$reqL4' missing"
        }
        foreach ($k in $l4Keys) {
            ($guardStopDeclared -contains $k) | Should -BeTrue -Because "L4 runbook param '$k' must exist on Invoke-AvdBenchmarkGuardStop.ps1"
        }
    }

    It 'Regression: Invoke-AvdBenchmarkBatch -UseLiveAzureHandlers matches PreRun/PostRun ResourceGraph subs and forwards NextChunkSequence' {
        $dir = Join-Path $TestDrive 'reg-batch-live-seq'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $sutCfgPath = Join-Path $dir 'sut-config.json'
        $mockDeployPath = Join-Path $dir 'Mock-FedDeploy.ps1'
        $artDir = Join-Path $dir 'art'
        $outDir = Join-Path $dir 'out'
        $capPath = Join-Path $dir 'batch-live-cap.json'
        New-Item -ItemType Directory -Path $artDir -Force | Out-Null

        Write-Utf8NoBomFile -Path $mockDeployPath -Content @'
param([string]$OutputPath)
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$cp = @{ createdResourceGroups = @('/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-avd-lab-01') } | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText((Join-Path $OutputPath 'deploy-checkpoint.json'), $cp, [System.Text.UTF8Encoding]::new($false))
exit 0
'@
        $sub1 = '22222222-2222-2222-2222-222222222222'
        $sub2 = '77777777-7777-7777-7777-777777777777'
        $sutCfg = [ordered]@{
            schema = 'deploy-config/v2'; path = 'automated'; labRunId = 'lab-run-seq'
            tenantId = '66666666-6666-6666-6666-666666666666'; targetSubscriptionId = $sub1
            approvedSubscriptions = @($sub1, $sub2); isLab = $true
            keyManagementDisks = 'CustomerManaged'; fslogixKeyManagementStorage = 'PlatformManaged'
        }
        Write-Utf8NoBomFile -Path $sutCfgPath -Content ($sutCfg | ConvertTo-Json -Depth 6)
        $cfgDig = Get-RunnerSha256Hex -Path $sutCfgPath
        $chain = [ordered]@{ deployConfigDigest = $cfgDig; sutEstimateDigest = '2' * 64; avdOpsCommit = '3' * 40; labRunId = 'lab-run-seq'; optInLabRgTeardown = $true }
        $b = New-SyntheticBatchSpec -ExecutionMode 'detached-aci' -LifecycleChain $chain
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b

        $handoffPath = Join-Path $dir 'handoff.json'
        Write-Utf8NoBomFile -Path $handoffPath -Content (@{
            schema = 'federalavd-handoff/v1'; exportMode = 'local-attach'; path = 'automated'; cloud = 'commercial'; identitySolution = 'ADDS'; isLab = $true
            outputs = @{
                hostPoolResourceId = "/subscriptions/$sub1/resourceGroups/rg-avd-lab-01/providers/Microsoft.DesktopVirtualization/hostPools/hp"
                hostResourceGroupId = "/subscriptions/$sub1/resourceGroups/rg-avd-lab-01"
                createdResourceGroups = @("/subscriptions/$sub1/resourceGroups/rg-avd-lab-01")
                logAnalyticsWorkspaceResourceId = "/subscriptions/$sub1/resourceGroups/rg-avd-lab-01/providers/Microsoft.OperationalInsights/workspaces/la-lab-01"
            }
        } | ConvertTo-Json -Depth 6)

        $rBatchLive = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$cap = [ordered]@{ graphCalls = @(); rgBlobUris = @() }
function global:Get-AzContext {
    return [pscustomobject]@{
        Tenant       = [pscustomobject]@{ Id = '66666666-6666-6666-6666-666666666666' }
        Subscription = [pscustomobject]@{ Id = '$sub1' }
        AccessToken  = 'mock-oauth-token'
        Environment  = [pscustomobject]@{
            Name                             = 'AzureCloud'
            ResourceManagerUrl               = 'https://management.azure.com/'
            StorageEndpointSuffix            = 'core.windows.net'
            AzureKeyVaultDnsSuffix           = 'vault.azure.net'
            AzureOperationalInsightsEndpoint = 'https://api.loganalytics.io/v1'
        }
    }
}
function global:Get-AzAccessToken { param(`$ResourceUrl, `$DefaultProfile) return [pscustomobject]@{ Token = 'mock-oauth-token' } }
function global:Get-AzVM { return @() }
function global:Start-Sleep { param([int]`$Seconds, [int]`$Milliseconds) }
function global:Invoke-AzRestMethod {
    param([string]`$Method, [string]`$Path, [string]`$Payload, `$DefaultProfile)
    if (`$Path -like '*Microsoft.ResourceGraph/resources*') {
        `$pObj = `$Payload | ConvertFrom-Json -AsHashtable
        `$cap['graphCalls'] += ,@(`$pObj['subscriptions'])
        return @{ StatusCode = 200; Content = '{"data":[]}' }
    }
    if (`$Path -like '*/deletedVaults*' -or `$Path -like '*/deletedManagedHSMs*' -or `$Path -like '*/locks*' -or `$Path -like '*/vaults*') {
        return @{ StatusCode = 200; Content = '{"value":[]}' }
    }
    if (`$Path -like '*sessionHostConfigurations/default*') {
        return @{ StatusCode = 200; Content = '{"properties":{"vmApplications":[]}}' }
    }
    if (`$Path -like '*Microsoft.OperationalInsights/workspaces/*') {
        return @{ StatusCode = 200; Content = '{"properties":{"customerId":"11111111-1111-1111-1111-111111111111"}}' }
    }
    return @{ StatusCode = 200; Content = '{}' }
}
function global:Invoke-WebRequest {
    param([string]`$Method, [string]`$Uri, `$Headers, `$Body)
    if (`$Method -eq 'Put' -and `$Uri -like '*/claim.json') {
        return [pscustomobject]@{ StatusCode = 201; Content = '{}' }
    }
    if (`$Method -eq 'Put' -and `$Uri -like '*/rg-registry/rg-*.json') {
        `$cap['rgBlobUris'] += `$Uri
        return [pscustomobject]@{ StatusCode = 201; Content = '{}' }
    }
    if (`$Method -eq 'Post' -and `$Uri -like '*/query') {
        return [pscustomobject]@{ StatusCode = 200; Content = '{"tables":[{"rows":[["row1"]]}]}' }
    }
    return [pscustomobject]@{ StatusCode = 200; Content = '{}' }
}
& '$($script:EngineScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -RequireUnattended -HandoffFile '$handoffPath' -SutConfigPath '$sutCfgPath' -FederalAvdDeployScript '$mockDeployPath' -TenantId '66666666-6666-6666-6666-666666666666' -ApprovedSubscriptions @('$sub1', '$sub2', '$sub1') -OutputPath '$outDir' -RedactedArtifactDir '$artDir' -WorkloadExecutor { Set-Content -LiteralPath (Join-Path '$artDir' 'out.json') -Value '{"ok":true}' -Encoding utf8; @{ exitCode = 0 } } -TeardownExecutor { `$true } -UseLiveAzureHandlers -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z')) | Out-Null
`$cap | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath '$capPath' -Encoding utf8
"@
        $rBatchLive.ExitCode | Should -Be 0 -Because $rBatchLive.Output
        $cap = Read-RunnerJsonSafe -Path $capPath
        $cap['rgBlobUris'] | Should -Contain "https://stavdbmguard.blob.core.windows.net/detached-logs/$($b['batchId'])/g1-density/rg-registry/rg-0.json"
        $cap['rgBlobUris'] | Should -Contain "https://stavdbmguard.blob.core.windows.net/detached-logs/$($b['batchId'])/g1-density/rg-registry/rg-1.json"
        $cap['graphCalls'].Count | Should -Be 2
        @($cap['graphCalls'][0]).Count | Should -Be 2
        ($cap['graphCalls'][0] -join ',') | Should -Be ($cap['graphCalls'][1] -join ',')
    }

    It 'Regression: Invoke-AvdAzureSutUninstall uses api-version=2025-11-01-preview and tolerates 400/404 when policy-managed' {
        $sub = '22222222-2222-2222-2222-222222222222'
        $hpId = "/subscriptions/$sub/resourceGroups/rg-sut/providers/Microsoft.DesktopVirtualization/hostPools/hp-auto"
        $paDel = "/subscriptions/$sub/resourceGroups/rg-sut/providers/Microsoft.Authorization/policyAssignments/avd-sh-vm-applications"

        foreach ($statusCode in @(400, 404)) {
            $seenPaths = [System.Collections.Generic.List[string]]::new()
            $res = Invoke-AvdAzureSutUninstall -BatchId 'b20261228-0900' -GroupId 'g1' -HostPoolManagement 'automated' -ChainedMode -HostPoolResourceId $hpId -PolicyAssignmentIds @($paDel) -ArmInvoker {
                param($a)
                $seenPaths.Add([string]$a['Path'])
                if ($a['Method'] -eq 'GET' -and $a['Path'] -like '*sessionHostConfigurations/default*') {
                    throw "ARM GET $($a['Path']) failed with HTTP ${statusCode}: ResourceNotFound"
                }
                return @{}
            }
            $res.Status | Should -Be 'chained-vmapp-uninstalled'
            $res.RemovedPolicyAssignments | Should -Contain $paDel
            $res.UpdatedSessionHostConfiguration | Should -BeFalse
            (@($seenPaths | Where-Object { $_ -like '*sessionHostConfigurations/default?api-version=2025-11-01-preview*' })).Count | Should -Be 1
        }

        { Invoke-AvdAzureSutUninstall -BatchId 'b20261228-0900' -GroupId 'g1' -HostPoolManagement 'automated' -ChainedMode -HostPoolResourceId $hpId -ArmInvoker {
            param($a)
            if ($a['Method'] -eq 'GET') { throw 'ARM GET failed with HTTP 500: InternalServerError' }
            return @{}
        } } | Should -Throw '*500*'
    }

    It 'Regression: entrypoint.sh rejects leading, trailing, and empty-segment AVDBM_APPROVED_SUBSCRIPTIONS' {
        $bashBin = Get-PortableBashPath
        $bashBin | Should -Not -BeNullOrEmpty

        $entryPath = Join-Path $script:RunnerDir 'entrypoint.sh'
        $entryText = Get-Content -LiteralPath $entryPath -Raw
        $subMatch = [regex]::Match($entryText, '(?s)GUID_REGEX=[^\r\n]+.*?if \[ -n "\$\{AVDBM_APPROVED_SUBSCRIPTIONS:-\}" \]; then.*?\r?\nfi')
        $subMatch.Success | Should -BeTrue
        $dir = Join-Path $TestDrive 'reg-ep-subs'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $subCheckFile = Join-Path $dir 'sub_check.sh'
        $guidLine = [regex]::Match($entryText, "(?m)^GUID_REGEX='[^']+'").Value
        $ifBlock = [regex]::Match($entryText, '(?s)if \[ -n "\$\{AVDBM_APPROVED_SUBSCRIPTIONS:-\}" \]; then.*?\r?\nfi').Value
        $scriptBody = "set -euo pipefail`n$guidLine`n$ifBlock`n" -replace "`r`n", "`n"
        Write-Utf8NoBomFile -Path $subCheckFile -Content $scriptBody

        $validGuid = '22222222-2222-2222-2222-222222222222'
        foreach ($badSubs in @("$validGuid,", ",$validGuid", "$validGuid,,$validGuid")) {
            $prevSubEnv = $env:AVDBM_APPROVED_SUBSCRIPTIONS
            $env:AVDBM_APPROVED_SUBSCRIPTIONS = $badSubs
            try {
                $null = & $bashBin $subCheckFile 2>&1
                $LASTEXITCODE | Should -Not -Be 0 -Because "entrypoint.sh must reject malformed AVDBM_APPROVED_SUBSCRIPTIONS '$badSubs'"
            }
            finally {
                $env:AVDBM_APPROVED_SUBSCRIPTIONS = $prevSubEnv
            }
        }
    }

    It 'Regression: Get-RunnerBatchDigests -PreferEmbeddedSutEstimateDigest and New-AvdBenchmarkBatch preserve exact embedded estimateDigest' {
        $embeddedHex = 'a1b2c3d4' * 8
        $b = New-SyntheticBatchSpec -ExecutionMode 'local'
        $sutCfg = [ordered]@{ schema = 'deploy-config/v2'; path = 'poc'; labRunId = 'lab-dig-01' }
        $sutEst = [ordered]@{
            schema          = 'written-cost-estimate/v2'
            totalCeilingUsd = 68.63
            estimateDigest  = $embeddedHex
            pricedAtUtc     = '2026-12-28T12:00:00Z'
        }

        $dDefault = Get-RunnerBatchDigests -BatchObject $b -SutConfigObject $sutCfg -SutWrittenCostEstimate $sutEst
        $dDefault.SutEstimateDigest | Should -Not -Be $embeddedHex

        $dPrefer = Get-RunnerBatchDigests -BatchObject $b -SutConfigObject $sutCfg -SutWrittenCostEstimate $sutEst -PreferEmbeddedSutEstimateDigest
        $dPrefer.SutEstimateDigest | Should -Be $embeddedHex

        $sutEstNoDigest = [ordered]@{
            schema          = 'written-cost-estimate/v2'
            totalCeilingUsd = 68.63
            pricedAtUtc     = '2026-12-28T12:00:00Z'
        }
        $dFallback = Get-RunnerBatchDigests -BatchObject $b -SutConfigObject $sutCfg -SutWrittenCostEstimate $sutEstNoDigest -PreferEmbeddedSutEstimateDigest
        $dFallback.SutEstimateDigest | Should -Be $dDefault.SutEstimateDigest

        $dir = Join-Path $TestDrive 'reg-new-batch-dig'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $groupsPath = Join-Path $dir 'groups.json'
        $sutCfgPath = Join-Path $dir 'sut-config.json'
        $sutEstPath = Join-Path $dir 'written-cost-estimate.json'
        $chainPath = Join-Path $dir 'lifecycle-chain.json'
        $batchOutPath = Join-Path $dir 'batch.json'

        $runnerSha = Get-RunnerSha256Hex -Path $script:EngineScript
        $entrySha = Get-RunnerSha256Hex -Path (Join-Path $script:RunnerDir 'entrypoint.sh')
        Write-Utf8NoBomFile -Path $groupsPath -Content (@(
            @{
                groupId        = 'g1-dig'
                region         = 'centralus'
                estimatedHours = 1.0
                executionClass = 'attended'
                codeHashes     = @{
                    sourceRepo         = 'avd-ops/avd-benchmark'
                    sourceSha          = 'c' * 40
                    runnerScriptSha256 = $runnerSha
                    entrypointSha256   = $entrySha
                }
                trialParams    = @{
                    experimentMode  = 'FixedDensityAB'
                    trialsPerArm    = 7
                    driverCount     = 1
                    driverVmSku     = 'Standard_D4s_v5'
                    requiresSidecar = $false
                }
                steps          = @(
                    @{ stepId = 'run-batch'; scriptPath = 'scripts/runner/Invoke-AvdBenchmarkBatch.ps1'; sha256 = $runnerSha }
                )
            }
        ) | ConvertTo-Json -Depth 10)
        Write-Utf8NoBomFile -Path $sutCfgPath -Content ($sutCfg | ConvertTo-Json -Depth 6)
        Write-Utf8NoBomFile -Path $sutEstPath -Content ($sutEst | ConvertTo-Json -Depth 6)
        $cfgDig = Get-RunnerSha256Hex -Path $sutCfgPath
        Write-Utf8NoBomFile -Path $chainPath -Content ([ordered]@{
            deployConfigDigest = $cfgDig
            avdOpsCommit       = '3' * 40
            labRunId           = 'lab-dig-01'
            optInLabRgTeardown = $true
        } | ConvertTo-Json -Depth 6)

        $newBatchScript = Join-Path $script:RunnerDir 'New-AvdBenchmarkBatch.ps1'
        & $newBatchScript -BatchId 'b20261228-1200' -ExecutionMode 'local' -GuardTopology 'two-sub' `
            -CloudProfile 'commercial' -GuardSubscriptionId '11111111-1111-1111-1111-111111111111' `
            -TargetSubscriptionId '22222222-2222-2222-2222-222222222222' -RunnerCommit ('a' * 40) `
            -GroupsJsonPath $groupsPath -SutConfigPath $sutCfgPath -SutWrittenCostEstimatePath $sutEstPath `
            -LifecycleChainPath $chainPath -OutputPath $batchOutPath

        $built = Read-RunnerJsonSafe -Path $batchOutPath
        $built['lifecycleChain']['sutEstimateDigest'] | Should -Be $embeddedHex
        $built['writtenCostEstimate']['sutEstimateDigest'] | Should -Be $embeddedHex
    }

    It 'Regression: Get-RunnerBatchDigests handles missing or null groups without throwing' {
        $embeddedHex = 'b2c3d4e5' * 8
        $sutCfg = [ordered]@{ schema = 'deploy-config/v2'; path = 'poc'; labRunId = 'lab-empty-groups-01' }
        $sutEst = [ordered]@{
            schema          = 'written-cost-estimate/v2'
            totalCeilingUsd = 12.34
            estimateDigest  = $embeddedHex
            pricedAtUtc     = '2026-12-29T00:00:00Z'
        }

        $dEmpty = Get-RunnerBatchDigests -BatchObject @{} -SutConfigObject $sutCfg -SutWrittenCostEstimate $sutEst -PreferEmbeddedSutEstimateDigest
        $dEmpty.BatchEstimateDigest | Should -Match '^[0-9a-f]{64}$'
        $dEmpty.SutEstimateDigest | Should -Be $embeddedHex

        $dNull = Get-RunnerBatchDigests -BatchObject @{ groups = $null } -SutConfigObject $sutCfg -SutWrittenCostEstimate $sutEst -PreferEmbeddedSutEstimateDigest
        $dNull.BatchEstimateDigest | Should -Be $dEmpty.BatchEstimateDigest
        $dNull.SutEstimateDigest | Should -Be $embeddedHex
    }

    It 'Regression: Invoke-AvdBenchmarkBatch Step A forwards -UseKeyVaultLookup/-ApprovedKeyVaults and fails closed on missing or unapproved vaults' {
        $dir = Join-Path $TestDrive 'reg-step-a-kv'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $sutCfgPath = Join-Path $dir 'sut-config.json'
        $mockDeployPath = Join-Path $dir 'Mock-FedDeploy-KV.ps1'
        $capturedPath = Join-Path $dir 'captured-kv-calls.jsonl'
        $artDir = Join-Path $dir 'art'
        $outDir = Join-Path $dir 'out'
        New-Item -ItemType Directory -Path $artDir -Force | Out-Null

        Write-Utf8NoBomFile -Path $mockDeployPath -Content @"
param(
    [string]`$ConfigFile,
    [switch]`$Unattended,
    [decimal]`$ApproveEstimate,
    [string]`$ApproveEstimateDigest,
    [string]`$GoBatchRef,
    [string]`$OutputPath,
    [switch]`$UseKeyVaultLookup,
    [string[]]`$ApprovedKeyVaults,
    [switch]`$Teardown,
    [string]`$Resume,
    [string]`$TenantId,
    [string[]]`$ApprovedSubscriptions,
    [switch]`$Execute,
    [switch]`$DiscardLastCopy
)
`$entry = [ordered]@{
    mode              = if (`$Teardown) { 'teardown' } else { 'config' }
    useKeyVaultLookup = [bool]`$UseKeyVaultLookup
    approvedKeyVaults = @(`$ApprovedKeyVaults)
    unattended        = [bool]`$Unattended
} | ConvertTo-Json -Compress
[System.IO.File]::AppendAllText('$($capturedPath.Replace("'", "''"))', `$entry + "`n", [System.Text.UTF8Encoding]::new(`$false))
if (-not `$Teardown) {
    New-Item -ItemType Directory -Path `$OutputPath -Force | Out-Null
    `$cp = @{ createdResourceGroups = @('/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-avd-lab-kv') } | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText((Join-Path `$OutputPath 'deploy-checkpoint.json'), `$cp, [System.Text.UTF8Encoding]::new(`$false))
    `$handoff = @{
        schema = 'federalavd-handoff/v1'; exportMode = 'local-attach'; path = 'poc'; cloud = 'commercial'; identitySolution = 'EntraKerberos-CloudOnly'; isLab = `$true
        outputs = @{
            hostPoolResourceId = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-avd-lab-kv/providers/Microsoft.DesktopVirtualization/hostPools/hp-kv'
            hostResourceGroupId = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-avd-lab-kv'
            createdResourceGroups = @('/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-avd-lab-kv')
            logAnalyticsWorkspaceResourceId = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-avd-lab-kv/providers/Microsoft.OperationalInsights/workspaces/la-kv'
        }
    } | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText((Join-Path `$OutputPath 'federalavd-handoff-local-attach.json'), `$handoff, [System.Text.UTF8Encoding]::new(`$false))
}
exit 0
"@

        $sub1 = '22222222-2222-2222-2222-222222222222'
        $tenant1 = '66666666-6666-6666-6666-666666666666'
        $sutCfg = [ordered]@{
            schema = 'deploy-config/v2'; path = 'poc'; labRunId = 'lab-run-kv-01'
            tenantId = $tenant1; targetSubscriptionId = $sub1
            approvedSubscriptions = @($sub1); isLab = $true
            keyVaultSecretRefs = [ordered]@{
                virtualMachineAdminUserName = [ordered]@{ vaultName = 'kv-lab-01'; secretName = 'vm-user' }
                virtualMachineAdminPassword = [ordered]@{ vaultName = 'kv-lab-02'; secretName = 'vm-pass' }
            }
        }
        Write-Utf8NoBomFile -Path $sutCfgPath -Content ($sutCfg | ConvertTo-Json -Depth 6)
        $cfgDig = Get-RunnerSha256Hex -Path $sutCfgPath
        $chain = [ordered]@{ deployConfigDigest = $cfgDig; sutEstimateDigest = '2' * 64; avdOpsCommit = '3' * 40; labRunId = 'lab-run-kv-01'; optInLabRgTeardown = $true }
        $b = New-SyntheticBatchSpec -ExecutionMode 'local' -LifecycleChain $chain
        $inp = New-CleanGateInputs -RootDir $dir -Batch $b

        # Fail closed: missing -ApprovedKeyVaults when keyVaultSecretRefs is present
        $rFail1 = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:EngineScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -SutConfigPath '$sutCfgPath' -FederalAvdDeployScript '$mockDeployPath' -TenantId '$tenant1' -ApprovedSubscriptions @('$sub1') -OutputPath '$(Join-Path $outDir 'fail1')' -RedactedArtifactDir '$artDir' -ClaimHandler { `$true } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rFail1.ExitCode | Should -Not -Be 0
        $rFail1.Output | Should -Match 'requires -UseKeyVaultLookup and -ApprovedKeyVaults'

        # Fail closed: -UseKeyVaultLookup without -ApprovedKeyVaults
        $rFail2 = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:EngineScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -SutConfigPath '$sutCfgPath' -FederalAvdDeployScript '$mockDeployPath' -TenantId '$tenant1' -ApprovedSubscriptions @('$sub1') -UseKeyVaultLookup -OutputPath '$(Join-Path $outDir 'fail2')' -RedactedArtifactDir '$artDir' -ClaimHandler { `$true } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rFail2.ExitCode | Should -Not -Be 0
        $rFail2.Output | Should -Match 'requires non-empty -ApprovedKeyVaults'

        # Fail closed: unapproved vault referenced by keyVaultSecretRefs
        $rFail3 = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:EngineScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -SutConfigPath '$sutCfgPath' -FederalAvdDeployScript '$mockDeployPath' -TenantId '$tenant1' -ApprovedSubscriptions @('$sub1') -UseKeyVaultLookup -ApprovedKeyVaults @('kv-lab-01') -OutputPath '$(Join-Path $outDir 'fail3')' -RedactedArtifactDir '$artDir' -ClaimHandler { `$true } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z'))
"@
        $rFail3.ExitCode | Should -Not -Be 0
        $rFail3.Output | Should -Match "unapproved Key Vault 'kv-lab-02'"

        if (Test-Path -LiteralPath $capturedPath) {
            $preCalls = @(Get-Content -LiteralPath $capturedPath | ForEach-Object { $_ | ConvertFrom-Json })
            @($preCalls | Where-Object { $_.mode -eq 'config' }).Count | Should -Be 0
        }

        # Success: both vaults explicitly allowlisted
        $okOut = Join-Path $outDir 'ok'
        $rOk = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
& '$($script:EngineScript)' -BatchFile '$($inp.BatchPath)' -ApprovalFile '$($inp.ApprovalPath)' -GroupId 'g1-density' -SutConfigPath '$sutCfgPath' -FederalAvdDeployScript '$mockDeployPath' -TenantId '$tenant1' -ApprovedSubscriptions @('$sub1') -UseKeyVaultLookup -ApprovedKeyVaults @('kv-lab-01', 'kv-lab-02') -OutputPath '$okOut' -RedactedArtifactDir '$artDir' -ClaimHandler { `$true } -ResourceGraphDiffer { @{ leftovers = @() } } -NowUtc ([datetimeoffset]::Parse('2026-12-26T18:10:00Z')) | Out-Null
"@
        $rOk.ExitCode | Should -Be 0 -Because $rOk.Output

        $calls = @(Get-Content -LiteralPath $capturedPath | ForEach-Object { $_ | ConvertFrom-Json })
        $configCalls = @($calls | Where-Object { $_.mode -eq 'config' })
        $configCalls.Count | Should -Be 1
        $configCall = $configCalls[0]
        $configCall.useKeyVaultLookup | Should -BeTrue
        $configCall.approvedKeyVaults | Should -HaveCount 2
        $configCall.approvedKeyVaults | Should -Contain 'kv-lab-01'
        $configCall.approvedKeyVaults | Should -Contain 'kv-lab-02'
    }

    It 'Regression: Register-AvdAzureStageRgs RunStepAWithWatcher forwards multi-element string[] and decimal params intact' {
        $dir = Join-Path $TestDrive 'reg-watcher-splat'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $mockDeployPath = Join-Path $dir 'Mock-WatcherDeploy.ps1'
        $outDir = Join-Path $dir 'out'
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
        $captureFile = Join-Path $dir 'watcher-captured.json'
        $commCtx = [pscustomobject]@{
            Tenant       = [pscustomobject]@{ Id = '66666666-6666-6666-6666-666666666666' }
            Subscription = [pscustomobject]@{ Id = '22222222-2222-2222-2222-222222222222' }
            Environment  = [pscustomobject]@{
                Name                             = 'AzureCloud'
                ResourceManagerUrl               = 'https://management.azure.com/'
                StorageEndpointSuffix            = 'core.windows.net'
                AzureKeyVaultDnsSuffix           = 'vault.azure.net'
                AzureOperationalInsightsEndpoint = 'https://api.loganalytics.io/v1'
            }
        }

        Write-Utf8NoBomFile -Path $mockDeployPath -Content @"
param(
    [switch]`$UseKeyVaultLookup,
    [string[]]`$ApprovedKeyVaults,
    [decimal]`$ApproveEstimate,
    [string]`$GoBatchRef,
    [string]`$OutputPath
)
[ordered]@{
    useKeyVaultLookup = [bool]`$UseKeyVaultLookup
    approvedKeyVaults = @(`$ApprovedKeyVaults)
    approveEstimate   = `$ApproveEstimate
    goBatchRef        = `$GoBatchRef
    outputPath        = `$OutputPath
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath '$($captureFile.Replace("'", "''"))' -Encoding utf8
exit 0
"@

        $res = Register-AvdAzureStageRgs -Mode 'RunStepAWithWatcher' -BatchId 'b20261228-1200' -GroupId 'g1' `
            -StorageAccountName 'stavdbmguard' -ContainerName 'detached-logs' -DeployScriptPath $mockDeployPath `
            -DeployCommandParams ([ordered]@{
                UseKeyVaultLookup = $true
                ApprovedKeyVaults = @('kv-a', 'kv-b')
                ApproveEstimate   = [decimal]68.63
                GoBatchRef        = 'go batch b20261228-1200 $70.10'
                OutputPath        = $outDir
            }) `
            -CheckpointPath (Join-Path $outDir 'deploy-checkpoint.json') `
            -Context $commCtx -RepoRoot $script:RepoRoot `
            -BlobWriter { param($b) } -PollIntervalSeconds 1 -SleepFn { param($s) Start-Sleep -Milliseconds 50 }

        $res.ExitCode | Should -Be 0
        $cap = Read-RunnerJsonSafe -Path $captureFile
        $cap['useKeyVaultLookup'] | Should -BeTrue
        $cap['approvedKeyVaults'] | Should -HaveCount 2
        $cap['approvedKeyVaults'][0] | Should -Be 'kv-a'
        $cap['approvedKeyVaults'][1] | Should -Be 'kv-b'
        [decimal]$cap['approveEstimate'] | Should -Be ([decimal]68.63)
        $cap['goBatchRef'] | Should -Be 'go batch b20261228-1200 $70.10'
        $cap['outputPath'] | Should -Be $outDir
    }

    It 'Regression: Automation runbooks sign in with managed identity per CloudProfile and Deadline downloads via BlobBaseClient under StrictMode' {
        $guardStopScript = Join-Path $script:AutomationDir 'Invoke-AvdBenchmarkGuardStop.ps1'
        $deadlineScript = Join-Path $script:AutomationDir 'Invoke-AvdBenchmarkDeadline.ps1'
        $guardSub = '11111111-1111-1111-1111-111111111111'
        $targetSub = '22222222-2222-2222-2222-222222222222'
        $batchId = 'b20261228-1200'
        $groupId = 'g1-mi'
        $batchRgId = "/subscriptions/$targetSub/resourceGroups/avd-bm-batch-$batchId"

        $cloudCases = @(
            @{ Profile = 'commercial'; AzEnv = 'AzureCloud' },
            @{ Profile = 'usgov'; AzEnv = 'AzureUSGovernment' },
            @{ Profile = 'ussec'; AzEnv = 'USSEC' },
            @{ Profile = 'usnat'; AzEnv = 'USNat' }
        )

        foreach ($case in $cloudCases) {
            $prof = $case.Profile
            $expectedEnv = $case.AzEnv
            $gsCapture = Join-Path $TestDrive "gs-mi-$prof.json"
            $rGs = Invoke-RunnerPwsh -ScriptBody @"
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
`$global:connected = `$false
`$global:events = [System.Collections.Generic.List[string]]::new()
function Get-AzContext {
    param([string]`$ErrorAction)
    if (-not `$global:connected) { return `$null }
    return [pscustomobject]@{ Account = [pscustomobject]@{ Id = 'msi-guard' } }
}
function Connect-AzAccount {
    param([switch]`$Identity, [string]`$Environment, [string]`$ErrorAction)
    if (-not `$Identity) { throw 'Expected -Identity' }
    `$global:events.Add("connect:`$Environment")
    `$global:connected = `$true
}
function Set-AzContext {
    param([string]`$SubscriptionId, [string]`$ErrorAction)
    if (-not `$global:connected) { throw 'Set-AzContext called before Connect-AzAccount' }
    `$global:events.Add("setctx:`$SubscriptionId")
}
function Invoke-AzRestMethod {
    param([string]`$Method, [string]`$Path, [string]`$ErrorAction)
    if (-not `$global:connected) { throw 'Invoke-AzRestMethod called before Connect-AzAccount' }
    `$global:events.Add("rest:`$Method")
    return [pscustomobject]@{ StatusCode = 200; Content = '{}' }
}
`$out = & '$($guardStopScript.Replace("'", "''"))' -SubscriptionId '$targetSub' -ResourceGroupName 'rg-avdbm-runner-test' -ContainerGroupName 'aci-test' -CloudProfile '$prof'
`$rc = `$LASTEXITCODE
if (`$rc -ne 0) { Write-Output (`$out -join "`n") }
[ordered]@{
    exitCode = `$rc
    events   = @(`$global:events.ToArray())
    result   = ((`$out -join "`n") | ConvertFrom-Json)
} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath '$($gsCapture.Replace("'", "''"))' -Encoding utf8
exit `$rc
"@
            $rGs.ExitCode | Should -Be 0 -Because "GuardStop ($prof): $($rGs.Output)"
            $gs = Read-RunnerJsonSafe -Path $gsCapture
            $gs['result']['outcome'] | Should -Be 'stopped'
            $gs['events'][0] | Should -Be "connect:$expectedEnv"
            $gs['events'][1] | Should -Be "setctx:$targetSub"
            $gs['events'][2] | Should -Be 'rest:POST'
        }

        foreach ($case in @(@{ Profile = 'commercial'; AzEnv = 'AzureCloud' }, @{ Profile = 'usgov'; AzEnv = 'AzureUSGovernment' })) {
            $prof = $case.Profile
            $expectedEnv = $case.AzEnv
            $dlCapture = Join-Path $TestDrive "dl-mi-$prof.json"
            $rDl = Invoke-RunnerPwsh -ScriptBody @"
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
`$global:connected = `$false
`$global:events = [System.Collections.Generic.List[string]]::new()
`$global:blobBaseCalls = 0
`$global:uploaded = @{}
function Get-AzContext {
    param([string]`$ErrorAction)
    if (-not `$global:connected) { return `$null }
    return [pscustomobject]@{ Account = [pscustomobject]@{ Id = 'msi-runs' } }
}
function Connect-AzAccount {
    param([switch]`$Identity, [string]`$Environment, [string]`$ErrorAction)
    if (-not `$Identity) { throw 'Expected -Identity' }
    `$global:events.Add("connect:`$Environment")
    `$global:connected = `$true
}
function Set-AzContext {
    param([string]`$SubscriptionId, [string]`$ErrorAction)
    if (-not `$global:connected) { throw 'Set-AzContext called before Connect-AzAccount' }
    `$global:events.Add("setctx:`$SubscriptionId")
}
function New-AzStorageContext {
    param([string]`$StorageAccountName, [switch]`$UseConnectedAccount, [string]`$ErrorAction)
    return [pscustomobject]@{ StorageAccountName = `$StorageAccountName }
}
function Get-AzStorageBlob {
    param([string]`$Container, [string]`$Blob, `$Context, [string]`$ErrorAction)
    `$payload = if (`$Blob -eq '$batchId/$groupId/rg-registry/rg-0.json') {
        (@{ schema = 'avd-rg-registry/v1'; candidate = `$false; resourceGroupIds = @('$batchRgId') } | ConvertTo-Json -Compress)
    } elseif (`$Blob -eq '$batchId/$groupId/pre-run-rg-snapshot.json') {
        (@{ resourceGroupIds = @() } | ConvertTo-Json -Compress)
    } else {
        return `$null
    }
    `$bytes = [System.Text.UTF8Encoding]::new(`$false).GetBytes(`$payload)
    `$client = [pscustomobject]@{ PayloadBytes = `$bytes }
    `$client | Add-Member -MemberType ScriptMethod -Name 'DownloadToAsync' -Value {
        param([string]`$Destination, [System.Threading.CancellationToken]`$Token)
        `$global:blobBaseCalls++
        [System.IO.File]::WriteAllBytes(`$Destination, `$this.PayloadBytes)
        return [System.Threading.Tasks.Task]::CompletedTask
    }
    # Deliberately omit ICloudBlob to match Az.Storage >= 5.0 under Set-StrictMode.
    return [pscustomobject]@{
        Length         = `$bytes.Length
        BlobBaseClient = `$client
    }
}
function Set-AzStorageBlobContent {
    param([string]`$Container, [string]`$File, [string]`$Blob, `$Context, [switch]`$Force, [string]`$ErrorAction)
    `$global:uploaded["`$Container/`$Blob"] = [System.IO.File]::ReadAllBytes(`$File)
    return [pscustomobject]@{ Name = `$Blob }
}
function Get-AzStorageBlobContent {
    param([string]`$Container, [string]`$Blob, [string]`$Destination, `$Context, [switch]`$Force, [string]`$ErrorAction)
    `$key = "`$Container/`$Blob"
    if (-not `$global:uploaded.ContainsKey(`$key)) { throw "Unexpected blob download: `$key" }
    [System.IO.File]::WriteAllBytes(`$Destination, `$global:uploaded[`$key])
}
function Get-AzResourceGroup {
    param([string]`$Name, [string]`$ErrorAction)
    return [pscustomobject]@{ ResourceGroupName = `$Name; Tags = @{ 'avdbm-batch-id' = '$batchId' } }
}
function Get-AzVM {
    param([string]`$ResourceGroupName, [string]`$ErrorAction)
    return @()
}
function Get-AzResource {
    param([string]`$ResourceGroupName, [string]`$ErrorAction)
    `$global:events.Add("getres:`$ResourceGroupName")
    return @()
}
function Remove-AzResourceGroup {
    param([string]`$Name, [switch]`$Force, [string]`$ErrorAction)
    `$global:events.Add("removerg:`$Name")
}
`$out = & '$($deadlineScript.Replace("'", "''"))' -BatchId '$batchId' -GroupId '$groupId' -RegisteredResourceGroupIds @('$batchRgId') -GuardStorageAccountName 'stavdbmguard' -GuardSubscriptionId '$guardSub' -TargetSubscriptionId '$targetSub' -CloudProfile '$prof'
`$rc = `$LASTEXITCODE
if (`$rc -ne 0) { Write-Output (`$out -join "`n") }
[ordered]@{
    exitCode      = `$rc
    blobBaseCalls = `$global:blobBaseCalls
    events        = @(`$global:events.ToArray())
    result        = ((`$out -join "`n") | ConvertFrom-Json)
} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath '$($dlCapture.Replace("'", "''"))' -Encoding utf8
exit `$rc
"@
            $rDl.ExitCode | Should -Be 0 -Because "Deadline ($prof): $($rDl.Output)"
            $dl = Read-RunnerJsonSafe -Path $dlCapture
            $dl['result']['outcome'] | Should -Be 'reaped'
            $dl['blobBaseCalls'] | Should -Be 2
            $dl['events'][0] | Should -Be "connect:$expectedEnv"
            $dl['events'][1] | Should -Be "setctx:$guardSub"
            $dl['events'] | Should -Contain "getres:avd-bm-batch-$batchId"
            $dl['events'] | Should -Contain "removerg:avd-bm-batch-$batchId"
        }
    }

    It 'Regression: Resolve-AvdCloudEndpoints supports ConcurrentDictionary and Dictionary ExtendedProperties' {
        foreach ($dictKind in @('ConcurrentDictionary', 'Dictionary')) {
            $extProps = if ($dictKind -eq 'ConcurrentDictionary') {
                [System.Collections.Concurrent.ConcurrentDictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            } else {
                [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            }
            $extProps['OperationalInsightsEndpoint'] = 'https://api.loganalytics.io'
            $extProps['OperationalInsightsEndpointResourceId'] = 'https://api.loganalytics.io'

            $fakeCtx = [pscustomobject]@{
                Environment = [pscustomobject]@{
                    Name                   = 'AzureCloud'
                    ResourceManagerUrl     = 'https://management.azure.com/'
                    StorageEndpointSuffix  = 'core.windows.net'
                    AzureKeyVaultDnsSuffix = 'vault.azure.net'
                    ExtendedProperties     = $extProps
                }
            }

            $eps = Resolve-AvdCloudEndpoints -CloudProfile 'commercial' -Context $fakeCtx
            $eps.LogAnalyticsApiEndpoint | Should -Be 'https://api.loganalytics.io' -Because "dictKind=$dictKind"
            $eps.LogAnalyticsAudience | Should -Be 'https://api.loganalytics.io' -Because "dictKind=$dictKind"
        }
    }

    It 'Regression: Invoke-AvdBenchmarkDeadline declares Automation-safe parameter types and accepts JSON/CSV/bool inputs' {
        $deadlineScript = Join-Path $script:AutomationDir 'Invoke-AvdBenchmarkDeadline.ps1'
        $cmd = Get-Command -Name $deadlineScript
        $cmd.Parameters['IncludeChainedFederalAvdTeardown'].ParameterType | Should -Be ([bool])
        foreach ($arrParam in @('RegisteredResourceGroupIds', 'ExcludedResourceGroupIds', 'PreRunResourceGroupIds')) {
            $cmd.Parameters[$arrParam].ParameterType | Should -Be ([object])
        }

        $targetSub = '22222222-2222-2222-2222-222222222222'
        $guardSub = '11111111-1111-1111-1111-111111111111'
        $batchId = 'b20261230-0536'
        $batchRgId = "/subscriptions/$targetSub/resourceGroups/avd-bm-batch-$batchId"
        $exclRgId = "/subscriptions/$targetSub/resourceGroups/rg-bm80-kv"
        $preRgId = "/subscriptions/$targetSub/resourceGroups/rg-existing"
        $regJson = ConvertTo-Json -InputObject @($batchRgId) -Compress
        $exclCsv = "$exclRgId,$preRgId"
        $preJson = '[]'

        $rDl = Invoke-RunnerPwsh -ScriptBody @"
`$ErrorActionPreference = 'Stop'
`$out = & '$($deadlineScript.Replace("'", "''"))' ``
    -BatchId '$batchId' ``
    -GroupId 'g4-reaper' ``
    -RegisteredResourceGroupIds '$regJson' ``
    -ExcludedResourceGroupIds '$exclCsv' ``
    -PreRunResourceGroupIds '$preJson' ``
    -GuardStorageAccountName 'stavdbmguard' ``
    -GuardSubscriptionId '$guardSub' ``
    -TargetSubscriptionId '$targetSub' ``
    -IncludeChainedFederalAvdTeardown `$true ``
    -DryRun
`$rc = `$LASTEXITCODE
if (`$rc -ne 0) { Write-Output (`$out -join "`n") }
`$out -join "`n"
exit `$rc
"@
        $rDl.ExitCode | Should -Be 0 -Because $rDl.Output
        $parsed = $rDl.Output | ConvertFrom-Json
        $parsed.outcome | Should -Be 'dry-run'
        $parsed.batchId | Should -Be $batchId
    }

    It 'Regression: child-pwsh splats preserve exact decimal precision for ApproveEstimate (152.54)' {
        $outDir = Join-Path $TestDrive 'dec-splat'
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
        $mockDeployPath = Join-Path $outDir 'mock-deploy-dec.ps1'
        $captureFile = Join-Path $outDir 'capture-dec.json'
        $commCtx = [pscustomobject]@{
            Environment = [pscustomobject]@{
                Name                             = 'AzureCloud'
                ResourceManagerUrl               = 'https://management.azure.com/'
                StorageEndpointSuffix            = 'core.windows.net'
                AzureKeyVaultDnsSuffix           = 'vault.azure.net'
                AzureOperationalInsightsEndpoint = 'https://api.loganalytics.io/v1'
            }
        }

        Write-Utf8NoBomFile -Path $mockDeployPath -Content @"
param(
    [decimal]`$ApproveEstimate,
    [string]`$ConfigFile,
    [switch]`$Unattended,
    [string]`$ApproveEstimateDigest,
    [string]`$GoBatchRef,
    [string]`$OutputPath
)
`$exact = 152.54d
[ordered]@{
    approveEstimateText = `$ApproveEstimate.ToString([System.Globalization.CultureInfo]::InvariantCulture)
    equalsExpected      = (`$ApproveEstimate -eq `$exact)
    computedExceeds     = (`$exact -gt `$ApproveEstimate)
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath '$($captureFile.Replace("'", "''"))' -Encoding utf8
exit 0
"@

        # 1. AvdBenchmarkAzureHandlers.psm1 (RunStepAWithWatcher) child splat
        $res = Register-AvdAzureStageRgs -Mode 'RunStepAWithWatcher' -BatchId 'b20261230-1938' -GroupId 'g-dec' `
            -StorageAccountName 'stavdbmguard' -ContainerName 'detached-logs' -DeployScriptPath $mockDeployPath `
            -DeployCommandParams ([ordered]@{
                ApproveEstimate = 152.54d
                GoBatchRef      = 'go batch b20261230-1938 $152.54'
                OutputPath      = $outDir
            }) `
            -CheckpointPath (Join-Path $outDir 'deploy-checkpoint.json') `
            -Context $commCtx -RepoRoot $script:RepoRoot `
            -BlobWriter { param($b) } -PollIntervalSeconds 1 -SleepFn { param($s) Start-Sleep -Milliseconds 50 }

        $res.ExitCode | Should -Be 0
        $cap = Read-RunnerJsonSafe -Path $captureFile
        $cap['approveEstimateText'] | Should -Be '152.54'
        $cap['equalsExpected'] | Should -BeTrue
        $cap['computedExceeds'] | Should -BeFalse

        # 2. Invoke-AvdBenchmarkBatch.ps1 (chained Step A offline child splat)
        $batchDir = Join-Path $TestDrive 'dec-batch'
        New-Item -ItemType Directory -Path $batchDir -Force | Out-Null
        $sutCfgPath = Join-Path $batchDir 'sut-config.json'
        $sutEstPath = Join-Path $batchDir 'sut-est.json'
        $groupsPath = Join-Path $batchDir 'groups.json'
        $chainPath = Join-Path $batchDir 'chain.json'
        $batchPath = Join-Path $batchDir 'batch.json'
        $approvalPath = Join-Path $batchDir 'approval.json'
        $captureBatchFile = Join-Path $batchDir 'capture-batch-dec.json'
        $mockBatchDeploy = Join-Path $batchDir 'mock-batch-deploy.ps1'
        $tenantId = '33333333-3333-3333-3333-333333333333'
        $targetSub = '22222222-2222-2222-2222-222222222222'
        $guardSub = '11111111-1111-1111-1111-111111111111'
        $opOid = '44444444-4444-4444-4444-444444444444'
        $commitSha = 'a' * 40
        $runnerSha = Get-RunnerSha256Hex -Path (Join-Path $script:RunnerDir 'Invoke-AvdBenchmarkBatch.ps1')
        $epSha = Get-RunnerSha256Hex -Path (Join-Path $script:RunnerDir 'entrypoint.sh')

        Write-Utf8NoBomFile -Path $mockBatchDeploy -Content @"
param(
    [string]`$ConfigFile,
    [switch]`$Unattended,
    [decimal]`$ApproveEstimate,
    [string]`$ApproveEstimateDigest,
    [string]`$GoBatchRef,
    [string]`$OutputPath
)
`$exact = 152.54d
[ordered]@{
    approveEstimateText = `$ApproveEstimate.ToString([System.Globalization.CultureInfo]::InvariantCulture)
    equalsExpected      = (`$ApproveEstimate -eq `$exact)
    computedExceeds     = (`$exact -gt `$ApproveEstimate)
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath '$($captureBatchFile.Replace("'", "''"))' -Encoding utf8
if (-not (Test-Path -LiteralPath `$OutputPath)) { New-Item -ItemType Directory -Path `$OutputPath -Force | Out-Null }
exit 0
"@

        Write-Utf8NoBomFile -Path $sutCfgPath -Content (@{
            schema                = 'deploy-config/v2'
            labRunId              = 'bm80-dec-test'
            tenantId              = $tenantId
            targetSubscriptionId  = $targetSub
            approvedSubscriptions = @($targetSub)
            isLab                 = $true
        } | ConvertTo-Json -Depth 4)
        $cfgDigest = Get-RunnerSha256Hex -Path $sutCfgPath
        $sutEstObj = [ordered]@{ totalCeilingUsd = 152.54d; estimateDigest = ('b' * 64) }
        Write-Utf8NoBomFile -Path $sutEstPath -Content ($sutEstObj | ConvertTo-Json -Depth 4)
        Write-Utf8NoBomFile -Path $groupsPath -Content (ConvertTo-Json -Depth 8 -InputObject @(@{
            groupId        = 'g-dec'
            executionClass = 'attended'
            region         = 'centralus'
            estimatedHours = 1.0
            codeHashes     = @{
                sourceRepo         = 'avd-ops/avd-benchmark'
                sourceSha          = $commitSha
                runnerScriptSha256 = $runnerSha
                entrypointSha256   = $epSha
            }
            trialParams    = @{
                experimentMode  = 'PreFlight'
                trialsPerArm    = 1
                driverVmSku     = 'Standard_D4as_v6'
                driverCount     = 1
                requiresSidecar = $false
            }
            steps          = @(@{
                stepId     = 'chained-sut'
                scriptPath = 'scripts/runner/Invoke-AvdBenchmarkBatch.ps1'
                sha256     = $runnerSha
            })
        }))
        Write-Utf8NoBomFile -Path $chainPath -Content (@{
            deployConfigDigest = $cfgDigest
            sutEstimateDigest  = ('b' * 64)
            avdOpsCommit       = $commitSha
            labRunId           = 'bm80-dec-test'
            optInLabRgTeardown = $true
        } | ConvertTo-Json -Depth 4)

        $newBatchScript = Join-Path $script:RunnerDir 'New-AvdBenchmarkBatch.ps1'
        $approveScript = Join-Path $script:RunnerDir 'Approve-AvdBenchmarkBatch.ps1'
        $invokeScript = Join-Path $script:RunnerDir 'Invoke-AvdBenchmarkBatch.ps1'
        & $newBatchScript -BatchId 'b20261230-1938' -ExecutionMode 'local' -GuardTopology 'two-sub' -CloudProfile 'commercial' `
            -MaxDriverVms 1 -RunnerCommit $commitSha -GuardSubscriptionId $guardSub -TargetSubscriptionId $targetSub `
            -GroupsJsonPath $groupsPath -SutConfigPath $sutCfgPath -SutWrittenCostEstimatePath $sutEstPath `
            -LifecycleChainPath $chainPath -OutputPath $batchPath
        $bObj = Read-RunnerJsonSafe -Path $batchPath
        $ceilUsd = [decimal]$bObj['writtenCostEstimate']['totalCeilingUsd']
        $goRef = "go batch b20261230-1938 `$$($ceilUsd.ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture))"
        & $approveScript -BatchFile $batchPath -GoBatchRef $goRef -ApprovedUsd $ceilUsd -OperatorObjectId $opOid -ApprovalOutputPath $approvalPath

        $batchOutDir = Join-Path $batchDir 'out'
        New-Item -ItemType Directory -Path $batchOutDir -Force | Out-Null
        $null = & $invokeScript -BatchFile $batchPath -ApprovalFile $approvalPath -GroupId 'g-dec' `
            -SutConfigPath $sutCfgPath -FederalAvdDeployScript $mockBatchDeploy `
            -TenantId $tenantId -ApprovedSubscriptions @($targetSub) -OutputPath $batchOutDir `
            -TeardownExecutor { $true } -ResourceGraphDiffer { @{ leftovers = @() } } 2>&1

        Test-Path -LiteralPath $captureBatchFile -PathType Leaf | Should -BeTrue
        $capBatch = Read-RunnerJsonSafe -Path $captureBatchFile
        $capBatch['approveEstimateText'] | Should -Be '152.54'
        $capBatch['equalsExpected'] | Should -BeTrue
        $capBatch['computedExceeds'] | Should -BeFalse
    }

    It 'Regression: live-mode Invoke-AvdBenchmarkDeadline tolerates already-absent RG (404) and fails closed on non-404 errors' {
        $deadlineScript = Join-Path $script:AutomationDir 'Invoke-AvdBenchmarkDeadline.ps1'
        $guardSub = '11111111-1111-1111-1111-111111111111'
        $targetSub = '22222222-2222-2222-2222-222222222222'
        $batchId = 'b20261230-1938'
        $groupId = 'g4-absent'
        $absentRgId = "/subscriptions/$targetSub/resourceGroups/avd-bm-batch-$batchId"
        $presentRgId = "/subscriptions/$targetSub/resourceGroups/rg-avd-bm80g4-live"
        $dlCapture = Join-Path $TestDrive 'dl-absent.json'

        $rOk = Invoke-RunnerPwsh -ScriptBody @"
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
`$global:uploaded = @{}
`$global:removed = [System.Collections.Generic.List[string]]::new()
function Get-AzContext {
    param([string]`$ErrorAction)
    return [pscustomobject]@{ Account = [pscustomobject]@{ Id = 'msi-runs' } }
}
function Set-AzContext { param([string]`$SubscriptionId, [string]`$ErrorAction) }
function New-AzStorageContext {
    param([string]`$StorageAccountName, [switch]`$UseConnectedAccount, [string]`$ErrorAction)
    return [pscustomobject]@{ StorageAccountName = `$StorageAccountName }
}
function Get-AzStorageBlob {
    param([string]`$Container, [string]`$Blob, `$Context, [string]`$ErrorAction)
    `$payload = if (`$Blob -eq '$batchId/$groupId/rg-registry/rg-0.json') {
        (@{ schema = 'avd-rg-registry/v1'; candidate = `$false; resourceGroupIds = @('$absentRgId', '$presentRgId') } | ConvertTo-Json -Compress)
    } elseif (`$Blob -eq '$batchId/$groupId/pre-run-rg-snapshot.json') {
        (@{ resourceGroupIds = @() } | ConvertTo-Json -Compress)
    } else {
        return `$null
    }
    `$bytes = [System.Text.UTF8Encoding]::new(`$false).GetBytes(`$payload)
    `$client = [pscustomobject]@{ PayloadBytes = `$bytes }
    `$client | Add-Member -MemberType ScriptMethod -Name 'DownloadToAsync' -Value {
        param([string]`$Destination, [System.Threading.CancellationToken]`$Token)
        [System.IO.File]::WriteAllBytes(`$Destination, `$this.PayloadBytes)
        return [System.Threading.Tasks.Task]::CompletedTask
    }
    return [pscustomobject]@{ Length = `$bytes.Length; BlobBaseClient = `$client }
}
function Set-AzStorageBlobContent {
    param([string]`$Container, [string]`$File, [string]`$Blob, `$Context, [switch]`$Force, [string]`$ErrorAction)
    `$global:uploaded["`$Container/`$Blob"] = [System.IO.File]::ReadAllBytes(`$File)
    return [pscustomobject]@{ Name = `$Blob }
}
function Get-AzStorageBlobContent {
    param([string]`$Container, [string]`$Blob, [string]`$Destination, `$Context, [switch]`$Force, [string]`$ErrorAction)
    [System.IO.File]::WriteAllBytes(`$Destination, `$global:uploaded["`$Container/`$Blob"])
}
function Get-AzResourceGroup {
    param([string]`$Name, [string]`$ErrorAction)
    if (`$Name -eq 'avd-bm-batch-$batchId') {
        throw 'Provided resource group does not exist.'
    }
    return [pscustomobject]@{ ResourceGroupName = `$Name; Tags = @{ 'avdbm-batch-id' = '$batchId' } }
}
function Get-AzVM { param([string]`$ResourceGroupName, [string]`$ErrorAction) return @() }
function Get-AzResource { param([string]`$ResourceGroupName, [string]`$ErrorAction) return @() }
function Remove-AzResourceGroup {
    param([string]`$Name, [switch]`$Force, [string]`$ErrorAction)
    `$global:removed.Add(`$Name)
}
`$out = & '$($deadlineScript.Replace("'", "''"))' -BatchId '$batchId' -GroupId '$groupId' -RegisteredResourceGroupIds @('$absentRgId', '$presentRgId') -AllowedSutRgPrefix 'rg-avd-bm80g4' -GuardStorageAccountName 'stavdbmguard' -GuardSubscriptionId '$guardSub' -TargetSubscriptionId '$targetSub'
`$rc = `$LASTEXITCODE
if (`$rc -ne 0) { Write-Output (`$out -join "`n") }
[ordered]@{
    exitCode = `$rc
    removed  = @(`$global:removed.ToArray())
    result   = ((`$out -join "`n") | ConvertFrom-Json)
} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath '$($dlCapture.Replace("'", "''"))' -Encoding utf8
exit `$rc
"@
        $rOk.ExitCode | Should -Be 0 -Because "absent RG should be skipped idempotently: $($rOk.Output)"
        $cap = Read-RunnerJsonSafe -Path $dlCapture
        $cap['result']['outcome'] | Should -Be 'reaped'
        $cap['result']['alreadyAbsentResourceGroups'] | Should -Contain $absentRgId
        $cap['result']['deletedResourceGroups'] | Should -Contain $presentRgId
        $cap['result']['deletedResourceGroups'] | Should -Not -Contain $absentRgId
        $cap['removed'] | Should -Contain 'rg-avd-bm80g4-live'

        $rFail = Invoke-RunnerPwsh -ScriptBody @"
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
function Get-AzContext {
    param([string]`$ErrorAction)
    return [pscustomobject]@{ Account = [pscustomobject]@{ Id = 'msi-runs' } }
}
function Set-AzContext { param([string]`$SubscriptionId, [string]`$ErrorAction) }
function New-AzStorageContext {
    param([string]`$StorageAccountName, [switch]`$UseConnectedAccount, [string]`$ErrorAction)
    return [pscustomobject]@{ StorageAccountName = `$StorageAccountName }
}
function Get-AzStorageBlob {
    param([string]`$Container, [string]`$Blob, `$Context, [string]`$ErrorAction)
    `$payload = if (`$Blob -eq '$batchId/$groupId/rg-registry/rg-0.json') {
        (@{ schema = 'avd-rg-registry/v1'; candidate = `$false; resourceGroupIds = @('$absentRgId') } | ConvertTo-Json -Compress)
    } elseif (`$Blob -eq '$batchId/$groupId/pre-run-rg-snapshot.json') {
        (@{ resourceGroupIds = @() } | ConvertTo-Json -Compress)
    } else {
        return `$null
    }
    `$bytes = [System.Text.UTF8Encoding]::new(`$false).GetBytes(`$payload)
    `$client = [pscustomobject]@{ PayloadBytes = `$bytes }
    `$client | Add-Member -MemberType ScriptMethod -Name 'DownloadToAsync' -Value {
        param([string]`$Destination, [System.Threading.CancellationToken]`$Token)
        [System.IO.File]::WriteAllBytes(`$Destination, `$this.PayloadBytes)
        return [System.Threading.Tasks.Task]::CompletedTask
    }
    return [pscustomobject]@{ Length = `$bytes.Length; BlobBaseClient = `$client }
}
function Get-AzResourceGroup {
    param([string]`$Name, [string]`$ErrorAction)
    throw 'AuthorizationFailed: caller lacks permission to read resource group.'
}
& '$($deadlineScript.Replace("'", "''"))' -BatchId '$batchId' -GroupId '$groupId' -RegisteredResourceGroupIds @('$absentRgId') -GuardStorageAccountName 'stavdbmguard' -GuardSubscriptionId '$guardSub' -TargetSubscriptionId '$targetSub'
exit `$LASTEXITCODE
"@
        $rFail.ExitCode | Should -Not -Be 0
        $rFail.Output | Should -Match 'AuthorizationFailed'
    }
}
