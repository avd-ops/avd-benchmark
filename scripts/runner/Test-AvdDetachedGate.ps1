#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Runs the 10 zero-spend detached pre-flight checks (P1-P10) and writes gate-<batchId>-<groupId>.json.

.DESCRIPTION
Evaluates all 10 fail-closed pre-flight eligibility gates (P1 through P10) before any DetachedAci
container group can be created:
  P1: Approval validity, digest pinning, image digest, unattended class, two-sub separation, owner allowlist
  P2: Green CI check runs at pinned SHAs (air-gap offline override strictly limited to ussec/usnat with attestation)
  P3: Shell syntax (bash -n, LF), PowerShell AST + help parity, and path confinement inside RepoRoot
  P4: Bicep template compilation for infra/guard/, infra/driver-vm/, and infra/sidecar-vm/ (when required)
  P5: Read-only ARM What-If / federalavd-handoff/v1 contract validation
  P6: Prior Local attended canary pass in operator-only records-attended (or G2 probe pass) newer than last failure
  P7: Zero open hold-*.json records for items in the group
  P8: Guard and runner RBAC / ABAC / Azure Policy Deny isolation (two-sub or hardened single-sub)
  P9: Live health, Entra AU cleanliness, 72h settlement lag, monthly/run caps, SKU zonal/restriction, and quotas
  P10: Per-group runnerMaxUsd coverage, zero unknown meters, and go batch approval ceiling check

Never writes approval.json. Writes redacted gate-<batchId>-<groupId>.json (24h TTL max) and exits 0 on pass or 1 on fail.

.PARAMETER BatchFile
Path to the benchmark-batch/v1 JSON file.

.PARAMETER ApprovalFile
Path to the single-use approval.json file.

.PARAMETER GroupId
Target group identifier inside BatchFile to gate for DetachedAci launch.

.PARAMETER RepoRoot
Pinned avd-benchmark repository checkout root for P3 path confinement and P4 template checks.

.PARAMETER AttendedRecordsPath
Path to the operator-written records-attended directory (or record file). Must not point to records-detached.

.PARAMETER HoldDirectory
Directory scanned for open hold-*.json failure hold records.

.PARAMETER CiCheckRuns
Array of CI check run objects (each containing status and conclusion) for P2 verification.

.PARAMETER AirGapOfflineChecks
Switch allowing offline CI attestation strictly for ussec and usnat cloud profiles.

.PARAMETER AirGapAttestation
Non-empty operator attestation string required when AirGapOfflineChecks is supplied on ussec/usnat.

.PARAMETER WhatIfResult
Read-only ARM What-If or contract dry-run result dictionary for P5 verification.

.PARAMETER RbacTopologyState
Dictionary describing guard/runner RBAC, locks, storage settings, Policy Deny, and ABAC state for P8.

.PARAMETER LiveQuotaHealthState
Dictionary describing live health, Entra AU state, 72h settlement lag, caps, SKU availability, and quotas for P9.

.PARAMETER GateOutputPath
Output file path or directory for gate-<batchId>-<groupId>.json.

.PARAMETER TtlHours
Time-to-live in hours for the emitted gate artifact (1..24). Defaults to 24.

.PARAMETER NowUtc
Reference UTC timestamp used for deterministic expiry and TTL checks. Defaults to current UTC time.

.PARAMETER PassThru
Return the gate result object to the pipeline.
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
    [string]$RepoRoot,

    [Parameter()]
    [string]$AttendedRecordsPath,

    [Parameter()]
    [string]$HoldDirectory,

    [Parameter()]
    [object[]]$CiCheckRuns,

    [Parameter()]
    [switch]$AirGapOfflineChecks,

    [Parameter()]
    [string]$AirGapAttestation,

    [Parameter()]
    [System.Collections.IDictionary]$WhatIfResult,

    [Parameter()]
    [System.Collections.IDictionary]$RbacTopologyState,

    [Parameter()]
    [System.Collections.IDictionary]$LiveQuotaHealthState,

    [Parameter()]
    [string]$GateOutputPath,

    [Parameter()]
    [ValidateRange(1, 24)]
    [int]$TtlHours = 24,

    [Parameter()]
    [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow,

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
        if (([System.Collections.IDictionary]$Object).Contains($Key)) { return $Object[$Key] }
        return $Default
    }
    $prop = $Object.PSObject.Properties[$Key]
    if ($null -ne $prop) { return $prop.Value }
    return $Default
}

function Set-GateCheck {
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Checks,
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][bool]$Passed,
        [Parameter(Mandatory)][string]$Reason
    )
    $redactedReason = Protect-RunnerRedactedText -Text $Reason
    $entry = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $entry['passed'] = $Passed
    $entry['reason'] = $redactedReason
    $Checks[$Id] = $entry
}

function Resolve-ConfinedPath {
    param(
        [Parameter(Mandatory)][string]$RootPath,
        [Parameter(Mandatory)][string]$RelativePath
    )
    if ([string]::IsNullOrWhiteSpace($RelativePath)) {
        throw 'Empty script path.'
    }
    if ($RelativePath -match '^\\\\' -or $RelativePath.Contains(':') -or $RelativePath -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "Disallowed path traversal or drive/UNC/ADS syntax: $RelativePath"
    }
    $leaf = Split-Path -Leaf $RelativePath
    if ($leaf -match '^(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)') {
        throw "Reserved device name in path: $RelativePath"
    }
    $fullRoot = [System.IO.Path]::GetFullPath($RootPath).TrimEnd('\', '/')
    $candidate = [System.IO.Path]::GetFullPath((Join-Path $fullRoot $RelativePath))
    $sep = [System.IO.Path]::DirectorySeparatorChar
    if (-not $candidate.StartsWith($fullRoot + $sep, [System.StringComparison]::OrdinalIgnoreCase) -and -not $candidate.Equals($fullRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Path escapes RepoRoot: $RelativePath"
    }
    $curr = $candidate
    while ($curr -and $curr.Length -ge $fullRoot.Length) {
        if (Test-Path -LiteralPath $curr) {
            $item = Get-Item -LiteralPath $curr -Force
            if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                throw "Reparse point detected on path chain: $curr"
            }
        }
        $parent = Split-Path -Parent $curr
        if ($parent -eq $curr) { break }
        $curr = $parent
    }
    return $candidate
}

function Test-PsScriptHelpAndAst {
    param([Parameter(Mandatory)][string]$ScriptPath)
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$errors)
    if (@($errors).Count -gt 0) {
        throw "PowerShell parse error in ${ScriptPath}: $($errors[0].Message)"
    }
    $headerEnd = if ($ast.ParamBlock) { $ast.ParamBlock.Extent.StartOffset } else { $ast.Extent.Text.Length }
    $headerText = $ast.Extent.Text.Substring(0, $headerEnd)
    if ($headerText -match '(?m)^[ \t]*#[^\r\n]*\r?\n[ \t]*<#') {
        throw "Missing blank line before comment-based help block in $ScriptPath"
    }
    $declared = @()
    if ($ast.ParamBlock -and $ast.ParamBlock.Parameters) {
        $declared = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
    }
    $rawDocParams = @([regex]::Matches($headerText, '(?im)^\s*\.PARAMETER\s+([A-Za-z0-9_]+)') | ForEach-Object { $_.Groups[1].Value })
    $docSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($dp in $rawDocParams) { [void]$docSet.Add($dp) }
    $declaredSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($d in $declared) {
        [void]$declaredSet.Add($d)
        if (-not $docSet.Contains($d)) {
            throw "Missing .PARAMETER '$d' in $ScriptPath"
        }
    }
    foreach ($dp in $rawDocParams) {
        if (-not $declaredSet.Contains($dp)) {
            throw "Orphaned .PARAMETER '$dp' in $ScriptPath"
        }
    }
    if ($headerText -notmatch '(?im)^\s*\.SYNOPSIS\b') {
        throw "Missing .SYNOPSIS in $ScriptPath"
    }
    if ($headerText -notmatch '(?im)^\s*\.DESCRIPTION\b') {
        throw "Missing .DESCRIPTION in $ScriptPath"
    }
}

function Find-BashBinary {
    if ($IsWindows) {
        $gitBash = 'C:\Program Files\Git\bin\bash.exe'
        if (Test-Path -LiteralPath $gitBash -PathType Leaf) { return $gitBash }
    }
    $cmd = Get-Command bash -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Find-BicepBinary {
    $cmd = Get-Command bicep -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $winPath = if ($env:USERPROFILE) { Join-Path $env:USERPROFILE '.azure\bin\bicep.exe' } else { $null }
    if ($winPath -and (Test-Path -LiteralPath $winPath -PathType Leaf)) { return $winPath }
    $unixPath = if ($HOME) { Join-Path $HOME '.azure/bin/bicep' } else { $null }
    if ($unixPath -and (Test-Path -LiteralPath $unixPath -PathType Leaf)) { return $unixPath }
    return $null
}

$resolvedRepoRoot = if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
}
else {
    (Resolve-Path -LiteralPath $RepoRoot).Path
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

$batchId = [string]$batch['batchId']
$recomputedDigests = Get-RunnerBatchDigests -BatchObject $batch
$batchHash = [string]$recomputedDigests.BatchHash
$group = @($batch['groups'] | Where-Object { [string](Get-MapValue $_ 'groupId' '') -eq $GroupId }) | Select-Object -First 1

$checks = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)

# P1: Batch, schema, approval, digest pins, executionClass, two-sub, allowedRepoOwners
try {
    [void](Test-RunnerApprovalRecord -Approval $approval -BatchConfig $batch -NowUtc $NowUtc)
    if ([string]$batch['executionMode'] -ne 'detached-aci') {
        throw "executionMode must be 'detached-aci', got '$($batch['executionMode'])'."
    }
    if ([string]$batch['runnerCommit'] -notmatch '^[0-9a-f]{40}$') {
        throw 'runnerCommit must be a 40-char lowercase hex SHA.'
    }
    $img = [string](Get-MapValue $batch 'containerImageDigest' '')
    if ($img -notmatch '@sha256:[0-9a-f]{64}$') {
        throw 'containerImageDigest must be pinned with @sha256:<64-hex>.'
    }
    if ($null -eq $group) {
        throw "Group '$GroupId' not found in batch."
    }
    if ([string](Get-MapValue $group 'executionClass' '') -ne 'unattended') {
        throw "Group '$GroupId' executionClass must be 'unattended'."
    }
    if ([string]$batch['guardTopology'] -eq 'two-sub' -and ([string]$batch['guardSubscriptionId']).Equals([string]$batch['targetSubscriptionId'], [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'two-sub topology requires targetSubscriptionId != guardSubscriptionId.'
    }
    $allowedOwners = @(Get-MapValue $batch 'allowedRepoOwners' @())
    if ($allowedOwners.Count -eq 0) {
        throw 'allowedRepoOwners must be non-empty for detached execution.'
    }
    $ownerSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($o in $allowedOwners) { [void]$ownerSet.Add([string]$o) }
    foreach ($g in @($batch['groups'])) {
        $srcRepo = [string](Get-MapValue (Get-MapValue $g 'codeHashes') 'sourceRepo' '')
        $owner = ($srcRepo -split '/')[0]
        if ([string]::IsNullOrWhiteSpace($owner) -or -not $ownerSet.Contains($owner)) {
            throw "sourceRepo '$srcRepo' owner is not in allowedRepoOwners."
        }
    }
    Set-GateCheck -Checks $checks -Id 'P1' -Passed $true -Reason 'Batch, approval, pins, and owner allowlist verified.'
}
catch {
    Set-GateCheck -Checks $checks -Id 'P1' -Passed $false -Reason $_.Exception.Message
}

# P2: CI green at pinned SHAs (fail closed on null/empty unless air-gapped ussec/usnat with attestation)
try {
    $cloudProfile = [string]$batch['cloudProfile']
    $runs = if ($null -eq $CiCheckRuns) { @() } else { @($CiCheckRuns) }
    if ($runs.Count -eq 0) {
        if ($AirGapOfflineChecks -and ($cloudProfile -in @('ussec', 'usnat')) -and -not [string]::IsNullOrWhiteSpace($AirGapAttestation)) {
            Set-GateCheck -Checks $checks -Id 'P2' -Passed $true -Reason "Air-gap offline CI attestation accepted for $cloudProfile."
        }
        else {
            throw 'CiCheckRuns is null or empty; P2 fails closed (AirGapOfflineChecks is restricted strictly to ussec/usnat with non-empty AirGapAttestation).'
        }
    }
    else {
        foreach ($run in $runs) {
            $status = [string](Get-MapValue $run 'status' 'completed')
            $conclusion = [string](Get-MapValue $run 'conclusion' '')
            if ($status -ne 'completed') {
                throw "CI check run '$(Get-MapValue $run 'name' 'unnamed')' has non-completed status '$status'."
            }
            if ($conclusion -notin @('success', 'skipped')) {
                throw "CI check run '$(Get-MapValue $run 'name' 'unnamed')' has non-passing conclusion '$conclusion'."
            }
        }
        Set-GateCheck -Checks $checks -Id 'P2' -Passed $true -Reason "All $($runs.Count) CI check run(s) passed or skipped."
    }
}
catch {
    Set-GateCheck -Checks $checks -Id 'P2' -Passed $false -Reason $_.Exception.Message
}

# P3: Step syntax and path confinement
try {
    if ($null -eq $group) {
        throw "Group '$GroupId' missing."
    }
    $bashBin = Find-BashBinary
    $entrypointPath = Join-Path $resolvedRepoRoot 'scripts\runner\entrypoint.sh'
    if (Test-Path -LiteralPath $entrypointPath -PathType Leaf) {
        $epBytes = [System.IO.File]::ReadAllBytes($entrypointPath)
        if ($epBytes -contains [byte]13) {
            throw 'scripts/runner/entrypoint.sh contains CR (\r) characters; must be strictly LF.'
        }
        if ($bashBin) {
            $null = & $bashBin -n $entrypointPath 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw 'bash -n failed on scripts/runner/entrypoint.sh.'
            }
        }
    }
    $steps = @(Get-MapValue $group 'steps' @())
    if ($steps.Count -eq 0) {
        throw "Group '$GroupId' has zero steps."
    }
    foreach ($step in $steps) {
        $relPath = [string](Get-MapValue $step 'scriptPath' '')
        $confined = Resolve-ConfinedPath -RootPath $resolvedRepoRoot -RelativePath $relPath
        if (Test-Path -LiteralPath $confined -PathType Leaf) {
            if ($confined.EndsWith('.ps1', [System.StringComparison]::OrdinalIgnoreCase)) {
                Test-PsScriptHelpAndAst -ScriptPath $confined
            }
            elseif ($confined.EndsWith('.sh', [System.StringComparison]::OrdinalIgnoreCase)) {
                $shBytes = [System.IO.File]::ReadAllBytes($confined)
                if ($shBytes -contains [byte]13) {
                    throw "Shell script contains CR (\\r): $relPath"
                }
                if ($bashBin) {
                    $null = & $bashBin -n $confined 2>&1
                    if ($LASTEXITCODE -ne 0) {
                        throw "bash -n failed on $relPath"
                    }
                }
            }
        }
    }
    Set-GateCheck -Checks $checks -Id 'P3' -Passed $true -Reason 'Step paths confined and script syntax/help parity verified.'
}
catch {
    Set-GateCheck -Checks $checks -Id 'P3' -Passed $false -Reason $_.Exception.Message
}

# P4: Bicep template compilation
try {
    $bicepBin = Find-BicepBinary
    $requiredTemplates = [System.Collections.Generic.List[string]]::new()
    $guardMain = Join-Path $resolvedRepoRoot 'infra\guard\main.bicep'
    $guardTarget = Join-Path $resolvedRepoRoot 'infra\guard\runner-target.bicep'
    $driverMain = Join-Path $resolvedRepoRoot 'infra\driver-vm\main.bicep'
    foreach ($t in @($guardMain, $guardTarget, $driverMain)) {
        if (Test-Path -LiteralPath $t -PathType Leaf) {
            $requiredTemplates.Add($t)
        }
    }
    $requiresSidecar = $false
    if ($null -ne $group) {
        $tp = Get-MapValue $group 'trialParams'
        $requiresSidecar = [bool](Get-MapValue $tp 'requiresSidecar' $false)
    }
    if ($requiresSidecar) {
        $sidecarMain = Join-Path $resolvedRepoRoot 'infra\sidecar-vm\main.bicep'
        if (-not (Test-Path -LiteralPath $sidecarMain -PathType Leaf)) {
            throw 'requiresSidecar is true but infra/sidecar-vm/main.bicep is missing.'
        }
        $requiredTemplates.Add($sidecarMain)
    }
    if ($requiredTemplates.Count -gt 0 -and -not $bicepBin) {
        throw 'bicep CLI not found on PATH or ~/.azure/bin; cannot compile Bicep templates.'
    }
    if ($bicepBin) {
        foreach ($tpl in $requiredTemplates) {
            $null = & $bicepBin build $tpl --stdout 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "bicep build failed for $tpl"
            }
        }
    }
    Set-GateCheck -Checks $checks -Id 'P4' -Passed $true -Reason "Template compilation passed ($($requiredTemplates.Count) template(s) checked)."
}
catch {
    Set-GateCheck -Checks $checks -Id 'P4' -Passed $false -Reason $_.Exception.Message
}

# P5: Read-only What-If / contract check
try {
    if ($null -eq $WhatIfResult) {
        throw 'WhatIfResult is required for P5 read-only ARM What-If / contract check.'
    }
    $wPassed = Get-MapValue $WhatIfResult 'passed'
    $wStatus = [string](Get-MapValue $WhatIfResult 'status' '')
    $wErrors = @(Get-MapValue $WhatIfResult 'errors' @())
    if ($wErrors.Count -gt 0) {
        throw "WhatIfResult reported $($wErrors.Count) error(s)."
    }
    if ($wPassed -ne $true -and $wStatus -ne 'Succeeded') {
        throw "WhatIfResult did not pass (status='$wStatus', passed='$wPassed')."
    }
    Set-GateCheck -Checks $checks -Id 'P5' -Passed $true -Reason 'Read-only What-If / handoff contract check succeeded.'
}
catch {
    Set-GateCheck -Checks $checks -Id 'P5' -Passed $false -Reason $_.Exception.Message
}

# P6: Prior Local attended canary pass in records-attended (or G2 probe pass) newer than last failure
try {
    if ($null -eq $group) {
        throw "Group '$GroupId' missing."
    }
    if ([string]::IsNullOrWhiteSpace($AttendedRecordsPath)) {
        throw 'AttendedRecordsPath is required for P6 canary verification.'
    }
    $normRecPath = $AttendedRecordsPath.Replace('\', '/')
    if ($normRecPath -match '(?i)records[-/]detached') {
        throw 'P6 forbids reading attended canary records from records-detached; records-attended is operator-only.'
    }
    if (-not (Test-Path -LiteralPath $AttendedRecordsPath)) {
        throw "AttendedRecordsPath does not exist: $AttendedRecordsPath"
    }
    $recFiles = @(if (Test-Path -LiteralPath $AttendedRecordsPath -PathType Leaf) {
        Get-Item -LiteralPath $AttendedRecordsPath
    }
    else {
        Get-ChildItem -LiteralPath $AttendedRecordsPath -Filter '*.json' -File | Sort-Object Name
    })
    if ($recFiles.Count -eq 0) {
        throw 'No attended record JSON files found.'
    }

    $expectedHashes = Get-MapValue $group 'codeHashes'
    $expRepo = [string](Get-MapValue $expectedHashes 'sourceRepo' '')
    $expSha = [string](Get-MapValue $expectedHashes 'sourceSha' '')
    $expRunnerSha = [string](Get-MapValue $expectedHashes 'runnerScriptSha256' '')
    $expEntrySha = [string](Get-MapValue $expectedHashes 'entrypointSha256' '')
    $groupProbeType = [string](Get-MapValue $group 'probeType' 'standard')

    $latestPassTime = $null
    $latestFailTime = $null
    foreach ($rf in $recFiles) {
        $rec = Read-RunnerJsonSafe -Path $rf.FullName
        if ([string](Get-MapValue $rec 'schema' '') -ne 'avd-attended-record/v1') { continue }
        if ([string](Get-MapValue $rec 'executionMode' '') -ne 'local') { continue }
        $rh = Get-MapValue $rec 'codeHashes'
        if ($null -eq $rh) { continue }
        if ([string](Get-MapValue $rh 'sourceRepo' '') -ne $expRepo) { continue }
        if ([string](Get-MapValue $rh 'sourceSha' '') -ne $expSha) { continue }
        if ([string](Get-MapValue $rec 'sourceSha' '') -ne $expSha) { continue }
        if ([string](Get-MapValue $rh 'runnerScriptSha256' '') -ne $expRunnerSha) { continue }
        if ([string](Get-MapValue $rh 'entrypointSha256' '') -ne $expEntrySha) { continue }

        $completedStr = [string](Get-MapValue $rec 'completedAtUtc' '')
        $completedAt = [DateTimeOffset]::MinValue
        if (-not [DateTimeOffset]::TryParse($completedStr, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$completedAt)) {
            continue
        }
        $recOutcome = [string](Get-MapValue $rec 'outcome' '')
        $recExit = Get-MapValue $rec 'exitCode'
        $recProbeType = [string](Get-MapValue $rec 'probeType' 'standard')
        $recProbePassed = [bool](Get-MapValue $rec 'probePassed' $false)

        $isPass = $false
        if ($groupProbeType -eq 'G2') {
            if ($recProbeType -eq 'G2' -and $recProbePassed) {
                $isPass = $true
            }
        }
        else {
            if ($recOutcome -eq 'passed' -and $null -ne $recExit -and [int]$recExit -eq 0) {
                $isPass = $true
            }
        }

        if ($isPass) {
            if ($null -eq $latestPassTime -or $completedAt -gt $latestPassTime) {
                $latestPassTime = $completedAt
            }
        }
        elseif ($recOutcome -eq 'failed' -or ($groupProbeType -eq 'G2' -and $recProbeType -eq 'G2' -and -not $recProbePassed)) {
            if ($null -eq $latestFailTime -or $completedAt -gt $latestFailTime) {
                $latestFailTime = $completedAt
            }
        }
    }

    if ($null -eq $latestPassTime) {
        throw "No matching Local attended pass record found in records-attended for pinned codeHashes (probeType='$groupProbeType')."
    }
    if ($null -ne $latestFailTime -and $latestPassTime -le $latestFailTime) {
        throw "Matching Local attended pass ($($latestPassTime.ToString('o'))) is not newer than last failure ($($latestFailTime.ToString('o')))."
    }
    Set-GateCheck -Checks $checks -Id 'P6' -Passed $true -Reason "Matching Local attended canary pass verified ($($latestPassTime.ToString('o')))."
}
catch {
    Set-GateCheck -Checks $checks -Id 'P6' -Passed $false -Reason $_.Exception.Message
}

# P7: No active failure hold
try {
    if ([string]::IsNullOrWhiteSpace($HoldDirectory)) {
        throw 'HoldDirectory is required for P7 failure hold check.'
    }
    if (-not (Test-Path -LiteralPath $HoldDirectory -PathType Container)) {
        throw "HoldDirectory does not exist: $HoldDirectory"
    }
    $holds = @(Get-ChildItem -LiteralPath $HoldDirectory -Filter 'hold-*.json' -File | Sort-Object Name)
    $blockingHolds = [System.Collections.Generic.List[string]]::new()
    foreach ($hf in $holds) {
        $hObj = Read-RunnerJsonSafe -Path $hf.FullName
        $hGroup = [string](Get-MapValue $hObj 'groupId' '')
        $hItem = [string](Get-MapValue $hObj 'item' '')
        if ([string]::IsNullOrWhiteSpace($hGroup) -or $hGroup -eq $GroupId -or $hItem -eq $GroupId) {
            $blockingHolds.Add($hf.Name)
        }
    }
    if ($blockingHolds.Count -gt 0) {
        throw "Active failure hold(s) block detached run: $($blockingHolds -join ', ')"
    }
    Set-GateCheck -Checks $checks -Id 'P7' -Passed $true -Reason 'Zero active failure holds in HoldDirectory.'
}
catch {
    Set-GateCheck -Checks $checks -Id 'P7' -Passed $false -Reason $_.Exception.Message
}

# P8: Guard & runner RBAC / Policy Deny / ABAC isolation
try {
    if ($null -eq $RbacTopologyState) {
        throw 'RbacTopologyState is required for P8 isolation verification.'
    }
    $topo = [string]$batch['guardTopology']
    $allowSingleSubScope = [bool]$batch['allowSingleSubSubscriptionScope']

    if ([bool](Get-MapValue $RbacTopologyState 'allowSharedKeyAccess' $true)) {
        throw 'Guard Storage account must enforce allowSharedKeyAccess == false.'
    }
    if ([bool](Get-MapValue $RbacTopologyState 'lockedWormEnabled' $true)) {
        throw 'Guard Storage account must NOT have locked WORM immutability enabled.'
    }
    if (-not [bool](Get-MapValue $RbacTopologyState 'recordsAttendedRunnerDenied' $false)) {
        throw 'id-avdbm-runner must be explicitly denied on records-attended.'
    }
    if (-not [bool](Get-MapValue $RbacTopologyState 'recordsDetachedDeleteDenied' $false)) {
        throw 'id-avdbm-runner must be denied blobs/delete on records-detached.'
    }

    $hpMgmt = [string](Get-MapValue $RbacTopologyState 'hostPoolManagement' (Get-MapValue (Get-MapValue $batch 'handoffRef') 'hostPoolManagement' 'standard'))
    if ($hpMgmt -eq 'automated' -and [bool](Get-MapValue $RbacTopologyState 'sutRunCommandRoleAssigned' $false)) {
        throw 'SUT Run Command role must be omitted for automated host pools.'
    }

    $chainedSubScope = [bool](Get-MapValue $RbacTopologyState 'enableChainedSubscriptionScope' $false)
    if ($topo -eq 'two-sub') {
        $guardRoles = Get-MapValue $RbacTopologyState 'runnerGuardSubRolesCount' -1
        if ([int]$guardRoles -ne 0) {
            throw "two-sub topology requires runnerGuardSubRolesCount == 0, got $guardRoles."
        }
        if ($chainedSubScope) {
            $assignees = @(Get-MapValue $RbacTopologyState 'approvedAssigneePrincipalIds' @())
            if ($assignees.Count -eq 0) {
                throw 'Chained subscription scope requires non-empty approvedAssigneePrincipalIds.'
            }
            $roleSpec = Get-MapValue $RbacTopologyState 'roleAssignmentSpec'
            if ($null -eq $roleSpec) {
                throw 'Chained subscription scope requires roleAssignmentSpec for 4-dimension ABAC validation.'
            }
            $rp = Test-RunnerAssignableRolePolicy -RoleAssignmentSpec $roleSpec -RepoRoot $contractRoot
            if (-not [bool](Get-MapValue $rp 'Allowed' $false)) {
                $rpErrs = @(Get-MapValue $rp 'Errors' @('Assignable role policy rejected.'))
                throw ($rpErrs -join '; ')
            }
        }
    }
    else {
        # single-sub
        if (-not [bool](Get-MapValue $RbacTopologyState 'guardResourceGroupLocked' $false)) {
            throw 'single-sub topology requires CanNotDelete lock on rg-avdbm-guard.'
        }
        if (-not [bool](Get-MapValue $RbacTopologyState 'unlockedRetentionEnabled' $false)) {
            throw 'single-sub topology requires unlocked retention/lifecycle policy on rg-avdbm-guard Storage.'
        }
        if ($allowSingleSubScope -or $chainedSubScope) {
            if (-not [bool](Get-MapValue $RbacTopologyState 'policyDenyGuardAutomation' $false) -or
                -not [bool](Get-MapValue $RbacTopologyState 'policyDenyGuardStorage' $false) -or
                -not [bool](Get-MapValue $RbacTopologyState 'policyDenyGuardRbac' $false)) {
                throw 'AllowSingleSubSubscriptionScope requires Azure Policy Deny protecting rg-avdbm-guard Automation, Storage, and RBAC.'
            }
            $assignees = @(Get-MapValue $RbacTopologyState 'approvedAssigneePrincipalIds' @())
            if ($assignees.Count -eq 0) {
                throw 'AllowSingleSubSubscriptionScope requires non-empty approvedAssigneePrincipalIds.'
            }
            $roleSpec = Get-MapValue $RbacTopologyState 'roleAssignmentSpec'
            if ($null -eq $roleSpec) {
                throw 'AllowSingleSubSubscriptionScope requires roleAssignmentSpec for 4-dimension ABAC validation.'
            }
            $rp = Test-RunnerAssignableRolePolicy -RoleAssignmentSpec $roleSpec -RepoRoot $contractRoot
            if (-not [bool](Get-MapValue $rp 'Allowed' $false)) {
                $rpErrs = @(Get-MapValue $rp 'Errors' @('Assignable role policy rejected.'))
                throw ($rpErrs -join '; ')
            }
        }
        else {
            if ([bool](Get-MapValue $RbacTopologyState 'runnerSubscriptionContributor' $false)) {
                throw 'single-sub ExternalAttach must not grant subscription-wide Contributor to id-avdbm-runner.'
            }
        }
    }
    Set-GateCheck -Checks $checks -Id 'P8' -Passed $true -Reason "Guard/runner RBAC and policy isolation verified ($topo)."
}
catch {
    Set-GateCheck -Checks $checks -Id 'P8' -Passed $false -Reason $_.Exception.Message
}

# P9: Live health, quotas, 72h settlement lag, & caps
try {
    if ($null -eq $LiveQuotaHealthState) {
        throw 'LiveQuotaHealthState is required for P9 live health, settlement lag, and quota checks.'
    }
    if (-not [bool](Get-MapValue $LiveQuotaHealthState 'healthClean' $false)) {
        throw 'Live health check is not clean.'
    }
    if (-not [bool](Get-MapValue $LiveQuotaHealthState 'entraAuClean' $false)) {
        throw 'Entra AU / avd-bm-test-* residue check failed.'
    }
    $residue = [int](Get-MapValue $LiveQuotaHealthState 'avdBmTestResidueCount' 0)
    if ($residue -gt 0) {
        throw "Found $residue leftover avd-bm-test-* Entra residue object(s)."
    }
    $openRuns = [int](Get-MapValue $LiveQuotaHealthState 'openRunsCount' -1)
    if ($openRuns -ne 0) {
        throw "Found $openRuns open/leftover run(s); expected 0."
    }

    $lagHours = Get-MapValue $LiveQuotaHealthState 'settlementLagHours' 72
    if ([int]$lagHours -lt 72) {
        throw "settlementLagHours ($lagHours) must account for >= 72h T+3d billing settlement lag."
    }
    $settled = [Math]::Round([decimal](Get-MapValue $LiveQuotaHealthState 'settledSpendUsd' 0), 2, [System.MidpointRounding]::AwayFromZero)
    $unsettled = Get-MapValue $LiveQuotaHealthState 'unsettledLagEstimateUsd' $null
    if ($null -eq $unsettled) {
        throw 'unsettledLagEstimateUsd (72h T+3d settlement lag buffer) is required.'
    }
    $unsettledUsd = [Math]::Round([decimal]$unsettled, 2, [System.MidpointRounding]::AwayFromZero)
    $monthlyCap = [Math]::Round([decimal](Get-MapValue $LiveQuotaHealthState 'monthlyCapUsd' 0), 2, [System.MidpointRounding]::AwayFromZero)
    $batchCeiling = [Math]::Round([decimal]$batch['writtenCostEstimate']['totalCeilingUsd'], 2, [System.MidpointRounding]::AwayFromZero)
    if (($settled + $unsettledUsd + $batchCeiling) -gt $monthlyCap) {
        throw "Monthly spend cap ($monthlyCap) exceeded when accounting for settled ($settled) + 72h unsettled lag ($unsettledUsd) + batch ceiling ($batchCeiling)."
    }
    $activeMonthRuns = [int](Get-MapValue $LiveQuotaHealthState 'activeRunsThisMonth' 0)
    $monthlyRunCap = Get-MapValue $LiveQuotaHealthState 'monthlyRunCap' $null
    if ($null -ne $monthlyRunCap -and ($activeMonthRuns + 1) -gt [int]$monthlyRunCap) {
        throw "Monthly run cap ($monthlyRunCap) would be exceeded (active=$activeMonthRuns)."
    }

    if ($null -ne $group) {
        $driverCount = [int](Get-MapValue (Get-MapValue $group 'trialParams') 'driverCount' 0)
        if ($driverCount -gt [int]$batch['maxDriverVms']) {
            throw "Group driverCount ($driverCount) exceeds batch maxDriverVms ($($batch['maxDriverVms']))."
        }
    }

    if (-not [bool](Get-MapValue $LiveQuotaHealthState 'skuAvailableInZone' $false)) {
        throw 'Target VM SKU is not available in the selected availability zone.'
    }
    if ([bool](Get-MapValue $LiveQuotaHealthState 'skuRestricted' $false)) {
        throw 'Target VM SKU has an active subscription/zonal restriction.'
    }
    foreach ($qKey in @('vcpuQuotaOk', 'aciQuotaOk', 'diskQuotaOk', 'nicQuotaOk', 'publicIpQuotaOk', 'managedHsmSoftDeleteQuotaOk')) {
        if (-not [bool](Get-MapValue $LiveQuotaHealthState $qKey $false)) {
            throw "Quota pre-check failed: $qKey is false."
        }
    }
    Set-GateCheck -Checks $checks -Id 'P9' -Passed $true -Reason 'Live health, Entra hygiene, 72h settlement lag, SKU availability, and quotas passed.'
}
catch {
    Set-GateCheck -Checks $checks -Id 'P9' -Passed $false -Reason $_.Exception.Message
}

# P10: Detached runner & fleet cost covered
try {
    foreach ($g in @($batch['groups'])) {
        $gid = [string](Get-MapValue $g 'groupId' '')
        $rmax = Get-MapValue $g 'runnerMaxUsd'
        if ($null -eq $rmax -or [Math]::Round([decimal]$rmax, 2, [System.MidpointRounding]::AwayFromZero) -le 0) {
            throw "Group '$gid' is missing positive runnerMaxUsd."
        }
    }
    $unknownMeters = @(Get-MapValue $batch['writtenCostEstimate'] 'unknownMeters' @())
    if ($unknownMeters.Count -gt 0) {
        throw "Batch contains unknown meters: $($unknownMeters -join ', ')"
    }
    $totalCeiling = [Math]::Round([decimal]$batch['writtenCostEstimate']['totalCeilingUsd'], 2, [System.MidpointRounding]::AwayFromZero)
    if ($totalCeiling -le 0) {
        throw 'totalCeilingUsd must be > 0.'
    }
    $approvedUsdVal = [Math]::Round([decimal]$approval['approvedUsd'], 2, [System.MidpointRounding]::AwayFromZero)
    if ($approvedUsdVal -lt $totalCeiling) {
        throw "approval.approvedUsd ($approvedUsdVal) is less than totalCeilingUsd ($totalCeiling)."
    }
    if ([string]$batch['batchEstimateDigest'] -ne [string]$recomputedDigests.BatchEstimateDigest) {
        throw 'batchEstimateDigest mismatch against recomputed canonical digest.'
    }
    if ([string]$approval['batchEstimateDigest'] -ne [string]$recomputedDigests.BatchEstimateDigest) {
        throw 'approval.batchEstimateDigest mismatch against recomputed canonical digest.'
    }
    Set-GateCheck -Checks $checks -Id 'P10' -Passed $true -Reason 'All runner/fleet meters priced, runnerMaxUsd set, and go batch covers totalCeilingUsd.'
}
catch {
    Set-GateCheck -Checks $checks -Id 'P10' -Passed $false -Reason $_.Exception.Message
}

$allPassed = $true
foreach ($k in $checks.Keys) {
    if (-not [bool]$checks[$k]['passed']) {
        $allPassed = $false
        break
    }
}

$expiresAt = $NowUtc.AddHours($TtlHours)
$gateDoc = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$gateDoc['schema'] = 'avd-detached-gate/v1'
$gateDoc['batchId'] = $batchId
$gateDoc['groupId'] = $GroupId
$gateDoc['batchHash'] = $batchHash
$gateDoc['issuedAtUtc'] = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
$gateDoc['expiresAtUtc'] = $expiresAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
$gateDoc['passed'] = $allPassed
$gateDoc['checks'] = $checks

$resolvedOut = $null
if (-not [string]::IsNullOrWhiteSpace($GateOutputPath)) {
    if ($GateOutputPath.EndsWith('.json', [System.StringComparison]::OrdinalIgnoreCase)) {
        $resolvedOut = $GateOutputPath
    }
    else {
        $resolvedOut = Join-Path $GateOutputPath "gate-$batchId-$GroupId.json"
    }
}
else {
    $approvalDir = Split-Path -Parent (Resolve-Path -LiteralPath $ApprovalFile).Path
    $resolvedOut = Join-Path $approvalDir "gate-$batchId-$GroupId.json"
}

$parentDir = Split-Path -Parent $resolvedOut
if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
    [void](New-Item -ItemType Directory -Path $parentDir -Force)
}
$canonical = ConvertTo-RunnerCanonicalJson -InputObject $gateDoc
[System.IO.File]::WriteAllText($resolvedOut, ($canonical + "`n"), [System.Text.UTF8Encoding]::new($false))

if ($PassThru) {
    Write-Output $gateDoc
}

if ($allPassed) {
    exit 0
}
exit 1
