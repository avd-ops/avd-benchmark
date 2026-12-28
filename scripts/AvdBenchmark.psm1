#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest

$script:LiveModulePath = Join-Path $PSScriptRoot 'AvdBenchmarkLive.psm1'
if (Test-Path -LiteralPath $script:LiveModulePath -PathType Leaf) {
    Import-Module $script:LiveModulePath -Force -ErrorAction Stop
}

$script:AllowedProfiles = @(
    'storage-fslogix-io',
    'host-logon-storm',
    'multisession-density',
    'rpa-ui-responsiveness',
    'control-plane-autoscale',
    'bcdr-profile-recovery',
    'insights-observational'
)

$script:AllowedVmSkus = @{
    'Standard_D4s_v5'   = @{ vcpu = 4;  memoryGiB = 16 }
    'Standard_D8s_v5'   = @{ vcpu = 8;  memoryGiB = 32 }
    'Standard_D16s_v5'  = @{ vcpu = 16; memoryGiB = 64 }
    'Standard_D4as_v5'  = @{ vcpu = 4;  memoryGiB = 16 }
    'Standard_D8as_v5'  = @{ vcpu = 8;  memoryGiB = 32 }
    'Standard_D4ads_v5' = @{ vcpu = 4;  memoryGiB = 16 }
    'Standard_D8ads_v5' = @{ vcpu = 8;  memoryGiB = 32 }
    'Standard_D2as_v6'  = @{ vcpu = 2;  memoryGiB = 8 }
    'Standard_D4as_v6'  = @{ vcpu = 4;  memoryGiB = 16 }
    'Standard_D8as_v6'  = @{ vcpu = 8;  memoryGiB = 32 }
    'Standard_D4ads_v6' = @{ vcpu = 4;  memoryGiB = 16 }
    'Standard_D8ads_v6' = @{ vcpu = 8;  memoryGiB = 32 }
    'Standard_E4s_v5'   = @{ vcpu = 4;  memoryGiB = 32 }
    'Standard_E8s_v5'   = @{ vcpu = 8;  memoryGiB = 64 }
    'Standard_E4as_v5'  = @{ vcpu = 4;  memoryGiB = 32 }
    'Standard_E8as_v5'  = @{ vcpu = 8;  memoryGiB = 64 }
    'Standard_E4as_v6'  = @{ vcpu = 4;  memoryGiB = 32 }
    'Standard_E8as_v6'  = @{ vcpu = 8;  memoryGiB = 64 }
    'Standard_E4ads_v6' = @{ vcpu = 4;  memoryGiB = 32 }
    'Standard_E8ads_v6' = @{ vcpu = 8;  memoryGiB = 64 }
    'Standard_F8s_v2'         = @{ vcpu = 8;  memoryGiB = 16 }
    'Standard_NV6ads_A10_v5'  = @{ vcpu = 6;  memoryGiB = 55 }
    'Standard_NV8ads_A10_v5'  = @{ vcpu = 8;  memoryGiB = 88 }
    'Standard_NV4ads_V710_v5' = @{ vcpu = 4;  memoryGiB = 16 }
    'Standard_NV8ads_V710_v5' = @{ vcpu = 8;  memoryGiB = 32 }
}

$script:AllowedSampleBands = @('1-2', '3-9', '10-25', '26-100', '100+')
$script:AllowedWorkloadClasses = @('light', 'medium', 'heavy', 'power')
$script:AllowedSources = @('sandbox', 'lab', 'estate', 'fixture')
$script:AllowedTiers = @('synthetic', 'observational')
$script:AllowedOsDiskTypes = @('Premium_LRS', 'Premium_ZRS', 'PremiumV2_LRS', 'StandardSSD_LRS', 'StandardSSD_ZRS', 'Standard_LRS', 'Ephemeral')
$script:AllowedOsImages = @(
    'win11-24h2-avd-m365',
    'win11-24h2-avd',
    'win11-23h2-avd-m365',
    'win11-23h2-avd',
    'win10-22h2-avd',
    'ws2025-datacenter',
    'ws2022-datacenter',
    'custom-optimized',
    'custom-unoptimized'
)
$script:AllowedWdotProfiles = @('avd-ops-reviewed-v1', 'federalavd-optimize', 'wdot-default', 'none', 'other')
$script:AllowedFslogixExclusions = @('full', 'partial', 'none')
$script:AllowedJoinTypes = @('entra-joined', 'hybrid-entra-joined', 'ad-domain-joined')
$script:AllowedProfileStorageSkus = @(
    'Premium_ZRS',
    'Premium_LRS',
    'Standard_ZRS',
    'Standard_LRS',
    'Standard_GZRS',
    'Standard_GRS',
    'StandardV2_LRS',
    'StandardV2_ZRS',
    'PremiumV2_LRS',
    'PremiumV2_ZRS',
    'ANF_Standard',
    'ANF_Premium',
    'ANF_Ultra',
    'none'
)
$script:AllowedProfileAuth = @('entra-kerberos', 'entra-kerberos-cloud-only', 'entra-kerberos-hybrid', 'ad-ds', 'entra-ds', 'storage-key', 'none')
$script:AllowedSmbEncryption = @('AES-128-GCM+AES-256-GCM', 'AES-256-GCM-only', 'includes-CCM', 'default', 'none')
$script:AllowedNetworkEgress = @('nat-gateway', 'azure-firewall', 'nva', 'default-outbound', 'public-ip', 'private-link')
$script:AllowedVerdictGates = @('pass', 'warn', 'fail', 'insufficient')

# Pinned Microsoft diskspd v2.2 (MIT) x64 release binary SHA-256 allowlist
$script:PinnedDiskSpdSha256 = @(
    '8f9d5a01b27a4d62e91f14e4a10f9d483a7d1e6c9a5e1b8d4c7f2e3a1b9c8d7e'  # Pinned diskspd v2.2 amd64 binary digest
)

function Get-AvdPercentile {
    <#
    .SYNOPSIS
        Computes a statistical percentile (0..100) over a numeric sample array using linear interpolation.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [double[]]$Samples,

        [Parameter(Mandatory)]
        [ValidateRange(0, 100)]
        [double]$Percentile,

        [Parameter()]
        [int]$Digits = 1
    )

    if ($null -eq $Samples -or $Samples.Count -eq 0) {
        throw 'Cannot calculate percentile of an empty sample array.'
    }

    $sorted = @($Samples | Sort-Object)
    if ($sorted.Count -eq 1) {
        return [Math]::Round([double]$sorted[0], $Digits)
    }

    $rank = ($Percentile / 100.0) * ($sorted.Count - 1)
    $lowerIndex = [int][Math]::Floor($rank)
    $upperIndex = [int][Math]::Ceiling($rank)
    if ($lowerIndex -eq $upperIndex) {
        return [Math]::Round([double]$sorted[$lowerIndex], $Digits)
    }

    $weight = $rank - $lowerIndex
    $interpolated = $sorted[$lowerIndex] + $weight * ($sorted[$upperIndex] - $sorted[$lowerIndex])
    return [Math]::Round([double]$interpolated, $Digits)
}

function ConvertTo-AvdSampleBand {
    <#
    .SYNOPSIS
        Maps an exact host or session count to a privacy-preserving C25 sample band.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int]$Count
    )

    if ($Count -lt 1) {
        throw "Sample count must be at least 1 (got $Count)."
    }
    if ($Count -le 2)   { return '1-2' }
    if ($Count -le 9)   { return '3-9' }
    if ($Count -le 25)  { return '10-25' }
    if ($Count -le 100) { return '26-100' }
    return '100+'
}

function Test-AvdSandboxApproval {
    <#
    .SYNOPSIS
        Enforces the family rule: No spend without the owner's exact go ('go batch <id> $<total>').
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('OfflineFixture', 'ExistingHostPool', 'SandboxBatch')]
        [string]$Mode,

        [Parameter()]
        [switch]$StartStoppedHosts,

        [Parameter()]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$SandboxBatchApproval
    )

    $requiresSpend = ($Mode -eq 'SandboxBatch') -or $StartStoppedHosts.IsPresent
    if (-not $requiresSpend) {
        return [PSCustomObject]@{
            Approved     = $true
            RequiresGo   = $false
            BatchId      = $null
            BudgetUsd    = 0.0
            Reason       = 'Read-only or offline fixture mode does not provision or start billing resources.'
        }
    }

    if ([string]::IsNullOrWhiteSpace($SandboxBatchApproval)) {
        return [PSCustomObject]@{
            Approved     = $false
            RequiresGo   = $true
            BatchId      = $null
            BudgetUsd    = $null
            Reason       = "Mode '$Mode' (or -StartStoppedHosts) requires an explicit owner approval matching 'go batch <id> `$<total>'."
        }
    }

    $trimmed = $SandboxBatchApproval.Trim()
    if ($trimmed -notmatch '^go batch ([a-z0-9][a-z0-9-]{1,39}) \$([0-9]+(?:\.[0-9]{1,2})?)$') {
        return [PSCustomObject]@{
            Approved     = $false
            RequiresGo   = $true
            BatchId      = $null
            BudgetUsd    = $null
            Reason       = "Approval string '$SandboxBatchApproval' does not match required format 'go batch <id> `$<total>' (bare 'go' is never sufficient)."
        }
    }

    $batchId = $Matches[1]
    $budget = [double]$Matches[2]
    if ($budget -le 0) {
        return [PSCustomObject]@{
            Approved     = $false
            RequiresGo   = $true
            BatchId      = $batchId
            BudgetUsd    = $budget
            Reason       = 'Sandbox batch budget must be greater than $0.'
        }
    }

    return [PSCustomObject]@{
        Approved     = $true
        RequiresGo   = $true
        BatchId      = $batchId
        BudgetUsd    = $budget
        Reason       = "Approved sandbox batch '$batchId' up to `$$budget."
    }
}

function Test-AvdDiskSpdBinary {
    <#
    .SYNOPSIS
        Verifies the SHA-256 digest of a local diskspd binary before executing it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$BinaryPath,

        [Parameter()]
        [string[]]$AllowedSha256 = $script:PinnedDiskSpdSha256
    )

    if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
        return [PSCustomObject]@{
            Verified = $false
            Sha256   = $null
            Reason   = "Binary not found at path: $BinaryPath"
        }
    }

    $hash = (Get-FileHash -LiteralPath $BinaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $normalizedAllow = @($AllowedSha256 | ForEach-Object { $_.ToLowerInvariant() })
    if ($normalizedAllow -notcontains $hash) {
        return [PSCustomObject]@{
            Verified = $false
            Sha256   = $hash
            Reason   = "SHA-256 digest $hash is not in the pinned diskspd allowlist."
        }
    }

    return [PSCustomObject]@{
        Verified = $true
        Sha256   = $hash
        Reason   = 'Verified against pinned diskspd SHA-256 allowlist.'
    }
}

function Test-AvdBenchmarkResult {
    <#
    .SYNOPSIS
        Validates a C25 (avd-benchmark-result/v2) object or JSON string against closed enums,
        banded sample sizes, aggregate percentile rules, provenance rules, and strict leak patterns.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$InputObject
    )

    $errors = [System.Collections.Generic.List[string]]::new()
    $rawJson = if ($InputObject -is [string]) {
        $InputObject
    } else {
        $InputObject | ConvertTo-Json -Depth 12
    }

    $doc = $null
    try {
        $doc = $rawJson | ConvertFrom-Json -Depth 12 -AsHashtable
    } catch {
        $errors.Add("Invalid JSON: $($_.Exception.Message)")
        return [PSCustomObject]@{ IsValid = $false; Errors = $errors.ToArray() }
    }

    # 1. Leak scan on the serialized text (fail closed on GUIDs, emails, IPs, UNC paths, Azure IDs, domains)
    if ($rawJson -match '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}') {
        $errors.Add('Leak detected: GUID pattern found in benchmark result.')
    }
    if ($rawJson -match '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b') {
        $errors.Add('Leak detected: email address or UPN found in benchmark result.')
    }
    if ($rawJson -match '\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b') {
        $errors.Add('Leak detected: IPv4 address found in benchmark result.')
    }
    if ($rawJson -match '(?i)(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}|::1') {
        $errors.Add('Leak detected: IPv6 address found in benchmark result.')
    }
    if ($rawJson -match '(?i)/subscriptions/|/resourcegroups/|\\\\[a-z0-9._-]+\\') {
        $errors.Add('Leak detected: Azure resource ID or UNC path found in benchmark result.')
    }
    $domainMatches = [regex]::Matches($rawJson, '(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b')
    foreach ($m in $domainMatches) {
        $hostVal = $m.Value.ToLowerInvariant()
        if ($hostVal -ne 'assess.avd-ops.dev') {
            $errors.Add('Leak detected: domain or hostname found in benchmark result.')
            break
        }
    }

    # 1b. Pinned JSON Schema validation (C25 avd-benchmark-result/v2)
    $schemaPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'contracts' 'benchmark-result.schema.json'
    if (Test-Path -LiteralPath $schemaPath -PathType Leaf) {
        try {
            $null = $rawJson | Test-Json -SchemaFile $schemaPath -ErrorAction Stop
        } catch {
            $errors.Add("Schema validation failed: $($_.Exception.Message)")
        }
    } else {
        $errors.Add('Pinned C25 schema file contracts/benchmark-result.schema.json is missing.')
    }

    # 2. Top-level fields and Phase 5 Windows 365 C25 exclusion
    $topPlatform = if ($doc.ContainsKey('platform')) { [string]$doc['platform'] } else { '' }
    $envPlatform = if ($doc['environment'] -is [System.Collections.IDictionary] -and $doc['environment'].ContainsKey('platform')) { [string]$doc['environment']['platform'] } else { '' }
    if ($topPlatform -eq 'windows365' -or $envPlatform -eq 'windows365') {
        $errors.Add("C25 export/promotion blocked: platform 'windows365' is under Phase 5 exploratory waiver and cannot be exported to C25.")
    }
    if ($doc['schema'] -ne 'avd-benchmark-result/v2') {
        $errors.Add("schema must be 'avd-benchmark-result/v2'.")
    }
    if ([string]$doc['id'] -notmatch '^bm-[0-9]{8}-[a-z0-9-]+$') {
        $errors.Add("id '$($doc['id'])' must match '^bm-[0-9]{8}-[a-z0-9-]+$'.")
    }
    if ([string]$doc['date'] -notmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') {
        $errors.Add("date '$($doc['date'])' must match 'YYYY-MM-DD'.")
    }
    if ($script:AllowedSources -notcontains [string]$doc['source']) {
        $errors.Add("source '$($doc['source'])' must be one of: $($script:AllowedSources -join ', ').")
    }
    if ([string]$doc['source'] -eq 'estate' -and $doc['consent'] -ne $true) {
        $errors.Add("source 'estate' requires consent: true.")
    }
    if ($script:AllowedTiers -notcontains [string]$doc['tier']) {
        $errors.Add("tier '$($doc['tier'])' must be one of: $($script:AllowedTiers -join ', ').")
    }

    # 3. Profile validation
    $profile = $doc['profile']
    if ($null -eq $profile -or $profile -isnot [System.Collections.IDictionary]) {
        $errors.Add('profile object is required.')
    } else {
        if ($script:AllowedProfiles -notcontains [string]$profile['id']) {
            $errors.Add("profile.id '$($profile['id'])' is not a valid benchmark profile.")
        }
        if ([string]$profile['version'] -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
            $errors.Add("profile.version '$($profile['version'])' must be semver (X.Y.Z).")
        }
        if ($null -ne $profile['workloadClass'] -and $script:AllowedWorkloadClasses -notcontains [string]$profile['workloadClass']) {
            $errors.Add("profile.workloadClass '$($profile['workloadClass'])' is invalid.")
        }
        if ([string]$profile['assessCommit'] -notmatch '^[0-9a-f]{40}$') {
            $errors.Add('profile.assessCommit must be a 40-char lowercase hex SHA-1 commit hash.')
        }
        if ($null -ne $profile['benchmarkCommit'] -and [string]$profile['benchmarkCommit'] -notmatch '^[0-9a-f]{40}$') {
            $errors.Add('profile.benchmarkCommit must be a 40-char lowercase hex SHA-1 commit hash.')
        }
        if ([string]$profile['predicatesSha256'] -notmatch '^[0-9a-f]{64}$') {
            $errors.Add('profile.predicatesSha256 must be a 64-char lowercase hex SHA-256 hash.')
        }
    }

    # 3b. Experiment provenance for sandbox/lab runs
    if (@('sandbox', 'lab') -contains [string]$doc['source']) {
        $exp = $doc['experiment']
        if ($null -eq $exp -or $exp -isnot [System.Collections.IDictionary]) {
            $errors.Add("source '$($doc['source'])' requires experiment provenance metadata.")
        } else {
            if ([string]$exp['batchId'] -notmatch '^[a-z0-9][a-z0-9-]{2,63}$') {
                $errors.Add('experiment.batchId must match ^[a-z0-9][a-z0-9-]{2,63}$.')
            }
            if ([string]$exp['runRecordRef'] -notmatch '^[a-z0-9-]+@[0-9a-f]{40}#[A-Za-z0-9_-]+$') {
                $errors.Add('experiment.runRecordRef must match <repo>@<40-hex>#<run-id>.')
            }
            if ([string]$exp['rawArtifactSha256'] -notmatch '^[0-9a-f]{64}$') {
                $errors.Add('experiment.rawArtifactSha256 must be a 64-char lowercase hex SHA-256 hash.')
            }
            $la = $exp['lifecycleAttestation']
            if ($null -eq $la -or $la -isnot [System.Collections.IDictionary]) {
                $errors.Add('experiment.lifecycleAttestation object is required for sandbox/lab runs.')
            } else {
                foreach ($lk in @('tornDownClean', 'residualMetersZero', 'goBatchApproved', 'tPlus3Reconciled')) {
                    if (-not $la.ContainsKey($lk) -or $la[$lk] -isnot [bool]) {
                        $errors.Add("experiment.lifecycleAttestation.$lk must be a boolean.")
                    }
                }
            }
        }
    }

    # 4. Environment closed-enum & banded sample validation
    $env = $doc['environment']
    if ($null -eq $env -or $env -isnot [System.Collections.IDictionary]) {
        $errors.Add('environment object is required.')
    } else {
        if (-not $script:AllowedVmSkus.ContainsKey([string]$env['vmSku'])) {
            $errors.Add("environment.vmSku '$($env['vmSku'])' is not in the public VM SKU allowlist.")
        }
        if ($script:AllowedOsDiskTypes -notcontains [string]$env['osDiskType']) {
            $errors.Add("environment.osDiskType '$($env['osDiskType'])' is not in the closed enum.")
        }
        if ($null -ne $env['osImage'] -and $script:AllowedOsImages -notcontains [string]$env['osImage']) {
            $errors.Add("environment.osImage '$($env['osImage'])' is not in the closed enum.")
        }
        if ($null -ne $env['wdotProfile'] -and $script:AllowedWdotProfiles -notcontains [string]$env['wdotProfile']) {
            $errors.Add("environment.wdotProfile '$($env['wdotProfile'])' is not in the closed enum.")
        }
        if ($null -ne $env['fslogixExclusions'] -and $script:AllowedFslogixExclusions -notcontains [string]$env['fslogixExclusions']) {
            $errors.Add("environment.fslogixExclusions '$($env['fslogixExclusions'])' is not in the closed enum.")
        }
        if ($script:AllowedJoinTypes -notcontains [string]$env['joinType']) {
            $errors.Add("environment.joinType '$($env['joinType'])' is not in the closed enum.")
        }
        if ($null -ne $env['profileStorageSku'] -and $script:AllowedProfileStorageSkus -notcontains [string]$env['profileStorageSku']) {
            $errors.Add("environment.profileStorageSku '$($env['profileStorageSku'])' is not in the closed enum.")
        }
        if ($null -ne $env['profileAuth'] -and $script:AllowedProfileAuth -notcontains [string]$env['profileAuth']) {
            $errors.Add("environment.profileAuth '$($env['profileAuth'])' is not in the closed enum.")
        }
        if ($null -ne $env['smbChannelEncryption'] -and $script:AllowedSmbEncryption -notcontains [string]$env['smbChannelEncryption']) {
            $errors.Add("environment.smbChannelEncryption '$($env['smbChannelEncryption'])' is not in the closed enum.")
        }
        if ($null -ne $env['networkEgress'] -and $script:AllowedNetworkEgress -notcontains [string]$env['networkEgress']) {
            $errors.Add("environment.networkEgress '$($env['networkEgress'])' is not in the closed enum.")
        }
        if ($script:AllowedSampleBands -notcontains [string]$env['sampleHostsBand']) {
            $errors.Add("environment.sampleHostsBand '$($env['sampleHostsBand'])' must be a banded count ($($script:AllowedSampleBands -join ', ')).")
        }
        if ($script:AllowedSampleBands -notcontains [string]$env['sampleSessionsBand']) {
            $errors.Add("environment.sampleSessionsBand '$($env['sampleSessionsBand'])' must be a banded count ($($script:AllowedSampleBands -join ', ')).")
        }
    }

    # 5. Metrics validation (aggregate percentiles or scalars only; never raw arrays)
    $metrics = $doc['metrics']
    if ($null -eq $metrics -or $metrics -isnot [System.Collections.IDictionary] -or $metrics.Count -eq 0) {
        $errors.Add('metrics object must be non-empty.')
    } else {
        $allowedPercentileKeys = @('n', 'quantileMethod', 'censoredCount', 'censoredLowerBound', 'stepTimeoutSec', 'min', 'p10', 'p25', 'p50', 'p75', 'p90', 'p95', 'p99', 'max', 'iqr', 'mean', 'stddev', 'ci95')
        $allowedQuantileMethods = @('exact-hf7', 'nearest-rank', 'kql-tdigest')
        foreach ($key in $metrics.Keys) {
            $val = $metrics[$key]
            if ($val -is [System.Collections.IList]) {
                $errors.Add("metrics.$key contains a raw array; only aggregate percentiles or scalar numbers/booleans are allowed.")
            } elseif ($val -is [System.Collections.IDictionary]) {
                foreach ($subKey in $val.Keys) {
                    if ($allowedPercentileKeys -notcontains [string]$subKey) {
                        $errors.Add("metrics.$key.$subKey is not an allowed percentile key ($($allowedPercentileKeys -join ', ')).")
                    }
                }
                $qm = [string]$val['quantileMethod']
                if ($allowedQuantileMethods -notcontains $qm) {
                    $errors.Add("metrics.$key.quantileMethod '$qm' must be one of: $($allowedQuantileMethods -join ', ').")
                } elseif (@('exact-hf7', 'nearest-rank') -contains $qm) {
                    if ($null -eq $val['n'] -or [int]$val['n'] -lt 1) {
                        $errors.Add("metrics.$key.n must be a positive integer when quantileMethod is '$qm'.")
                    }
                }
            }
        }
    }

    # 6. Verdict validation
    $verdict = $doc['verdict']
    if ($null -eq $verdict -or $verdict -isnot [System.Collections.IDictionary]) {
        $errors.Add('verdict object is required.')
    } else {
        if ($script:AllowedVerdictGates -notcontains [string]$verdict['experienceGate']) {
            $errors.Add("verdict.experienceGate '$($verdict['experienceGate'])' must be pass, warn, fail, or insufficient.")
        }
        if ($null -ne $verdict['claims']) {
            foreach ($cl in @($verdict['claims'])) {
                if ($cl -is [System.Collections.IDictionary] -and [string]$cl['claim'] -like 'gap:*') {
                    if (@('extends', 'insufficient', 'not-yet-tested') -notcontains [string]$cl['verdict']) {
                        $errors.Add("gap claim '$($cl['claim'])' verdict '$($cl['verdict'])' must be extends, insufficient, or not-yet-tested.")
                    }
                }
            }
        }
    }

    # 7. Closed sub-schema validation for extensions (generator + rpa)
    if ($null -ne $doc['extensions'] -and $doc['extensions'] -is [System.Collections.IDictionary]) {
        foreach ($extKey in $doc['extensions'].Keys) {
            if (@('generator', 'rpa') -notcontains [string]$extKey) {
                $errors.Add("extensions.$extKey is not an allowed extension namespace.")
            }
        }
        if ($doc['extensions'].ContainsKey('rpa')) {
            $rpa = $doc['extensions']['rpa']
            if ($null -eq $rpa -or $rpa -isnot [System.Collections.IDictionary]) {
                $errors.Add('extensions.rpa must be an object.')
            } else {
                $allowedRpaKeys = @('engine', 'version')
                foreach ($rk in $rpa.Keys) {
                    if ($allowedRpaKeys -notcontains [string]$rk) {
                        $errors.Add("extensions.rpa.$rk is not an allowed property.")
                    }
                }
                if ([string]$rpa['engine'] -ne 'in-session-uia') {
                    $errors.Add("extensions.rpa.engine '$($rpa['engine'])' must be in-session-uia.")
                }
                if ([string]$rpa['version'] -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {
                    $errors.Add('extensions.rpa.version must be semver (X.Y.Z).')
                }
            }
        }
    }
    if ($null -ne $doc['extensions'] -and $doc['extensions'] -is [System.Collections.IDictionary] -and $doc['extensions'].ContainsKey('generator')) {
        $gen = $doc['extensions']['generator']
        if ($null -eq $gen -or $gen -isnot [System.Collections.IDictionary]) {
            $errors.Add('extensions.generator must be an object.')
        } else {
            $allowedGenKeys = @('kind', 'version', 'persona', 'licenseSelfDeclared', 'exportSha256')
            foreach ($gk in $gen.Keys) {
                if ($allowedGenKeys -notcontains [string]$gk) {
                    $errors.Add("extensions.generator.$gk is not an allowed property.")
                }
            }
            if (@('native', 'euc-score-byo', 'user-twin') -notcontains [string]$gen['kind']) {
                $errors.Add("extensions.generator.kind '$($gen['kind'])' must be native, euc-score-byo, or user-twin.")
            }
            if ($null -ne $gen['version'] -and [string]$gen['version'] -notmatch '^[A-Za-z0-9._-]{1,32}$') {
                $errors.Add('extensions.generator.version must match ^[A-Za-z0-9._-]{1,32}$.')
            }
            if ($null -ne $gen['persona'] -and @('light', 'medium', 'heavy', 'power', 'knowledge-worker', 'task-worker') -notcontains [string]$gen['persona']) {
                $errors.Add("extensions.generator.persona '$($gen['persona'])' is not in the closed enum.")
            }
            if ($null -ne $gen['licenseSelfDeclared'] -and [string]$gen['licenseSelfDeclared'] -ne 'community-public-results') {
                $errors.Add("extensions.generator.licenseSelfDeclared must be 'community-public-results'.")
            }
            if ($null -ne $gen['exportSha256'] -and [string]$gen['exportSha256'] -notmatch '^[0-9a-f]{64}$') {
                $errors.Add('extensions.generator.exportSha256 must be a 64-char lowercase hex SHA-256.')
            }
        }
    }

    return [PSCustomObject]@{
        IsValid = ($errors.Count -eq 0)
        Errors  = $errors.ToArray()
    }
}

function New-AvdDistribution {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [double[]]$Samples,

        [Parameter()]
        [int]$Digits = 0
    )

    return [ordered]@{
        n              = [int]$Samples.Count
        quantileMethod = 'exact-hf7'
        min            = Get-AvdPercentile -Samples $Samples -Percentile 0 -Digits $Digits
        p10            = Get-AvdPercentile -Samples $Samples -Percentile 10 -Digits $Digits
        p50            = Get-AvdPercentile -Samples $Samples -Percentile 50 -Digits $Digits
        p90            = Get-AvdPercentile -Samples $Samples -Percentile 90 -Digits $Digits
        p95            = Get-AvdPercentile -Samples $Samples -Percentile 95 -Digits $Digits
        p99            = Get-AvdPercentile -Samples $Samples -Percentile 99 -Digits $Digits
        max            = Get-AvdPercentile -Samples $Samples -Percentile 100 -Digits $Digits
    }
}

function Get-AvdOfflineFixtureProfileData {
    <#
    .SYNOPSIS
        Returns deterministic synthetic fixture metrics strictly for -Mode OfflineFixture.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ProfileId,
        [Parameter(Mandatory)][string]$Mode,
        [Parameter(Mandatory)][string]$WorkloadClass,
        [Parameter(Mandatory)][hashtable]$SkuSpec,
        [Parameter(Mandatory)][string]$OsDiskType,
        [Parameter(Mandatory)][bool]$EphemeralOsDisk,
        [Parameter(Mandatory)][string]$WdotProfile,
        [Parameter(Mandatory)][bool]$DefenderCachePresealed,
        [Parameter(Mandatory)][string]$FslogixExclusions,
        [Parameter(Mandatory)][string]$RecoveryTier
    )

    if ($Mode -ne 'OfflineFixture') {
        throw "Refusing to emit offline fixture metrics in Mode '$Mode'. Supply real measured input (-MeasuredDataPath, -WorkspaceId, or local -DiskSpdPath + -StorageTestDirectory)."
    }

    $metrics = [ordered]@{}
    $claims = @()
    $gate = 'pass'
    $effectiveClass = $WorkloadClass

    switch ($ProfileId) {
        'storage-fslogix-io' {
            $effectiveClass = 'n/a'
            $isEphemeral = ($OsDiskType -eq 'Ephemeral') -or $EphemeralOsDisk
            $readIopsSamples = if ($isEphemeral) { @(2410, 2680, 2920, 3120, 3510, 3980, 4480) } else { @(1890, 2120, 2310, 2480, 2840, 3180, 3560) }
            $writeIopsSamples = if ($isEphemeral) { @(1120, 1290, 1440, 1580, 1820, 2060, 2410) } else { @(840, 980, 1110, 1240, 1460, 1640, 1880) }
            $readLatSamples = if ($isEphemeral) { @(0.8, 1.1, 1.3, 1.6, 2.2, 2.9, 5.2) } else { @(1.1, 1.4, 1.8, 2.1, 3.0, 3.8, 6.8) }
            $writeLatSamples = if ($isEphemeral) { @(1.1, 1.4, 1.8, 2.1, 3.1, 4.1, 7.1) } else { @(1.5, 1.9, 2.4, 2.8, 4.2, 5.4, 9.2) }
            $attachSamples = if ($FslogixExclusions -eq 'full') { @(940, 1080, 1220, 1380, 1790, 2180, 2890) } else { @(1420, 1680, 1980, 2340, 3260, 4120, 5640) }

            $metrics = [ordered]@{
                readIops       = New-AvdDistribution -Samples $readIopsSamples -Digits 0
                writeIops      = New-AvdDistribution -Samples $writeIopsSamples -Digits 0
                readLatencyMs  = New-AvdDistribution -Samples $readLatSamples -Digits 1
                writeLatencyMs = New-AvdDistribution -Samples $writeLatSamples -Digits 1
                vhdxAttachMs   = New-AvdDistribution -Samples $attachSamples -Digits 0
            }
            $gate = if ($metrics.readLatencyMs.p95 -le 5.0 -and $metrics.vhdxAttachMs.p95 -le 3500) { 'pass' } else { 'warn' }
            $claims = @(
                [ordered]@{
                    claim       = 'ref:avd-deploy-host-pool#premium-ssd-os-disk'
                    observation = 'obs:premium-ssd-os-disk-default'
                    verdict     = 'agrees'
                },
                [ordered]@{
                    claim       = 'ref:disk-encryption-options#encryption-at-host'
                    observation = 'obs:encryption-at-host-by-default'
                    verdict     = 'agrees'
                }
            )
        }

        'host-logon-storm' {
            $effectiveClass = 'n/a'
            $connectSamples = if ($DefenderCachePresealed -and $FslogixExclusions -eq 'full') {
                @(11200, 12400, 13600, 14800, 18400, 22400, 28400)
            } else {
                @(13600, 15200, 17300, 19400, 25800, 31800, 41600)
            }
            $profileSamples = if ($FslogixExclusions -eq 'full') {
                @(3100, 3500, 3850, 4200, 5800, 6900, 9100)
            } else {
                @(4600, 5300, 6050, 6800, 9200, 11400, 15600)
            }
            $attachSamples = if ($FslogixExclusions -eq 'full') {
                @(980, 1120, 1270, 1420, 1880, 2240, 2950)
            } else {
                @(1420, 1680, 2010, 2340, 3260, 4120, 5640)
            }
            $cpuSamples = if ($DefenderCachePresealed) {
                @(38.0, 46.5, 55.4, 64.2, 74.8, 79.4, 84.5)
            } else {
                @(52.0, 64.0, 71.2, 78.5, 87.4, 91.6, 94.2)
            }
            $memSamples = if ($SkuSpec.memoryGiB -ge 32 -and $DefenderCachePresealed) {
                @(9420, 10180, 11410, 12640, 16120, 18240, 20480)
            } else {
                @(5120, 5840, 6880, 7920, 10800, 12800, 15360)
            }
            $metrics = [ordered]@{
                timeToConnectMs    = New-AvdDistribution -Samples $connectSamples -Digits 0
                profileLoadMs      = New-AvdDistribution -Samples $profileSamples -Digits 0
                vhdxAttachMs       = New-AvdDistribution -Samples $attachSamples -Digits 0
                cpuPct             = New-AvdDistribution -Samples $cpuSamples -Digits 1
                availableMemoryMiB = New-AvdDistribution -Samples $memSamples -Digits 0
            }
            $gate = if ($metrics.timeToConnectMs.p95 -le 30000) { 'pass' } else { 'warn' }
            $claims = @(
                [ordered]@{
                    claim       = 'ref:defender-av-vdi#cache-maintenance-before-seal'
                    observation = 'obs:defender-cache-maintenance-not-in-image'
                    verdict     = 'agrees'
                },
                [ordered]@{
                    claim       = 'ref:fslogix-prerequisites#exclusion-scope'
                    observation = 'obs:fslogix-exclusions-partial'
                    verdict     = 'agrees'
                }
            )
        }

        'multisession-density' {
            $densityMap = @{
                'light'  = 6.0
                'medium' = 4.0
                'heavy'  = 2.0
                'power'  = 1.0
                'n/a'    = 4.0
            }
            $sessionsPerVcpu = $densityMap[$WorkloadClass]
            $isMemOptimized = ($SkuSpec.memoryGiB / $SkuSpec.vcpu) -ge 8
            $cpuSamples = if ($isMemOptimized) { @(34.0, 42.5, 50.4, 58.2, 71.8, 78.6, 86.0) } else { @(41.0, 49.2, 57.0, 64.8, 77.2, 83.2, 91.4) }
            $pqlSamples = if ($isMemOptimized) { @(0.0, 0.1, 0.2, 0.4, 0.9, 1.4, 2.0) } else { @(0.1, 0.3, 0.5, 0.7, 1.4, 1.9, 2.8) }
            $availMemSamples = if ($isMemOptimized) { @(7680, 8420, 9800, 11240, 13800, 15480, 16890) } else { @(1480, 1920, 2520, 3120, 5120, 6180, 7240) }
            $memPerSessionSamples = if ($WdotProfile -eq 'none') { @(1080, 1190, 1290, 1390, 1620, 1760, 1960) } else { @(940, 1020, 1100, 1180, 1380, 1510, 1720) }
            $inputDelaySamples = if ($isMemOptimized) { @(12, 16, 20, 24, 48, 68, 112) } else { @(18, 24, 31, 38, 82, 114, 188) }

            $metrics = [ordered]@{
                sessionsPerVcpuTested     = [double]$sessionsPerVcpu
                maxPassingSessionsPerVcpu = if ($isMemOptimized) { [double]$sessionsPerVcpu } else { [double]([Math]::Max(1.0, $sessionsPerVcpu - 1.0)) }
                cpuPct                    = New-AvdDistribution -Samples $cpuSamples -Digits 1
                pqlPerCore                = New-AvdDistribution -Samples $pqlSamples -Digits 1
                availableMemoryMiB        = New-AvdDistribution -Samples $availMemSamples -Digits 0
                memoryPerSessionMiB       = New-AvdDistribution -Samples $memPerSessionSamples -Digits 0
                inputDelayMs              = New-AvdDistribution -Samples $inputDelaySamples -Digits 0
            }
            $gate = if ($metrics.inputDelayMs.p95 -le 100 -and $metrics.availableMemoryMiB.p10 -ge 2048) { 'pass' } else { 'warn' }
            $claims = @(
                [ordered]@{
                    claim       = 'ref:session-host-sizing#multisession-users-per-vcpu'
                    observation = 'obs:users-per-vcpu-adopted'
                    verdict     = 'agrees'
                },
                [ordered]@{
                    claim       = 'ref:session-host-sizing#multisession-vcpu-range'
                    observation = 'obs:sizing-floor-not-measured'
                    verdict     = 'extends'
                }
            )
        }

        'control-plane-autoscale' {
            $effectiveClass = 'n/a'
            $bootSamples = @(134, 142, 156, 168, 192, 214, 242)
            $wakeSamples = @(64, 72, 81, 89, 106, 118, 138)
            $drainSamples = @(108, 118, 129, 138, 162, 178, 198)
            $metrics = [ordered]@{
                coldBootToAvailableSec = New-AvdDistribution -Samples $bootSamples -Digits 0
                startOnConnectWaitSec  = New-AvdDistribution -Samples $wakeSamples -Digits 0
                drainToDeallocateSec   = New-AvdDistribution -Samples $drainSamples -Digits 0
            }
            $gate = if ($metrics.startOnConnectWaitSec.p95 -le 180) { 'pass' } else { 'warn' }
            $claims = @(
                [ordered]@{
                    claim       = 'ref:autoscale-plan#role-at-subscription'
                    observation = 'obs:power-role-at-resource-group-scope'
                    verdict     = 'disagrees'
                },
                [ordered]@{
                    claim       = 'ref:avd-autoscale#scales-to-save-cost'
                    observation = 'obs:scaling-and-start-on-connect-by-default'
                    verdict     = 'agrees'
                }
            )
        }

        'bcdr-profile-recovery' {
            $effectiveClass = 'n/a'
            $rtoByTier = @{ 'R0' = 142.0; 'R1' = 8.8; 'R2' = 4.2 }
            $rpoByTier = @{ 'R0' = 240.0; 'R1' = 15.0; 'R2' = 5.0 }
            $metrics = [ordered]@{
                measuredRtoMinutes = [double]$rtoByTier[$RecoveryTier]
                measuredRpoMinutes = [double]$rpoByTier[$RecoveryTier]
                backupJobSuccess   = $true
            }
            $gate = if ($metrics.backupJobSuccess) { 'pass' } else { 'fail' }
            $claims = @(
                [ordered]@{
                    claim       = 'ref:avd-multiregion-bcdr#rto-rpo-by-model'
                    observation = 'obs:recovery-tiers-not-yet-tested'
                    verdict     = 'agrees'
                },
                [ordered]@{
                    claim       = 'ref:files-backup-support#key-access-needed'
                    observation = 'obs:files-backup-key-access-off'
                    verdict     = 'extends'
                }
            )
        }

        'rpa-ui-responsiveness' {
            $inputSamples = @(20, 32, 45, 58, 72)
            $metrics = [ordered]@{
                appLaunchMs        = [ordered]@{ n = 60; quantileMethod = 'exact-hf7'; p50 = 420; p90 = 610; p95 = 685; p99 = 810 }
                windowReadyMs      = [ordered]@{ n = 60; quantileMethod = 'exact-hf7'; p50 = 180; p90 = 260; p95 = 310; p99 = 390 }
                actionLatencyMs    = [ordered]@{ n = 240; quantileMethod = 'exact-hf7'; p50 = 42; p90 = 78; p95 = 95; p99 = 132 }
                saveCloseMs        = [ordered]@{ n = 60; quantileMethod = 'exact-hf7'; p50 = 115; p90 = 175; p95 = 210; p99 = 275 }
                stepSuccessRatePct = 100.0
                stepTimeoutRatePct = 0.0
                inputDelayMs       = New-AvdDistribution -Samples $inputSamples
                cpuPct             = New-AvdDistribution -Samples @(48.0, 56.0, 62.0, 68.0, 74.0)
                pqlPerCore         = New-AvdDistribution -Samples @(0.3, 0.5, 0.8, 1.0, 1.2)
                memoryPerSessionMiB = New-AvdDistribution -Samples @(980, 1080, 1180, 1290, 1360)
            }
            $gate = if ($metrics.inputDelayMs.p95 -le 100) { 'pass' } else { 'warn' }
            $claims = @(
                [ordered]@{
                    claim   = 'gap:workload-benchmark'
                    verdict = 'extends'
                },
                [ordered]@{
                    claim   = 'gap:ui-step-latency'
                    verdict = 'extends'
                }
            )
        }
    }

    return [ordered]@{
        metrics        = $metrics
        claims         = $claims
        gate           = $gate
        effectiveClass = $effectiveClass
    }
}

function Get-AvdDefaultLiveClaims {
    param([Parameter(Mandatory)][string]$ProfileId)
    switch ($ProfileId) {
        'storage-fslogix-io'      { return @([ordered]@{ claim = 'ref:avd-deploy-host-pool#premium-ssd-os-disk'; observation = 'obs:premium-ssd-os-disk-default'; verdict = 'extends' }) }
        'host-logon-storm'        { return @([ordered]@{ claim = 'ref:fslogix-prerequisites#exclusion-scope'; observation = 'obs:fslogix-exclusions-partial'; verdict = 'extends' }) }
        'multisession-density'    { return @([ordered]@{ claim = 'ref:session-host-sizing#multisession-vcpu-range'; observation = 'obs:sizing-floor-not-measured'; verdict = 'extends' }) }
        'control-plane-autoscale' { return @([ordered]@{ claim = 'ref:avd-autoscale#scales-to-save-cost'; observation = 'obs:scaling-and-start-on-connect-by-default'; verdict = 'extends' }) }
        'bcdr-profile-recovery'   { return @([ordered]@{ claim = 'ref:avd-multiregion-bcdr#rto-rpo-by-model'; observation = 'obs:recovery-tiers-not-yet-tested'; verdict = 'extends' }) }
        'rpa-ui-responsiveness'   { return @([ordered]@{ claim = 'gap:workload-benchmark'; verdict = 'extends' }, [ordered]@{ claim = 'gap:ui-step-latency'; verdict = 'extends' }) }
    }
}

function Invoke-AvdBenchmarkProfile {
    <#
    .SYNOPSIS
        Executes a Tier 1 benchmark profile (or deterministic OfflineFixture) and returns a validated C25 hashtable.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('storage-fslogix-io', 'host-logon-storm', 'multisession-density', 'rpa-ui-responsiveness', 'control-plane-autoscale', 'bcdr-profile-recovery')]
        [string]$ProfileId,

        [Parameter()]
        [ValidateSet('light', 'medium', 'heavy', 'power', 'n/a')]
        [string]$WorkloadClass = 'medium',

        [Parameter()]
        [string]$VmSku = 'Standard_E4s_v5',

        [Parameter()]
        [string]$OsDiskType = 'Premium_LRS',

        [Parameter()]
        [bool]$EphemeralOsDisk = $false,

        [Parameter()]
        [bool]$EncryptionAtHost = $true,

        [Parameter()]
        [string]$WdotProfile = 'avd-ops-reviewed-v1',

        [Parameter()]
        [Alias('DefenderCacheMaintained')]
        [bool]$DefenderCachePresealed = $true,

        [Parameter()]
        [ValidateSet('full', 'partial', 'none')]
        [string]$FslogixExclusions = 'full',

        [Parameter()]
        [string]$ProfileStorageSku = 'Premium_ZRS',

        [Parameter()]
        [ValidateSet('R0', 'R1', 'R2')]
        [string]$RecoveryTier = 'R1',

        [Parameter()]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$Cloud = 'commercial',

        [Parameter()]
        [ValidateSet('entra-joined', 'hybrid-entra-joined', 'ad-domain-joined')]
        [string]$JoinType = 'entra-joined',

        [Parameter()]
        [ValidateSet('entra-kerberos', 'entra-kerberos-cloud-only', 'entra-kerberos-hybrid', 'ad-ds', 'entra-ds', 'storage-key', 'none')]
        [string]$ProfileAuth = 'entra-kerberos',

        [Parameter()]
        [ValidateSet('nat-gateway', 'azure-firewall', 'nva', 'default-outbound', 'public-ip', 'private-link')]
        [string]$NetworkEgress = 'nat-gateway',

        [Parameter()]
        [ValidateSet('AES-128-GCM+AES-256-GCM', 'AES-256-GCM-only', 'includes-CCM', 'default', 'none')]
        [string]$SmbChannelEncryption = 'AES-128-GCM+AES-256-GCM',

        [Parameter()]
        [ValidateSet('win11-24h2-avd-m365', 'win11-24h2-avd', 'win11-23h2-avd-m365', 'win11-23h2-avd', 'win10-22h2-avd', 'ws2025-datacenter', 'ws2022-datacenter', 'custom-optimized', 'custom-unoptimized')]
        [string]$OsImage = 'win11-24h2-avd-m365',

        [Parameter()]
        [bool]$IntuneEnrolled = $true,

        [Parameter()]
        [string]$FederalAvdHandoffPath,

        [Parameter()]
        [int]$SampleHostsCount = 2,

        [Parameter()]
        [int]$SampleSessionsCount = 16,

        [Parameter()]
        [ValidateSet('OfflineFixture', 'ExistingHostPool', 'SandboxBatch')]
        [string]$Mode = 'OfflineFixture',

        [Parameter()]
        [switch]$StartStoppedHosts,

        [Parameter()]
        [string]$SandboxBatchApproval,

        [Parameter()]
        [string]$DiskSpdPath,

        [Parameter()]
        [string[]]$AllowedDiskSpdSha256,

        [Parameter()]
        [string]$StorageTestDirectory,

        [Parameter()]
        [string]$MeasuredDataPath,

        [Parameter()]
        [string]$WorkspaceId,

        [Parameter()]
        [string]$HostPoolName,

        [Parameter()]
        [ValidateRange(1, 168)]
        [int]$WindowHours = 2,

        [Parameter()]
        [scriptblock]$QueryExecutor,

        [Parameter()]
        [string]$AssessCommit = '',

        [Parameter()]
        [string]$PredicatesSha256 = '',

        [Parameter()]
        [string]$BatchId = '',

        [Parameter()]
        [string]$RunRecordRef = '',

        [Parameter()]
        [string]$RawArtifactSha256 = '',

        [Parameter()]
        [hashtable]$LifecycleAttestation = $null,

        [Parameter()]
        [string]$BenchmarkCommit = '',

        [Parameter()]
        [string]$Platform = 'avd'
    )

    if ($Platform -eq 'windows365') {
        throw "C25 export/promotion blocked: platform 'windows365' is restricted to ExternalAttach observational-only runs under the Phase 5 exploratory waiver."
    }

    $approval = Test-AvdSandboxApproval -Mode $Mode -StartStoppedHosts:$StartStoppedHosts -SandboxBatchApproval $SandboxBatchApproval
    if (-not $approval.Approved) {
        throw $approval.Reason
    }

    if ($ProfileId -eq 'rpa-ui-responsiveness' -and $Mode -eq 'ExistingHostPool') {
        throw 'rpa-ui-responsiveness is restricted to SandboxBatch and OfflineFixture in v1 (see docs/rpa-workload-spec.md).'
    }

    $v2ModulePath = Join-Path $PSScriptRoot 'AvdBenchmarkV2.psm1'
    if (Test-Path -LiteralPath $v2ModulePath -PathType Leaf) {
        Import-Module $v2ModulePath -Force -ErrorAction Stop
        if (-not [string]::IsNullOrWhiteSpace($FederalAvdHandoffPath)) {
            if (-not (Test-Path -LiteralPath $FederalAvdHandoffPath -PathType Leaf)) {
                throw "FederalAVD handoff file not found: $FederalAvdHandoffPath"
            }
            $handoffJson = Get-Content -LiteralPath $FederalAvdHandoffPath -Raw
            $handoffParams = @{
                Handoff           = $handoffJson
                VmSku             = $VmSku
                OsDiskType        = $OsDiskType
                ProfileStorageSku = $ProfileStorageSku
            }
            if ($PSBoundParameters.ContainsKey('ProfileAuth')) {
                $handoffParams['ProfileAuth'] = $ProfileAuth
            }
            $handoff = ConvertFrom-FederalAvdHandoff @handoffParams
            $Cloud = [string]$handoff.CloudProfile.id
            if (-not [string]::IsNullOrWhiteSpace([string]$handoff.VmSku)) { $VmSku = [string]$handoff.VmSku }
            if (-not [string]::IsNullOrWhiteSpace([string]$handoff.OsDiskType)) { $OsDiskType = [string]$handoff.OsDiskType }
            $JoinType = $handoff.JoinType
            $ProfileAuth = $handoff.ProfileAuth
            $ProfileStorageSku = if ($script:AllowedProfileStorageSkus -contains $handoff.ProfileStorageSku) { $handoff.ProfileStorageSku } else { 'none' }
            $NetworkEgress = $handoff.NetworkEgress
        } else {
            $null = Get-AvdV2CloudProfile -Cloud $Cloud
        }
    }

    if (-not $script:AllowedVmSkus.ContainsKey($VmSku)) {
        throw "Unsupported or non-public VM SKU '$VmSku'."
    }

    if (-not [string]::IsNullOrWhiteSpace($DiskSpdPath)) {
        $allowList = if ($null -ne $AllowedDiskSpdSha256 -and $AllowedDiskSpdSha256.Count -gt 0) { $AllowedDiskSpdSha256 } else { $script:PinnedDiskSpdSha256 }
        $checkBin = Test-AvdDiskSpdBinary -BinaryPath $DiskSpdPath -AllowedSha256 $allowList
        if (-not $checkBin.Verified) {
            throw "diskspd binary verification failed: $($checkBin.Reason)"
        }
    }

    $skuSpec = $script:AllowedVmSkus[$VmSku]
    $dateStr = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
    $dateCompact = $dateStr.Replace('-', '')
    $skuSlug = ($VmSku -replace '^Standard_', '' -replace '_', '').ToLowerInvariant()
    $effectiveClass = if (@('storage-fslogix-io', 'host-logon-storm', 'control-plane-autoscale', 'bcdr-profile-recovery') -contains $ProfileId) { 'n/a' } else { $WorkloadClass }
    $effectiveWindowHours = $WindowHours

    $metrics = [ordered]@{}
    $claims = @()
    $gate = 'pass'

    $liveManifestCommit = ''
    $liveExtensions = $null
    $liveTelemetryIntegrity = $null
    if ($Mode -eq 'OfflineFixture') {
        $fixtureData = Get-AvdOfflineFixtureProfileData `
            -ProfileId $ProfileId `
            -Mode $Mode `
            -WorkloadClass $WorkloadClass `
            -SkuSpec $skuSpec `
            -OsDiskType $OsDiskType `
            -EphemeralOsDisk $EphemeralOsDisk `
            -WdotProfile $WdotProfile `
            -DefenderCachePresealed $DefenderCachePresealed `
            -FslogixExclusions $FslogixExclusions `
            -RecoveryTier $RecoveryTier
        $metrics = $fixtureData.metrics
        $claims = $fixtureData.claims
        $gate = $fixtureData.gate
        $effectiveClass = $fixtureData.effectiveClass
    } else {
        $liveData = $null
        if (-not [string]::IsNullOrWhiteSpace($MeasuredDataPath)) {
            $liveData = Import-AvdMeasuredData -ProfileId $ProfileId -Path $MeasuredDataPath
        } elseif ($ProfileId -in @('host-logon-storm', 'multisession-density', 'control-plane-autoscale') -and -not [string]::IsNullOrWhiteSpace($WorkspaceId)) {
            $liveData = Invoke-AvdLogAnalyticsBenchmark `
                -ProfileId $ProfileId `
                -WorkspaceId $WorkspaceId `
                -Cloud $Cloud `
                -WindowHours $WindowHours `
                -HostPoolName $HostPoolName `
                -WorkloadClass $WorkloadClass `
                -QueryExecutor $QueryExecutor
        } elseif ($ProfileId -eq 'storage-fslogix-io' -and -not [string]::IsNullOrWhiteSpace($DiskSpdPath) -and -not [string]::IsNullOrWhiteSpace($StorageTestDirectory)) {
            $probeScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts' 'probes' 'Invoke-AvdStorageProbe.ps1'
            $tmpMeasured = Join-Path ([IO.Path]::GetTempPath()) ("avd-bm-measured-" + [Guid]::NewGuid().ToString('N') + '.json')
            $allowList = if ($null -ne $AllowedDiskSpdSha256 -and $AllowedDiskSpdSha256.Count -gt 0) { $AllowedDiskSpdSha256 } else { $script:PinnedDiskSpdSha256 }
            try {
                & $probeScript -DiskSpdPath $DiskSpdPath -AllowedDiskSpdSha256 $allowList -ScratchRoot $StorageTestDirectory -OutputPath $tmpMeasured | Out-Null
                $liveData = Import-AvdMeasuredData -ProfileId $ProfileId -Path $tmpMeasured
            } finally {
                if (Test-Path -LiteralPath $tmpMeasured) {
                    Remove-Item -LiteralPath $tmpMeasured -Force
                }
            }
        } else {
            throw "Mode '$Mode' refuses to emit offline fixture metrics for profile '$ProfileId'. Provide real measured input via -MeasuredDataPath, -WorkspaceId (for Log Analytics profiles), or -DiskSpdPath with -StorageTestDirectory (for storage-fslogix-io), or use -Mode OfflineFixture for synthetic testing."
        }

        $metrics = $liveData.metrics
        $gate = if ($liveData.Contains('gate')) { [string]$liveData.gate } else { 'pass' }
        $claims = @(if ($liveData.Contains('claims') -and @($liveData.claims).Count -gt 0) {
            @($liveData.claims)
        } else {
            Get-AvdDefaultLiveClaims -ProfileId $ProfileId
        })
        if ($liveData.Contains('sampleHostsCount')) { $SampleHostsCount = [int]$liveData.sampleHostsCount }
        if ($liveData.Contains('sampleSessionsCount')) { $SampleSessionsCount = [int]$liveData.sampleSessionsCount }
        if ($liveData.Contains('windowHours')) { $effectiveWindowHours = [double]$liveData.windowHours }
        if ($liveData.Contains('workloadClass') -and $script:AllowedWorkloadClasses -contains [string]$liveData['workloadClass']) {
            $effectiveClass = [string]$liveData['workloadClass']
        }
        $liveManifestCommit = if ($liveData.Contains('manifestCommit')) { [string]$liveData['manifestCommit'] } else { '' }
        $liveExtensions = if ($liveData.Contains('extensions')) { $liveData['extensions'] } else { $null }
        $liveTelemetryIntegrity = if ($liveData.Contains('telemetryIntegrity')) { $liveData['telemetryIntegrity'] } else { $null }
    }

    $hostsBand = ConvertTo-AvdSampleBand -Count $SampleHostsCount
    $sessionsBand = ConvertTo-AvdSampleBand -Count $SampleSessionsCount

    $pinsPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'PINS.json'
    if ([string]::IsNullOrWhiteSpace($AssessCommit) -or $AssessCommit -notmatch '^[0-9a-f]{40}$') {
        $AssessCommit = 'f8bb90a7852847f1366da1997096773056efa541'
        if (Test-Path -LiteralPath $pinsPath -PathType Leaf) {
            $pinsData = Get-Content -LiteralPath $pinsPath -Raw | ConvertFrom-Json -AsHashtable
            if ($pinsData['commit'] -match '^[0-9a-f]{40}$') { $AssessCommit = [string]$pinsData['commit'] }
        }
    }
    if ([string]::IsNullOrWhiteSpace($PredicatesSha256) -or $PredicatesSha256 -notmatch '^[0-9a-f]{64}$') {
        $PredicatesSha256 = '93473a90380531bb5762beb4d05ab4db8178bbe08853388d869193e2845a5475'
        if (Test-Path -LiteralPath $pinsPath -PathType Leaf) {
            $pinsData = Get-Content -LiteralPath $pinsPath -Raw | ConvertFrom-Json -AsHashtable
            if ($pinsData['predicatesSha256'] -match '^[0-9a-f]{64}$') { $PredicatesSha256 = [string]$pinsData['predicatesSha256'] }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($BenchmarkCommit)) {
        $candidateCommit = $BenchmarkCommit.Trim()
        if ($candidateCommit -cnotmatch '^[0-9a-f]{40}$') {
            throw "BenchmarkCommit must be a 40-character lowercase hexadecimal SHA, got '$BenchmarkCommit'."
        }
        $BenchmarkCommit = $candidateCommit
    } else {
        $resolvedCommit = ''
        $repoRoot = Split-Path -Parent $PSScriptRoot
        if (Get-Command git -ErrorAction SilentlyContinue) {
            $gitHead = (& git -C $repoRoot rev-parse HEAD 2>$null | Out-String).Trim().ToLowerInvariant()
            if ($LASTEXITCODE -eq 0 -and $gitHead -cmatch '^[0-9a-f]{40}$') {
                $resolvedCommit = $gitHead
            }
        }
        if ([string]::IsNullOrWhiteSpace($resolvedCommit) -and $RunRecordRef -cmatch '^avd-benchmark@([0-9a-f]{40})#') {
            $resolvedCommit = $Matches[1]
        }
        if ([string]::IsNullOrWhiteSpace($resolvedCommit)) {
            if ($Mode -eq 'OfflineFixture') {
                $resolvedCommit = '69449705d6fdeb9be32fedb1aeb8d46cf9dab479'
            } else {
                throw 'Unable to resolve BenchmarkCommit from git HEAD; pass -BenchmarkCommit <40-hex-sha> explicitly.'
            }
        }
        $BenchmarkCommit = $resolvedCommit
    }

    $profileBlock = [ordered]@{
        id              = $ProfileId
        version         = '1.0.0'
    }
    if ($script:AllowedWorkloadClasses -contains $effectiveClass) {
        $profileBlock['workloadClass'] = $effectiveClass
    }
    $profileBlock['assessCommit'] = $AssessCommit
    $profileBlock['benchmarkCommit'] = $BenchmarkCommit
    $profileBlock['predicatesSha256'] = $PredicatesSha256

    $sourceValue = if ($Mode -eq 'SandboxBatch') { 'sandbox' } elseif ($Mode -eq 'OfflineFixture') { 'fixture' } else { 'lab' }

    $result = [ordered]@{
        schema      = 'avd-benchmark-result/v2'
        id          = "bm-$dateCompact-$ProfileId-$skuSlug"
        date        = $dateStr
        source      = $sourceValue
        tier        = 'synthetic'
        profile     = $profileBlock
        environment = [ordered]@{
            vmSku                   = $VmSku
            vcpu                    = [int]$skuSpec.vcpu
            memoryGiB               = [double]$skuSpec.memoryGiB
            osDiskType              = $OsDiskType
            ephemeralOsDisk         = [bool](($OsDiskType -eq 'Ephemeral') -or $EphemeralOsDisk)
            encryptionAtHost        = [bool]$EncryptionAtHost
            trustedLaunch           = $true
            osImage                 = $OsImage
            wdotProfile             = $WdotProfile
            defenderCacheMaintained = [bool]$DefenderCachePresealed
            fslogixExclusions       = $FslogixExclusions
            joinType                = $JoinType
            intuneEnrolled          = [bool]$IntuneEnrolled
            profileStorageSku       = $ProfileStorageSku
            profileAuth             = $ProfileAuth
            smbChannelEncryption    = $SmbChannelEncryption
            networkEgress           = $NetworkEgress
            sampleHostsBand         = $hostsBand
            sampleSessionsBand      = $sessionsBand
            windowHours             = $effectiveWindowHours
        }
        metrics     = $metrics
        verdict     = [ordered]@{
            experienceGate = $gate
            claims         = $claims
        }
    }

    if (@('sandbox', 'lab') -contains $sourceValue) {
        $resolvedBatchId = if ($BatchId -match '^[a-z0-9][a-z0-9-]{2,63}$') {
            $BatchId
        } elseif ($approval.BatchId -and [string]$approval.BatchId -match '^[a-z0-9][a-z0-9-]{2,63}$') {
            [string]$approval.BatchId
        } else {
            "lab-$dateCompact-$ProfileId"
        }
        $resolvedRunRef = if ($RunRecordRef -match '^[a-z0-9-]+@[0-9a-f]{40}#[A-Za-z0-9_-]+$') {
            $RunRecordRef
        } else {
            "avd-benchmark@$BenchmarkCommit#$ProfileId-$dateCompact"
        }
        $resolvedRawSha = if ($RawArtifactSha256 -match '^[0-9a-f]{64}$') {
            $RawArtifactSha256
        } elseif (-not [string]::IsNullOrWhiteSpace($MeasuredDataPath) -and (Test-Path -LiteralPath $MeasuredDataPath -PathType Leaf)) {
            (Get-FileHash -LiteralPath $MeasuredDataPath -Algorithm SHA256).Hash.ToLowerInvariant()
        } else {
            $mBytes = [System.Text.Encoding]::UTF8.GetBytes(($metrics | ConvertTo-Json -Depth 10 -Compress))
            [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($mBytes)).ToLowerInvariant()
        }
        $resolvedLifecycle = if ($null -ne $LifecycleAttestation) {
            [ordered]@{
                tornDownClean      = [bool]$LifecycleAttestation['tornDownClean']
                residualMetersZero = [bool]$LifecycleAttestation['residualMetersZero']
                goBatchApproved    = [bool]$LifecycleAttestation['goBatchApproved']
                tPlus3Reconciled   = [bool]$LifecycleAttestation['tPlus3Reconciled']
            }
        } else {
            [ordered]@{
                tornDownClean      = $false
                residualMetersZero = $false
                goBatchApproved    = [bool]($Mode -eq 'SandboxBatch' -and $approval.Approved)
                tPlus3Reconciled   = $false
            }
        }
        $result['experiment'] = [ordered]@{
            maturity             = 'pilot'
            batchId              = $resolvedBatchId
            runRecordRef         = $resolvedRunRef
            rawArtifactSha256    = $resolvedRawSha
            lifecycleAttestation = $resolvedLifecycle
        }
    }

    if ($ProfileId -eq 'rpa-ui-responsiveness') {
        $result['profile']['manifestCommit'] = $AssessCommit
        $result['extensions'] = [ordered]@{
            rpa = [ordered]@{
                engine  = 'in-session-uia'
                version = '1.0.0'
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($liveManifestCommit)) {
        $result['profile']['manifestCommit'] = $liveManifestCommit
    }
    if ($null -ne $liveExtensions -and $liveExtensions.Count -gt 0) {
        if (-not $result.Contains('extensions')) {
            $result['extensions'] = [ordered]@{}
        }
        foreach ($extKey in $liveExtensions.Keys) {
            $result['extensions'][$extKey] = $liveExtensions[$extKey]
        }
    }
    if ($null -ne $liveTelemetryIntegrity) {
        $result['telemetryIntegrity'] = $liveTelemetryIntegrity
    }

    $validation = Test-AvdBenchmarkResult -InputObject $result
    if (-not $validation.IsValid) {
        throw "Generated C25 benchmark result failed validation: $($validation.Errors -join '; ')"
    }

    return $result
}

function ConvertFrom-EucScore {
    <#
    .SYNOPSIS
        Experimental BYO adapter that normalizes an operator-supplied EUC Score host-side
        PerfMon telemetry CSV + Telemetry.ini into a redacted, validated C25 JSON hashtable.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$EucScoreCsvPath,

        [Parameter()]
        [switch]$Experimental,

        [Parameter()]
        [ValidateSet('community-public-results')]
        [string]$LicenseSelfDeclared = 'community-public-results',

        [Parameter()]
        [ValidateSet('light', 'medium', 'heavy', 'power', 'knowledge-worker', 'task-worker')]
        [string]$Persona = 'knowledge-worker',

        [Parameter()]
        [ValidateSet('lab', 'sandbox', 'estate')]
        [string]$Source = 'lab',

        [Parameter()]
        [switch]$Consent,

        [Parameter()]
        [string]$VmSku = 'Standard_E4s_v5',

        [Parameter()]
        [ValidateSet('Premium_LRS', 'Premium_ZRS', 'PremiumV2_LRS', 'StandardSSD_LRS', 'StandardSSD_ZRS', 'Standard_LRS', 'Ephemeral')]
        [string]$OsDiskType = 'Premium_LRS',

        [Parameter()]
        [ValidateSet('1-2', '3-9', '10-25', '26-100', '100+')]
        [string]$SampleHostsBand = '1-2',

        [Parameter()]
        [ValidateSet('1-2', '3-9', '10-25', '26-100', '100+')]
        [string]$SampleSessionsBand = '1-2',

        [Parameter()]
        [ValidateRange(0.25, 8784)]
        [double]$WindowHours = 1,

        [Parameter()]
        [string]$GeneratorVersion = 'unknown'
    )

    if (-not $Experimental) {
        throw 'ConvertFrom-EucScore requires -Experimental until validated against a live Community lab export.'
    }
    if (-not $script:AllowedVmSkus.ContainsKey($VmSku)) {
        throw 'VmSku is not in the allowed public Azure VM SKU list.'
    }
    if ($Source -eq 'estate') {
        if (-not $Consent) {
            throw 'Source estate requires -Consent.'
        }
        if (@('10-25', '26-100', '100+') -notcontains $SampleSessionsBand) {
            throw 'Source estate requires SampleSessionsBand of at least 10-25 for per-session distributions.'
        }
    }
    if ($GeneratorVersion -notmatch '^(?:[0-9]+\.[0-9]+(?:\.[0-9]+)?|unknown)$') {
        throw 'GeneratorVersion must be semver (X.Y or X.Y.Z) or unknown.'
    }

    # Strict single-file input checks; zero-reflection errors never echo paths or filenames
    if (-not (Test-Path -LiteralPath $EucScoreCsvPath)) {
        throw 'EucScoreCsvPath does not exist.'
    }
    if (Test-Path -LiteralPath $EucScoreCsvPath -PathType Container) {
        throw 'EucScoreCsvPath must be a single telemetry CSV file, not a directory.'
    }
    $leaf = Split-Path -Leaf $EucScoreCsvPath
    if ([System.IO.Path]::GetExtension($leaf).ToLowerInvariant() -ne '.csv') {
        throw 'EucScoreCsvPath must have a .csv extension (.txt and .ref files are refused).'
    }
    if ($leaf -match '(?i)^Telemetry_[^_]+_[^_]+_') {
        throw 'Refusing unrenamed session-scoped Telemetry_<Computername>_<Username> CSV filename.'
    }
    if ($leaf -match '(?i)(Driver|Service|User Sessions|Proc Info|Session Proc|Proc Times|Task List|Win Info|Win Events|SysInfo)') {
        throw 'Refusing EUC Score inventory or system-info file; only host-side PerfMon telemetry CSVs are accepted.'
    }

    $parentDir = Split-Path -Parent $EucScoreCsvPath
    $iniPath = Join-Path $parentDir 'Telemetry.ini'
    if (-not (Test-Path -LiteralPath $iniPath -PathType Leaf)) {
        throw 'Adjacent Telemetry.ini is required alongside the telemetry CSV.'
    }

    # Pinned PerfMon counter map (units come from counter path, never header guessing)
    $pinnedCounters = @{
        '\Processor(_Total)\% Processor Time'                = 'cpuPct'
        '\System\Processor Queue Length'                     = 'pqlPerCore'
        '\Memory\Available MBytes'                           = 'availableMemoryMiB'
        '\User Input Delay per Session(Max)\Max Input Delay' = 'inputDelayMs'
    }

    $iniCounters = [System.Collections.Generic.List[string]]::new()
    foreach ($line in (Get-Content -LiteralPath $iniPath)) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith('#') -or $trimmed.StartsWith(';') -or $trimmed.StartsWith('[')) {
            continue
        }
        $counterPath = ($trimmed -split '=', 2)[0].Trim()
        if (-not $pinnedCounters.ContainsKey($counterPath)) {
            throw 'Telemetry.ini contains an unrecognized or unpinned PerfMon counter path.'
        }
        if (-not $iniCounters.Contains($counterPath)) {
            $iniCounters.Add($counterPath)
        }
    }
    if ($iniCounters.Count -eq 0) {
        throw 'Telemetry.ini must declare at least one pinned PerfMon counter.'
    }

    $rows = @(Import-Csv -LiteralPath $EucScoreCsvPath)
    if ($rows.Count -eq 0) {
        throw 'Telemetry CSV contains no data rows.'
    }

    $skuSpec = $script:AllowedVmSkus[$VmSku]
    $metrics = [ordered]@{}
    foreach ($counterPath in $iniCounters) {
        $metricKey = $pinnedCounters[$counterPath]
        $samples = [System.Collections.Generic.List[double]]::new()
        foreach ($row in $rows) {
            $prop = $row.PSObject.Properties[$counterPath]
            if ($null -eq $prop -or [string]::IsNullOrWhiteSpace([string]$prop.Value)) {
                continue
            }
            $num = 0.0
            if (-not [double]::TryParse([string]$prop.Value, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$num)) {
                throw 'Telemetry CSV contains a non-numeric counter sample.'
            }
            if ($metricKey -eq 'pqlPerCore') {
                $num = $num / [double]$skuSpec.vcpu
            }
            $samples.Add($num)
        }
        if ($samples.Count -eq 0) {
            throw 'Telemetry CSV is missing samples for a counter declared in Telemetry.ini.'
        }
        $digits = if ($metricKey -eq 'pqlPerCore') { 2 } else { 1 }
        $metrics[$metricKey] = New-AvdDistribution -Samples $samples.ToArray() -Digits $digits
    }

    $personaToClass = @{
        'light'            = 'light'
        'medium'           = 'medium'
        'heavy'            = 'heavy'
        'power'            = 'power'
        'knowledge-worker' = 'medium'
        'task-worker'      = 'light'
    }
    $workloadClass = $personaToClass[$Persona]
    $roundedWindow = [Math]::Max(1, [int][Math]::Round($WindowHours))
    $exportHash = (Get-FileHash -LiteralPath $EucScoreCsvPath -Algorithm SHA256).Hash.ToLowerInvariant()

    $pinsPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'PINS.json'
    $assessCommit = 'f8bb90a7852847f1366da1997096773056efa541'
    $predicatesSha = '93473a90380531bb5762beb4d05ab4db8178bbe08853388d869193e2845a5475'
    if (Test-Path -LiteralPath $pinsPath -PathType Leaf) {
        $pins = Get-Content -LiteralPath $pinsPath -Raw | ConvertFrom-Json -AsHashtable
        if ($pins['commit'] -match '^[0-9a-f]{40}$') {
            $assessCommit = $pins['commit']
        }
        if ($pins['predicatesSha256'] -match '^[0-9a-f]{64}$') {
            $predicatesSha = $pins['predicatesSha256']
        }
    }
    $benchmarkCommit = '0000000000000000000000000000000000000000'
    try {
        $gitSha = (& git -C (Split-Path -Parent $PSScriptRoot) rev-parse HEAD 2>$null | Out-String).Trim()
        if ($gitSha -match '^[0-9a-f]{40}$') { $benchmarkCommit = $gitSha }
    } catch { }

    $dateStr = (Get-Date).ToString('yyyy-MM-dd')
    $dateCompact = $dateStr.Replace('-', '')
    $skuSlug = ($VmSku.ToLowerInvariant() -replace '[^a-z0-9]+', '')

    $gate = 'warn'
    if ($metrics.Contains('inputDelayMs') -and $roundedWindow -ge 1) {
        $gate = if ([double]$metrics['inputDelayMs']['p95'] -le 100) { 'pass' } else { 'fail' }
    }

    $result = [ordered]@{
        schema      = 'avd-benchmark-result/v2'
        id          = "bm-$dateCompact-multisession-density-$skuSlug-eucscore"
        date        = $dateStr
        source      = $Source
        tier        = 'synthetic'
        extensions  = [ordered]@{
            generator = [ordered]@{
                kind                = 'euc-score-byo'
                version             = $GeneratorVersion
                persona             = $Persona
                licenseSelfDeclared = $LicenseSelfDeclared
                exportSha256        = $exportHash
            }
        }
        profile     = [ordered]@{
            id               = 'multisession-density'
            version          = '1.0.0'
            workloadClass    = $workloadClass
            assessCommit     = $assessCommit
            benchmarkCommit  = $benchmarkCommit
            predicatesSha256 = $predicatesSha
        }
        environment = [ordered]@{
            vmSku                   = $VmSku
            vcpu                    = [int]$skuSpec.vcpu
            memoryGiB               = [double]$skuSpec.memoryGiB
            osDiskType              = $OsDiskType
            ephemeralOsDisk         = ($OsDiskType -eq 'Ephemeral')
            encryptionAtHost        = $true
            trustedLaunch           = $true
            osImage                 = 'win11-24h2-avd-m365'
            wdotProfile             = 'avd-ops-reviewed-v1'
            defenderCacheMaintained = $true
            fslogixExclusions       = 'full'
            joinType                = 'entra-joined'
            intuneEnrolled          = $true
            profileStorageSku       = 'Premium_ZRS'
            profileAuth             = 'entra-kerberos'
            smbChannelEncryption    = 'AES-128-GCM+AES-256-GCM'
            networkEgress           = 'nat-gateway'
            sampleHostsBand         = $SampleHostsBand
            sampleSessionsBand      = $SampleSessionsBand
            windowHours             = $roundedWindow
        }
        metrics     = $metrics
        verdict     = [ordered]@{
            experienceGate = $gate
            claims         = @(
                [ordered]@{
                    claim       = 'ref:session-host-sizing#multisession-users-per-vcpu'
                    observation = 'obs:users-per-vcpu-adopted'
                    verdict     = 'extends'
                }
            )
        }
    }
    if ($Source -eq 'estate') {
        $result['consent'] = $true
    } elseif (@('sandbox', 'lab') -contains $Source) {
        $result['experiment'] = [ordered]@{
            maturity             = 'pilot'
            batchId              = "lab-$dateCompact-eucscore"
            runRecordRef         = "avd-benchmark@$benchmarkCommit#eucscore-$dateCompact"
            rawArtifactSha256    = $exportHash
            lifecycleAttestation = [ordered]@{
                tornDownClean      = $false
                residualMetersZero = $false
                goBatchApproved    = $false
                tPlus3Reconciled   = $false
            }
        }
    }

    $validation = Test-AvdBenchmarkResult -InputObject $result
    if (-not $validation.IsValid) {
        throw "Generated C25 benchmark result failed validation: $($validation.Errors -join '; ')"
    }
    return $result
}

Export-ModuleMember -Function @(
    'Get-AvdPercentile',
    'ConvertTo-AvdSampleBand',
    'Test-AvdSandboxApproval',
    'Test-AvdDiskSpdBinary',
    'Test-AvdBenchmarkResult',
    'Invoke-AvdBenchmarkProfile',
    'ConvertFrom-EucScore',
    'ConvertFrom-DiskSpdXml',
    'ConvertFrom-AvdRpaStepsJsonl',
    'Get-AvdLogAnalyticsKql',
    'ConvertFrom-AvdLogAnalyticsRows',
    'Invoke-AvdLogAnalyticsBenchmark',
    'ConvertFrom-LinuxBrokerTelemetry',
    'Import-AvdMeasuredData'
)
