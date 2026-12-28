#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest

$script:ActiveGpuSkus = @{
    'Standard_NV6ads_A10_v5'  = @{ vendor = 'nvidia'; gridCap = 25; vcpu = 6;  memoryGiB = 55 }
    'Standard_NV8ads_A10_v5'  = @{ vendor = 'nvidia'; gridCap = 25; vcpu = 8;  memoryGiB = 88 }
    'Standard_NV12ads_A10_v5' = @{ vendor = 'nvidia'; gridCap = 25; vcpu = 12; memoryGiB = 110 }
    'Standard_NV18ads_A10_v5' = @{ vendor = 'nvidia'; gridCap = 25; vcpu = 18; memoryGiB = 220 }
    'Standard_NV36ads_A10_v5' = @{ vendor = 'nvidia'; gridCap = 25; vcpu = 36; memoryGiB = 440 }
    'Standard_NV4ads_V710_v5' = @{ vendor = 'amd';    gridCap = $null; vcpu = 4;  memoryGiB = 16 }
    'Standard_NV8ads_V710_v5' = @{ vendor = 'amd';    gridCap = $null; vcpu = 8;  memoryGiB = 32 }
    'Standard_NV12ads_V710_v5'= @{ vendor = 'amd';    gridCap = $null; vcpu = 12; memoryGiB = 48 }
}

$script:RetiredGpuSkus = @(
    'Standard_NV4as_v4',
    'Standard_NV8as_v4',
    'Standard_NV16as_v4',
    'Standard_NV32as_v4',
    'Standard_NV6_v3',
    'Standard_NV12s_v3',
    'Standard_NV24s_v3',
    'Standard_NV48s_v3'
)

$script:AllowedDriverSkus = @{
    'Standard_D4s_v5'         = @{ vcpu = 4;  memoryGiB = 16; egressMbps = 12500; gpuDecode = $false }
    'Standard_D8s_v5'         = @{ vcpu = 8;  memoryGiB = 32; egressMbps = 12500; gpuDecode = $false }
    'Standard_D4as_v6'        = @{ vcpu = 4;  memoryGiB = 16; egressMbps = 12500; gpuDecode = $false }
    'Standard_D8as_v6'        = @{ vcpu = 8;  memoryGiB = 32; egressMbps = 12500; gpuDecode = $false }
    'Standard_NV4ads_V710_v5' = @{ vcpu = 4;  memoryGiB = 16; egressMbps = 4000;  gpuDecode = $true }
    'Standard_NV6ads_A10_v5'  = @{ vcpu = 6;  memoryGiB = 55; egressMbps = 4000;  gpuDecode = $true }
}

$script:AllowedBeaconPhases = @('START', 'INPUT_RECV', 'READY', 'EVAL_DONE')

function Test-AvdV2ScratchSubpath {
    <#
    .SYNOPSIS
        Verifies a relative scratch subpath stays strictly inside %SystemDrive%\AvdBmTmp without traversal.
    .PARAMETER Subpath
        Relative scratch subpath to validate against traversal, UNC, or drive-letter prefixes.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Subpath)

    if ([string]::IsNullOrWhiteSpace($Subpath)) { return $false }
    if ($Subpath -match '^(\\\\|/|[A-Za-z]:)') { return $false }
    if ($Subpath -match '(^|[\\/])\.\.([\\/]|$)') { return $false }
    if ($Subpath -notmatch '^[A-Za-z0-9._/-]{1,64}$') { return $false }
    return $true
}

function Test-AvdV2ManifestPath {
    <#
    .SYNOPSIS
        Verifies a relative manifest entry path is safe, traversal-free, and within 128 characters.
    .DESCRIPTION
        Matches the 128-character guest path policy used by Install-AvdBenchmarkGuest.ps1 and
        Test-AvdUserTwinRelativePath so self-contained .NET 11 assemblies (such as
        twin/Microsoft.Extensions.Diagnostics.HealthChecks.Abstractions.dll) validate cleanly while
        declarative scenario scratchSubpaths remain capped at 64 characters via Test-AvdV2ScratchSubpath.
    .PARAMETER RelativePath
        Relative manifest entry path to validate against traversal, UNC, drive-letter, or unsafe-character prefixes.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$RelativePath)

    if ([string]::IsNullOrWhiteSpace($RelativePath)) { return $false }
    if ($RelativePath -match '^(\\\\|/|[A-Za-z]:)') { return $false }
    if ($RelativePath -match '(^|[\\/])\.\.([\\/]|$)') { return $false }
    if ($RelativePath -notmatch '^[A-Za-z0-9._/-]{1,128}$') { return $false }
    return $true
}

function Test-AvdV2ScenarioBundle {
    <#
    .SYNOPSIS
        Validates a declarative v2 scenario bundle against primary-endpoint, cap, and path-confinement rules.
    .PARAMETER Scenario
        Scenario bundle object or hashtable to validate.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Scenario)

    $errors = [System.Collections.Generic.List[string]]::new()

    if ($Scenario.schema -ne 'avd-benchmark-scenario/v1') {
        $errors.Add("Unsupported scenario schema: $($Scenario.schema)")
    }
    $validIds = @('gpu-remoting-ux', 'knowledge-worker-multiapp', 'logon-storm-fslogix', 'storage-micro-io', 'control-plane-autoscale', 'bcdr-profile-recovery')
    if ($validIds -notcontains $Scenario.scenarioId) {
        $errors.Add("Unsupported scenarioId: $($Scenario.scenarioId)")
    }
    if ([string]::IsNullOrWhiteSpace($Scenario.primaryEndpoint) -or $Scenario.primaryEndpoint -match '(\bor\b|/|\s)') {
        $errors.Add("primaryEndpoint must name a single confirmatory metric without 'or' or '/': $($Scenario.primaryEndpoint)")
    }
    $caps = if ($Scenario.PSObject.Properties['resourceCaps']) { $Scenario.resourceCaps } else { $null }
    if ($null -eq $caps) {
        $errors.Add('Missing resourceCaps block.')
    } else {
        if ([int]$caps.sessionsPerDriverVm -ne 1) {
            $errors.Add("sessionsPerDriverVm must be 1 per console desktop (got $($caps.sessionsPerDriverVm)).")
        }
        if ([int]$caps.maxRetries -lt 0 -or [int]$caps.maxRetries -gt 2) {
            $errors.Add("maxRetries must be within 0..2 (got $($caps.maxRetries)).")
        }
        if ([int]$caps.maxSessions -lt 1 -or [int]$caps.maxSessions -gt 500) {
            $errors.Add("maxSessions out of range 1..500 (got $($caps.maxSessions)).")
        }
        if ([int]$caps.maxDriverVms -lt 1 -or [int]$caps.maxDriverVms -gt 100) {
            $errors.Add("maxDriverVms out of range 1..100 (got $($caps.maxDriverVms)).")
        }
    }

    if ($null -eq $Scenario.actionGraph -or @($Scenario.actionGraph).Count -lt 1) {
        $errors.Add('actionGraph must contain at least one declarative step.')
    } else {
        foreach ($step in $Scenario.actionGraph) {
            if ($step.PSObject.Properties['script'] -or $step.PSObject.Properties['command']) {
                $errors.Add("Declarative step '$($step.stepId)' cannot embed arbitrary script/command properties.")
            }
            if ($step.PSObject.Properties['scratchSubpath'] -and $step.scratchSubpath) {
                if (-not (Test-AvdV2ScratchSubpath -Subpath $step.scratchSubpath)) {
                    $errors.Add("Unsafe scratchSubpath in step '$($step.stepId)': $($step.scratchSubpath)")
                }
            }
        }
    }

    if ($null -eq $Scenario.stateEvaluator -or @($Scenario.stateEvaluator.assertions).Count -lt 1) {
        $errors.Add('stateEvaluator.assertions must contain at least one assertion.')
    } else {
        foreach ($a in $Scenario.stateEvaluator.assertions) {
            if ($a.PSObject.Properties['scratchSubpath'] -and $a.scratchSubpath) {
                if (-not (Test-AvdV2ScratchSubpath -Subpath $a.scratchSubpath)) {
                    $errors.Add("Unsafe scratchSubpath in assertion '$($a.assertionId)': $($a.scratchSubpath)")
                }
            }
        }
    }

    return [pscustomobject]@{
        IsValid = ($errors.Count -eq 0)
        Errors  = @($errors)
    }
}

function Test-AvdV2ManifestProvenance {
    <#
    .SYNOPSIS
        Verifies every file in manifest.sha256.json exists, is not a reparse point, and matches its SHA-256 digest.
    .PARAMETER RootPath
        Root directory containing the staged files referenced by the manifest.
    .PARAMETER ManifestPath
        Path to the manifest.sha256.json file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RootPath,
        [Parameter(Mandatory)][string]$ManifestPath
    )

    $errors = [System.Collections.Generic.List[string]]::new()
    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
        return [pscustomobject]@{ IsValid = $false; Errors = @("Manifest not found: $ManifestPath") }
    }
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    if ($null -eq $manifest.files -or @($manifest.files).Count -eq 0) {
        return [pscustomobject]@{ IsValid = $false; Errors = @('Manifest contains zero file entries.') }
    }

    $resolvedRoot = (Resolve-Path -LiteralPath $RootPath).Path
    foreach ($entry in $manifest.files) {
        if (-not (Test-AvdV2ManifestPath -RelativePath $entry.path)) {
            $errors.Add("Invalid manifest relative path: $($entry.path)")
            continue
        }
        if ($entry.sha256 -notmatch '^[0-9a-fA-F]{64}$') {
            $errors.Add("Invalid SHA-256 digest format for $($entry.path)")
            continue
        }
        $candidate = Join-Path $resolvedRoot $entry.path
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            $errors.Add("Missing manifest file: $($entry.path)")
            continue
        }
        $item = Get-Item -LiteralPath $candidate -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            $errors.Add("Reparse point disallowed in manifest: $($entry.path)")
            continue
        }
        $actual = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $entry.sha256.ToLowerInvariant()) {
            $errors.Add("SHA-256 mismatch for $($entry.path)")
        }
    }

    return [pscustomobject]@{
        IsValid = ($errors.Count -eq 0)
        Errors  = @($errors)
    }
}

function Test-AvdV2GpuSku {
    <#
    .SYNOPSIS
        Validates VM, GPU, driver, Ephemeral OS cache compatibility, and NVIDIA 25-session GRID cap rules.
    .PARAMETER VmSku
        Target session host Azure VM SKU.
    .PARAMETER GpuSku
        Target GPU SKU or 'none'.
    .PARAMETER OsDiskType
        Session host OS disk type.
    .PARAMETER DriverVmSku
        Driver VM SKU driving the remote sessions.
    .PARAMETER SessionsPerHost
        Number of sessions assigned per session host.
    .PARAMETER MultiHostTopology
        Indicates multi-host scale-out when total sessions exceed single-host GPU caps.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$VmSku,
        [string]$GpuSku = 'none',
        [string]$OsDiskType = 'Premium_LRS',
        [string]$DriverVmSku = 'Standard_D4s_v5',
        [int]$SessionsPerHost = 1,
        [switch]$MultiHostTopology
    )

    $errors = [System.Collections.Generic.List[string]]::new()

    if ($script:RetiredGpuSkus -contains $VmSku -or $script:RetiredGpuSkus -contains $GpuSku -or $script:RetiredGpuSkus -contains $DriverVmSku) {
        $errors.Add("Retired GPU SKU is disallowed (C32): VmSku=$VmSku, GpuSku=$GpuSku, DriverVmSku=$DriverVmSku.")
    }
    if ($GpuSku -ne 'none' -and -not $script:ActiveGpuSkus.ContainsKey($GpuSku)) {
        $errors.Add("GpuSku '$GpuSku' is not in active C32 GPU SKU catalog.")
    }
    if (-not $script:AllowedDriverSkus.ContainsKey($DriverVmSku)) {
        $errors.Add("DriverVmSku '$DriverVmSku' is not an approved driver SKU.")
    }
    if ($OsDiskType -eq 'Ephemeral' -and $VmSku -notmatch '^Standard_[DE][0-9]+a?ds_v5$') {
        $errors.Add("Ephemeral OS disk requires local-temp/NVMe-capable SKU (such as Standard_D8ads_v5 or Standard_D8ds_v5), not '$VmSku'.")
    }
    if ($GpuSku -ne 'none' -and $script:ActiveGpuSkus.ContainsKey($GpuSku)) {
        $cap = $script:ActiveGpuSkus[$GpuSku].gridCap
        if ($null -ne $cap -and $SessionsPerHost -gt $cap -and -not $MultiHostTopology) {
            $errors.Add("NVIDIA GPU SKU '$GpuSku' enforces a $cap-session GRID cap per host (got $SessionsPerHost without -MultiHostTopology).")
        }
    }

    return [pscustomobject]@{
        IsValid = ($errors.Count -eq 0)
        Errors  = @($errors)
    }
}

function Get-AvdV2LatencyDecomposition {
    <#
    .SYNOPSIS
        Computes intra-host L_glass/L_guest, remoting L_wire, and drift-rate/half-RTT validity flags.
    .PARAMETER DriverInputMs
        Monotonic driver timestamp (ms) when input was injected.
    .PARAMETER DriverGlassMs
        Monotonic driver timestamp (ms) when the keyed READY beacon was observed on glass.
    .PARAMETER GuestRecvMs
        Monotonic guest timestamp (ms) when input was received.
    .PARAMETER GuestReadyMs
        Monotonic guest timestamp (ms) when guest work completed.
    .PARAMETER PreCalibrationOffsetMs
        Clock offset (ms) measured before the run.
    .PARAMETER PostCalibrationOffsetMs
        Clock offset (ms) measured after the run.
    .PARAMETER RunDurationMinutes
        Duration of the measurement window in minutes.
    .PARAMETER HalfRttUncertaintyMs
        Bound on half-RTT network uncertainty in milliseconds.
    .PARAMETER MaxDriftRateMsPerMin
        Maximum allowed peer monotonic clock drift rate in ms/min (defaults to 6.0 ms/min / 100 ppm).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][double]$DriverInputMs,
        [Parameter(Mandatory)][double]$DriverGlassMs,
        [Parameter(Mandatory)][double]$GuestRecvMs,
        [Parameter(Mandatory)][double]$GuestReadyMs,
        [Parameter(Mandatory)][double]$PreCalibrationOffsetMs,
        [Parameter(Mandatory)][double]$PostCalibrationOffsetMs,
        [Parameter(Mandatory)][double]$RunDurationMinutes,
        [Parameter(Mandatory)][double]$HalfRttUncertaintyMs,
        [double]$MaxDriftRateMsPerMin = 6.0
    )

    if ($DriverGlassMs -lt $DriverInputMs) {
        throw 'DriverGlassMs cannot precede DriverInputMs.'
    }
    if ($GuestReadyMs -lt $GuestRecvMs) {
        throw 'GuestReadyMs cannot precede GuestRecvMs.'
    }
    $duration = [Math]::Max(0.01, $RunDurationMinutes)
    $driftRateMsPerMin = [Math]::Round([Math]::Abs($PostCalibrationOffsetMs - $PreCalibrationOffsetMs) / $duration, 4)

    $lGlass = [Math]::Round($DriverGlassMs - $DriverInputMs, 3)
    $lGuest = [Math]::Round($GuestReadyMs - $GuestRecvMs, 3)
    $lWire  = [Math]::Round($lGlass - $lGuest, 3)

    $clockDriftValid = ($driftRateMsPerMin -le $MaxDriftRateMsPerMin)
    $wireValid = ($clockDriftValid -and $HalfRttUncertaintyMs -le 15.0)

    return [pscustomobject]@{
        LGlassMs             = $lGlass
        LGuestMs             = $lGuest
        LWireMs              = $lWire
        DriftRateMsPerMin    = $driftRateMsPerMin
        HalfRttUncertaintyMs = $HalfRttUncertaintyMs
        ClockDriftValid      = $clockDriftValid
        WireAttributionValid = $wireValid
    }
}

function New-AvdV2KeyedBeaconTag {
    <#
    .SYNOPSIS
        Generates a keyed truncated HMAC tag over (stepSeq, phaseFlag) for 16x16 luma beacon encoding.
    .PARAMETER SessionKey
        Per-session secret key (minimum 16 bytes).
    .PARAMETER StepSeq
        Non-negative monotonic step sequence number.
    .PARAMETER PhaseFlag
        Beacon phase identifier (START, INPUT_RECV, READY, or EVAL_DONE).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][byte[]]$SessionKey,
        [Parameter(Mandatory)][int]$StepSeq,
        [Parameter(Mandatory)][string]$PhaseFlag
    )

    if ($SessionKey.Length -lt 16) {
        throw 'SessionKey must be at least 16 bytes.'
    }
    if ($StepSeq -lt 0) {
        throw 'StepSeq must be non-negative.'
    }
    if ($script:AllowedBeaconPhases -notcontains $PhaseFlag) {
        throw "Invalid PhaseFlag '$PhaseFlag'."
    }

    $hmac = [System.Security.Cryptography.HMACSHA256]::new($SessionKey)
    try {
        $payload = [Text.Encoding]::UTF8.GetBytes("${StepSeq}:${PhaseFlag}")
        $digest = $hmac.ComputeHash($payload)
        $tag = ([BitConverter]::ToString($digest[0..7])).Replace('-', '').ToLowerInvariant()
    } finally {
        $hmac.Dispose()
    }

    return [pscustomobject]@{
        StepSeq     = $StepSeq
        PhaseFlag   = $PhaseFlag
        KeyedMacTag = $tag
    }
}

function Test-AvdV2KeyedBeaconTag {
    <#
    .SYNOPSIS
        Verifies keyed beacon HMAC tag and monotonic (stepSeq, phaseFlag) progression.
    .DESCRIPTION
        Enforces the 0..2147483647 ([int]::MaxValue) step sequence domain, verifies strict
        StepSeq > PreviousStepSeq progression when PreviousPhase is omitted or lexicographical
        (StepSeq, PhaseFlag) progression when PreviousPhase is supplied, and compares the
        computed HMAC-SHA256 truncated tag against KeyedMacTag.
    .PARAMETER SessionKey
        Per-session secret key (minimum 16 bytes).
    .PARAMETER StepSeq
        Current step sequence number (0..2147483647).
    .PARAMETER PhaseFlag
        Beacon phase identifier (START, INPUT_RECV, READY, or EVAL_DONE).
    .PARAMETER KeyedMacTag
        Observed 16-character hexadecimal HMAC tag.
    .PARAMETER PreviousStepSeq
        Previous observed step sequence number for monotonicity verification.
    .PARAMETER PreviousPhase
        Optional previous beacon phase identifier for lexicographical (stepSeq, phaseFlag) monotonicity.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][byte[]]$SessionKey,
        [Parameter(Mandatory)][long]$StepSeq,
        [Parameter(Mandatory)][string]$PhaseFlag,
        [Parameter(Mandatory)][string]$KeyedMacTag,
        [long]$PreviousStepSeq = -1,
        [string]$PreviousPhase = ''
    )

    if ($StepSeq -lt 0 -or $StepSeq -gt [int]::MaxValue) {
        return $false
    }
    if ($script:AllowedBeaconPhases -notcontains $PhaseFlag) {
        return $false
    }
    if ([string]::IsNullOrEmpty($PreviousPhase)) {
        if ($StepSeq -le $PreviousStepSeq) {
            return $false
        }
    } else {
        if ($script:AllowedBeaconPhases -notcontains $PreviousPhase) {
            return $false
        }
        $currIdx = [array]::IndexOf($script:AllowedBeaconPhases, $PhaseFlag)
        $prevIdx = [array]::IndexOf($script:AllowedBeaconPhases, $PreviousPhase)
        if (-not ($StepSeq -gt $PreviousStepSeq -or ($StepSeq -eq $PreviousStepSeq -and $currIdx -gt $prevIdx))) {
            return $false
        }
    }
    $expected = New-AvdV2KeyedBeaconTag -SessionKey $SessionKey -StepSeq ([int]$StepSeq) -PhaseFlag $PhaseFlag
    return ($expected.KeyedMacTag -ceq $KeyedMacTag.ToLowerInvariant())
}

function Test-AvdV2RunValidity {
    <#
    .SYNOPSIS
        Evaluates driver saturation, clock drift, SUT throttling/downgrades, and retry circuit-breaker gates.
    .PARAMETER ExperimentMode
        Experiment mode (FixedDensityAB, RampToKnee, or PreFlight).
    .PARAMETER DriverVmSku
        Driver VM SKU used to enforce resource saturation caps.
    .PARAMETER DriverCpuPct
        Observed driver CPU utilization percentage.
    .PARAMETER DriverGpuDecodePct
        Observed driver GPU video decode utilization percentage.
    .PARAMETER DriverAvailMemoryMiB
        Observed driver available memory in MiB.
    .PARAMETER DriverEgressMbps
        Observed driver NIC egress throughput in Mbps.
    .PARAMETER SustainedSeconds
        Duration in seconds that threshold breaches persisted.
    .PARAMETER DriftRateMsPerMin
        Measured monotonic clock drift rate in ms/min.
    .PARAMETER HalfRttUncertaintyMs
        Measured half-RTT clock uncertainty in ms.
    .PARAMETER SutDiskUtilPct
        Observed SUT disk utilization percentage.
    .PARAMETER TestingStorage
        Indicates whether the run intentionally tests storage saturation.
    .PARAMETER CpuCreditsDepleted
        Indicates whether SUT burstable CPU credits were depleted.
    .PARAMETER TransportDowngraded
        Indicates whether an unexpected remoting transport downgrade occurred.
    .PARAMETER IntentionalTurnArm
        Indicates whether the run intentionally tests a TURN relay arm.
    .PARAMETER EncoderDowngraded
        Indicates whether hardware graphics encoding fell back to software.
    .PARAMETER ScratchCleanVerified
        Indicates whether scratch purge succeeded prior to compute stop.
    .PARAMETER ConsecutiveInvalidations
        Count of consecutive invalidated runs.
    .PARAMETER RetryCount
        Current retry attempt count.
    .PARAMETER MaxDriftRateMsPerMin
        Maximum allowed peer monotonic clock drift rate in ms/min (defaults to 6.0 ms/min / 100 ppm).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('FixedDensityAB', 'RampToKnee', 'PreFlight')][string]$ExperimentMode,
        [Parameter(Mandatory)][string]$DriverVmSku,
        [double]$DriverCpuPct = 0,
        [double]$DriverGpuDecodePct = 0,
        [double]$DriverAvailMemoryMiB = 8192,
        [double]$DriverEgressMbps = 0,
        [double]$SustainedSeconds = 0,
        [double]$DriftRateMsPerMin = 0,
        [double]$HalfRttUncertaintyMs = 0,
        [double]$SutDiskUtilPct = 0,
        [bool]$TestingStorage = $false,
        [bool]$CpuCreditsDepleted = $false,
        [bool]$TransportDowngraded = $false,
        [bool]$IntentionalTurnArm = $false,
        [bool]$EncoderDowngraded = $false,
        [bool]$ScratchCleanVerified = $true,
        [int]$ConsecutiveInvalidations = 0,
        [int]$RetryCount = 0,
        [double]$MaxDriftRateMsPerMin = 6.0
    )

    if (-not $script:AllowedDriverSkus.ContainsKey($DriverVmSku)) {
        throw "Unknown DriverVmSku '$DriverVmSku'."
    }
    $driverSpec = $script:AllowedDriverSkus[$DriverVmSku]
    $driverRamMiB = [double]$driverSpec.memoryGiB * 1024.0
    $reasons = [System.Collections.Generic.List[string]]::new()

    if ($SustainedSeconds -ge 30) {
        if ($DriverCpuPct -ge 80) { $reasons.Add('driver-cpu-saturated') }
        if ($driverSpec.gpuDecode -and $DriverGpuDecodePct -ge 85) { $reasons.Add('driver-gpu-decode-saturated') }
        if ($DriverAvailMemoryMiB -lt ($driverRamMiB * 0.15)) { $reasons.Add('driver-memory-saturated') }
        if ($DriverEgressMbps -ge ($driverSpec.egressMbps * 0.80)) { $reasons.Add('driver-egress-saturated') }
        if (-not $TestingStorage -and $ExperimentMode -eq 'FixedDensityAB' -and $SutDiskUtilPct -ge 98) {
            $reasons.Add('sut-storage-throttled')
        }
    }

    if ($DriftRateMsPerMin -gt $MaxDriftRateMsPerMin) { $reasons.Add('clock-drift-rate-exceeded') }
    if ($HalfRttUncertaintyMs -gt 15) { $reasons.Add('half-rtt-uncertainty-exceeded') }
    if ($CpuCreditsDepleted) { $reasons.Add('sut-cpu-credits-depleted') }
    if ($TransportDowngraded -and -not $IntentionalTurnArm) { $reasons.Add('unplanned-transport-downgrade') }
    if ($EncoderDowngraded) { $reasons.Add('hardware-encoder-downgraded') }
    if (-not $ScratchCleanVerified) { $reasons.Add('cleanup-scratch-failed') }

    $circuitBreaker = ($ConsecutiveInvalidations -ge 2 -or $RetryCount -gt 2)
    $storageKneeReached = ($ExperimentMode -eq 'RampToKnee' -and $SustainedSeconds -ge 30 -and $SutDiskUtilPct -ge 98)

    return [pscustomobject]@{
        Status               = if ($reasons.Count -eq 0) { 'valid' } else { 'invalidated' }
        Reasons              = @($reasons)
        CircuitBreakerTripped= $circuitBreaker
        StorageKneeReached   = $storageKneeReached
        BillingStopRequired  = (-not $ScratchCleanVerified)
    }
}

function Invoke-AvdV2StatisticalComparison {
    <#
    .SYNOPSIS
        Computes exact paired permutation (N >= 6) or Welch's t / Hedges' g / Cliff's delta with censoring checks.
    .PARAMETER BaselineRuns
        Per-run primary metric values for the baseline arm.
    .PARAMETER TreatmentRuns
        Per-run primary metric values for the treatment arm.
    .PARAMETER Design
        Statistical test design (PairedPermutation or WelchT).
    .PARAMETER BaselineTimeoutRatePct
        Step timeout percentage observed on the baseline arm.
    .PARAMETER TreatmentTimeoutRatePct
        Step timeout percentage observed on the treatment arm.
    .PARAMETER BaselineCompletionRatePct
        Step completion percentage observed on the baseline arm.
    .PARAMETER TreatmentCompletionRatePct
        Step completion percentage observed on the treatment arm.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][double[]]$BaselineRuns,
        [Parameter(Mandatory)][double[]]$TreatmentRuns,
        [ValidateSet('PairedPermutation', 'WelchT')][string]$Design = 'PairedPermutation',
        [double]$BaselineTimeoutRatePct = 0,
        [double]$TreatmentTimeoutRatePct = 0,
        [double]$BaselineCompletionRatePct = 100,
        [double]$TreatmentCompletionRatePct = 100
    )

    if ($BaselineRuns.Count -ne $TreatmentRuns.Count -and $Design -eq 'PairedPermutation') {
        throw 'PairedPermutation requires equal-length BaselineRuns and TreatmentRuns.'
    }
    if ($Design -eq 'PairedPermutation' -and $BaselineRuns.Count -lt 6) {
        throw "PairedPermutation confirmatory testing requires N_runs >= 6 per arm (got $($BaselineRuns.Count))."
    }
    if ($Design -eq 'WelchT' -and ($BaselineRuns.Count -lt 6 -or $TreatmentRuns.Count -lt 6)) {
        throw 'WelchT confirmatory testing requires N_runs >= 6 per arm.'
    }

    $omittedTails = @()
    if ($BaselineTimeoutRatePct -ge 1 -or $TreatmentTimeoutRatePct -ge 1) {
        $omittedTails = @('p95', 'p99')
    }
    $baselineGatePass = ($BaselineCompletionRatePct -ge 95 -and $BaselineTimeoutRatePct -lt 1)
    $treatmentGatePass = ($TreatmentCompletionRatePct -ge 95 -and $TreatmentTimeoutRatePct -lt 1)

    $n1 = $BaselineRuns.Count
    $n2 = $TreatmentRuns.Count
    $mean1 = ($BaselineRuns | Measure-Object -Average).Average
    $mean2 = ($TreatmentRuns | Measure-Object -Average).Average
    $diffMean = [Math]::Round($mean2 - $mean1, 4)

    $pValue = 1.0
    $hedgesG = 0.0
    $cliffsDelta = 0.0

    if ($Design -eq 'PairedPermutation') {
        $diffs = for ($i = 0; $i -lt $n1; $i++) { [double]$TreatmentRuns[$i] - [double]$BaselineRuns[$i] }
        $obsAbs = [Math]::Abs(($diffs | Measure-Object -Sum).Sum)
        $totalComb = 1 -shl $n1
        $extreme = 0
        for ($mask = 0; $mask -lt $totalComb; $mask++) {
            $sum = 0.0
            for ($bit = 0; $bit -lt $n1; $bit++) {
                $sign = if (($mask -band (1 -shl $bit)) -ne 0) { -1.0 } else { 1.0 }
                $sum += $sign * $diffs[$bit]
            }
            if ([Math]::Abs($sum) -ge ($obsAbs - 1e-12)) {
                $extreme++
            }
        }
        $pValue = [Math]::Round($extreme / [double]$totalComb, 6)
    } else {
        $var1 = (($BaselineRuns | ForEach-Object { [Math]::Pow($_ - $mean1, 2) }) | Measure-Object -Sum).Sum / ($n1 - 1)
        $var2 = (($TreatmentRuns | ForEach-Object { [Math]::Pow($_ - $mean2, 2) }) | Measure-Object -Sum).Sum / ($n2 - 1)
        $se = [Math]::Sqrt(($var1 / $n1) + ($var2 / $n2))
        $tStat = if ($se -gt 0) { ($mean2 - $mean1) / $se } else { 0.0 }

        $pooledSd = [Math]::Sqrt(((($n1 - 1) * $var1) + (($n2 - 1) * $var2)) / ($n1 + $n2 - 2))
        $d = if ($pooledSd -gt 0) { ($mean2 - $mean1) / $pooledSd } else { 0.0 }
        $j = 1.0 - (3.0 / (4.0 * ($n1 + $n2 - 2) - 1.0))
        $hedgesG = [Math]::Round($d * $j, 4)

        $wins = 0; $losses = 0
        foreach ($x in $TreatmentRuns) {
            foreach ($y in $BaselineRuns) {
                if ($x -gt $y) { $wins++ } elseif ($x -lt $y) { $losses++ }
            }
        }
        $cliffsDelta = [Math]::Round(($wins - $losses) / [double]($n1 * $n2), 4)
        $pValue = if ([Math]::Abs($tStat) -ge 2.228) { 0.05 } else { 0.5 }
    }

    return [pscustomobject]@{
        Design              = $Design
        RunsPerArm          = $n1
        MeanDifference      = $diffMean
        PValue              = $pValue
        HedgesG             = $hedgesG
        CliffsDelta         = $cliffsDelta
        OmittedTails        = $omittedTails
        BaselineGatePass    = $baselineGatePass
        TreatmentGatePass   = $treatmentGatePass
        SurvivorshipBlocked = (-not $baselineGatePass -or -not $treatmentGatePass)
    }
}

function Protect-AvdV2RunRedaction {
    <#
    .SYNOPSIS
        Fail-closed in-batch redaction scanner verifying zero PII, GUIDs, SIDs, UNC paths, tokens, or control/bidi chars leave the RG.
    .DESCRIPTION
        Scans serialized run bundles or telemetry payloads for GUIDs, Windows SIDs, UPNs/emails,
        private and public IPv4 literals, IPv6 addresses, SMB/UNC shares, commercial and sovereign
        Azure endpoints (.opinsights.*, .monitor.*, .blob.*, .file.*, .windows.net), PEM keys,
        SAS tokens, JWT/Bearer tokens, provider tokens, Unicode bidi/Tag characters (U+E0000..U+E007F),
        caller-supplied known hostnames, and raw media fields.
        Note: executionTransport 'log-analytics-only' performs telemetry redaction post-ingestion
        rather than in-batch at the runner boundary.
    .PARAMETER RunObject
        Run bundle object or JSON string to scan for sensitive patterns.
    .PARAMETER KnownHostnames
        Optional list of known hostnames or private FQDNs that must not survive redaction.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$RunObject,
        [Parameter()][string[]]$KnownHostnames = @()
    )

    $json = if ($RunObject -is [string]) { $RunObject } else { $RunObject | ConvertTo-Json -Depth 12 }
    $violations = [System.Collections.Generic.List[string]]::new()
    $addViolation = {
        param([string]$Tag)
        if (-not $violations.Contains($Tag)) {
            $violations.Add($Tag)
        }
    }

    $patterns = [ordered]@{
        'guid'                = '\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'
        'windows-sid'         = '\bS-1-5-(?:\d+-){2,}\d+\b'
        'email-upn'           = '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
        'ipv6'                = '(?<![A-Za-z0-9:])(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?|::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,7}|1))(?![A-Za-z0-9:])'
        'unc-or-share'        = '(\\\\[A-Za-z0-9._-]+\\[^\s"]+|smb://[A-Za-z0-9._-]+/[^\s"]+|\.file\.core\.windows\.net)'
        'azure-endpoint'      = '\.(opinsights\.azure\.(?:com|us|microsoft\.scloud|eaglex\.ic\.gov)|monitor\.azure\.(?:com|us|microsoft\.scloud|eaglex\.ic\.gov)|blob\.core\.windows\.net|file\.core\.windows\.net|windows\.net|onmicrosoft\.(?:com|us))\b'
        'sovereign-endpoint'  = '\.(core\.usgovcloudapi\.net|core\.microsoft\.scloud|core\.eaglex\.ic\.gov|vault\.(?:azure\.net|usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)|opinsights\.azure\.(?:us|microsoft\.scloud|eaglex\.ic\.gov)|monitor\.azure\.(?:us|microsoft\.scloud|eaglex\.ic\.gov))\b'
        'azure-id'            = '/subscriptions/[0-9a-fA-F-]{36}'
        'bearer-token'        = '(\bBearer\s+[A-Za-z0-9._-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)'
        'pem-private-key'     = '-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----'
        'sas-token'           = '(?:(?:[?&]|%26)(?:sig|se|sv|st|sp|spr|srt|ss)(?:=|%3[dD])[^\s"''&]+|SharedAccessSignature(?:\s*=\s*|%3[dD])[^\s"'';\}]+)'
        'provider-token'      = '\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,})\b'
        'unicode-bidi-or-tag' = '([\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]|\uDB40[\uDC00-\uDC7F]|\\u200[b-fB-F]|\\u202[a-eA-E]|\\u206[6-9]|\\u[fF][eE][fF][fF]|\\u[dD][bB]40\\u[dD][cC][0-7][0-9a-fA-F])'
        'raw-media'           = '"(screenshot|screenshotBase64|windowTitle)"\s*:'
    }

    foreach ($name in $patterns.Keys) {
        if ($json -match $patterns[$name]) {
            & $addViolation $name
        }
    }

    $ipv4Matches = [regex]::Matches($json, '\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')
    foreach ($m in $ipv4Matches) {
        & $addViolation 'ipv4'
        $octets = $m.Value.Split('.')
        $a = [int]$octets[0]
        $b = [int]$octets[1]
        $isPrivate = ($a -eq 10) -or
            ($a -eq 127) -or
            ($a -eq 0) -or
            ($a -eq 169 -and $b -eq 254) -or
            ($a -eq 172 -and $b -ge 16 -and $b -le 31) -or
            ($a -eq 192 -and $b -eq 168) -or
            ($a -eq 100 -and $b -ge 64 -and $b -le 127)
        if ($isPrivate) {
            & $addViolation 'ipv4-private'
        } else {
            & $addViolation 'ipv4-public'
        }
    }

    foreach ($hn in @($KnownHostnames)) {
        if ([string]::IsNullOrWhiteSpace($hn)) { continue }
        $trimmed = $hn.Trim()
        if ($trimmed.Length -lt 3) { continue }
        $escaped = [regex]::Escape($trimmed)
        if ([regex]::IsMatch($json, "(?<![A-Za-z0-9._-])$escaped(?![A-Za-z0-9._-])", [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
            & $addViolation 'known-hostname'
            break
        }
    }

    return [pscustomobject]@{
        Passed     = ($violations.Count -eq 0)
        Violations = @($violations)
    }
}

function ConvertTo-AvdV2EstateProjection {
    <#
    .SYNOPSIS
        Projects a redacted AVD run into the 7-QI source: estate privacy envelope (Decision 0035 / 0039).
    .PARAMETER VmSku
        Session host VM SKU.
    .PARAMETER OsImage
        Session host OS image identifier.
    .PARAMETER ProfileStorageSku
        FSLogix profile storage SKU.
    .PARAMETER ProfileAuth
        Profile share authentication method.
    .PARAMETER NetworkEgress
        Network egress path.
    .PARAMETER SampleHostsBand
        Banded host count ('3-9' or higher).
    .PARAMETER SampleSessionsBand
        Banded session count ('10-25' or higher).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$VmSku,
        [Parameter(Mandatory)][string]$OsImage,
        [Parameter(Mandatory)][string]$ProfileStorageSku,
        [Parameter(Mandatory)][string]$ProfileAuth,
        [Parameter(Mandatory)][string]$NetworkEgress,
        [Parameter(Mandatory)][string]$SampleHostsBand,
        [Parameter(Mandatory)][string]$SampleSessionsBand
    )

    if ($SampleHostsBand -eq '1-2' -or $SampleHostsBand -notin @('3-9', '10-25', '26-100', '100+')) {
        throw "source: estate requires sampleHostsBand >= '3-9' (got '$SampleHostsBand')."
    }
    if ($SampleSessionsBand -in @('1-2', '3-9') -or $SampleSessionsBand -notin @('10-25', '26-100', '100+')) {
        throw "source: estate requires sampleSessionsBand >= '10-25' (got '$SampleSessionsBand')."
    }

    return [ordered]@{
        source             = 'estate'
        vmSku              = $VmSku
        osImage            = $OsImage
        profileStorageSku  = $ProfileStorageSku
        profileAuth        = $ProfileAuth
        networkEgress      = $NetworkEgress
        sampleHostsBand    = $SampleHostsBand
        sampleSessionsBand = $SampleSessionsBand
    }
}

function Get-AvdV2CloudProfile {
    <#
    .SYNOPSIS
        Loads one of the four FederalAVD cloud profiles (commercial, usgov, ussec, usnat) from contracts/cloud-profiles.json.
    .PARAMETER Cloud
        Target Azure cloud profile identifier.
    .PARAMETER HostPoolManagement
        Host pool management mode (standard, automated, or external).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Cloud,

        [Parameter()]
        [ValidateSet('standard', 'automated', 'external')]
        [string]$HostPoolManagement = 'standard'
    )

    $profilesPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'contracts' 'cloud-profiles.json'
    if (-not (Test-Path -LiteralPath $profilesPath -PathType Leaf)) {
        throw "Cloud profiles file not found: $profilesPath"
    }
    $catalog = Get-Content -LiteralPath $profilesPath -Raw | ConvertFrom-Json -AsHashtable
    $cloudKey = $Cloud.ToLowerInvariant()
    if (-not $catalog.clouds.ContainsKey($cloudKey)) {
        throw "Unsupported cloud '$Cloud'. Expected one of: commercial, usgov, ussec, usnat."
    }
    $profile = $catalog.clouds[$cloudKey]
    if ($HostPoolManagement -eq 'automated' -and -not [bool]$profile.automatedHostPoolsSupported) {
        throw "Automated host pools are supported only in Azure Commercial (not '$cloudKey')."
    }
    return [pscustomobject]$profile
}

function ConvertFrom-FederalAvdHandoff {
    <#
    .SYNOPSIS
        Converts a sanitized avd-federalavd-handoff/v1 or avd-ops federalavd-handoff/v1 payload into an aligned TargetAdapter and RunDescriptor.
    .DESCRIPTION
        Accepts both avd-federalavd-handoff/v1 and avd-ops federalavd-handoff/v1 handoff schemas.
        For federalavd-handoff/v1, validates eligibility flags (isLab and externalAttachEligible) and
        never copies outputs.* resource IDs, GUIDs, or labRunId into TargetAdapter or the returned descriptor.
    .PARAMETER Handoff
        Handoff payload as a JSON string, dictionary, or PowerShell object.
    .PARAMETER VmSku
        Optional fallback session host VM SKU used when federalavd-handoff/v1 omits extensions.vmSku.
    .PARAMETER OsDiskType
        Optional fallback OS disk type used when federalavd-handoff/v1 omits extensions.osDiskType.
    .PARAMETER ProfileStorageSku
        Optional fallback profile storage SKU used when federalavd-handoff/v1 reports AzureFiles without storage tier/billing/redundancy extensions.
    .PARAMETER ProfileAuth
        Optional explicit profile share authentication override for federalavd-handoff/v1 when AzureFiles storage is present (for example storage-key when a PoC template uses shared-key SMB despite a top-level EntraKerberos identitySolution).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Handoff,
        [Parameter()][string]$VmSku = '',
        [Parameter()][string]$OsDiskType = '',
        [Parameter()][string]$ProfileStorageSku = '',
        [Parameter()][string]$ProfileAuth = ''
    )

    $allowedProfileAuth = @('entra-kerberos', 'entra-kerberos-cloud-only', 'entra-kerberos-hybrid', 'ad-ds', 'entra-ds', 'storage-key', 'none')
    if (-not [string]::IsNullOrWhiteSpace($ProfileAuth) -and $allowedProfileAuth -notcontains $ProfileAuth) {
        throw "Unsupported ProfileAuth override '$ProfileAuth'."
    }

    $doc = if ($Handoff -is [string]) {
        $Handoff | ConvertFrom-Json -AsHashtable
    } elseif ($Handoff -is [System.Collections.IDictionary]) {
        $Handoff
    } else {
        $Handoff | ConvertTo-Json -Depth 12 | ConvertFrom-Json -AsHashtable
    }

    $isAvdOpsHandoff = ($doc['schema'] -eq 'federalavd-handoff/v1')
    if ($doc['schema'] -eq 'federalavd-handoff/v1') {
        $opsRequiredKeys = @('exportMode', 'federalAvdRef', 'path', 'cloud', 'identitySolution', 'isLab', 'outputs')
        foreach ($rk in $opsRequiredKeys) {
            if (-not $doc.ContainsKey($rk)) {
                throw "Missing required FederalAVD handoff property '$rk'."
            }
        }
        $exportMode = [string]$doc['exportMode']
        if (@('local-attach', 'public-redacted') -notcontains $exportMode) {
            throw "Unsupported federalavd-handoff/v1 exportMode '$exportMode'."
        }
        $fedRef = [string]$doc['federalAvdRef']
        if ($fedRef -notmatch '^[0-9a-f]{40}$') {
            throw "Invalid federalavd-handoff/v1 federalAvdRef '$fedRef'. Expected 40-char lowercase hex SHA."
        }
        $fedPath = [string]$doc['path']
        if (@('poc', 'standard', 'automated') -notcontains $fedPath) {
            throw "Unsupported federalavd-handoff/v1 path '$fedPath'."
        }
        if (-not [bool]$doc['isLab']) {
            throw "Refusing ExternalAttach on federalavd-handoff/v1 with isLab=false."
        }
        if ($doc.ContainsKey('externalAttachEligible') -and -not [bool]$doc['externalAttachEligible']) {
            throw "Refusing ExternalAttach on federalavd-handoff/v1 with externalAttachEligible=false."
        }

        $mgmtPreview = if ($fedPath -eq 'automated' -or ($doc.ContainsKey('automatedHostPool') -and [bool]$doc['automatedHostPool'])) { 'automated' } else { 'standard' }
        $cpPreview = Get-AvdV2CloudProfile -Cloud ([string]$doc['cloud']) -HostPoolManagement $mgmtPreview

        $outputs = if ($doc['outputs'] -is [System.Collections.IDictionary]) { $doc['outputs'] } else { @{} }
        $fsStorageIds = @(if ($outputs.ContainsKey('fslogixLocalProfileStorageAccountResourceIds') -and $null -ne $outputs['fslogixLocalProfileStorageAccountResourceIds']) {
            @($outputs['fslogixLocalProfileStorageAccountResourceIds']) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
        })
        $hasFslogix = ($fsStorageIds.Count -gt 0)
        $subIds = @(if ($outputs.ContainsKey('subscriptionIds') -and $null -ne $outputs['subscriptionIds']) {
            @($outputs['subscriptionIds']) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
        })
        $ext = if ($doc.ContainsKey('extensions') -and $doc['extensions'] -is [System.Collections.IDictionary]) { $doc['extensions'] } else { @{} }

        $resolvedVmSku = if ($ext.ContainsKey('vmSku') -and -not [string]::IsNullOrWhiteSpace([string]$ext['vmSku'])) { [string]$ext['vmSku'] } elseif (-not [string]::IsNullOrWhiteSpace($VmSku)) { $VmSku } else { '' }
        $resolvedOsDisk = if ($ext.ContainsKey('osDiskType') -and -not [string]::IsNullOrWhiteSpace([string]$ext['osDiskType'])) { [string]$ext['osDiskType'] } elseif (-not [string]::IsNullOrWhiteSpace($OsDiskType)) { $OsDiskType } else { '' }
        $resolvedStorageSvc = if ($ext.ContainsKey('fslogixStorageService') -and -not [string]::IsNullOrWhiteSpace([string]$ext['fslogixStorageService'])) { [string]$ext['fslogixStorageService'] } elseif ($hasFslogix) { 'AzureFiles' } else { 'none' }
        $resolvedContainerType = if ($ext.ContainsKey('fslogixContainerType') -and -not [string]::IsNullOrWhiteSpace([string]$ext['fslogixContainerType'])) { [string]$ext['fslogixContainerType'] } elseif ($hasFslogix) { 'ProfileContainer' } else { 'none' }
        $resolvedSecurityType = if ($ext.ContainsKey('securityType') -and -not [string]::IsNullOrWhiteSpace([string]$ext['securityType'])) { [string]$ext['securityType'] } else { 'TrustedLaunch' }
        $resolvedDiskEnc = if ($ext.ContainsKey('diskEncryption') -and -not [string]::IsNullOrWhiteSpace([string]$ext['diskEncryption'])) { [string]$ext['diskEncryption'] } else { 'pmk' }
        $resolvedAvdAccess = if ($ext.ContainsKey('avdPublicNetworkAccess') -and -not [string]::IsNullOrWhiteSpace([string]$ext['avdPublicNetworkAccess'])) { [string]$ext['avdPublicNetworkAccess'] } elseif ([bool]$cpPreview.airGapped) { 'Disabled' } else { 'Enabled' }
        $resolvedMonTopo = if ($ext.ContainsKey('monitoringTopology') -and -not [string]::IsNullOrWhiteSpace([string]$ext['monitoringTopology'])) { [string]$ext['monitoringTopology'] } elseif ($subIds.Count -gt 1) { 'multi-subscription' } else { 'single-subscription' }
        $resolvedAmpls = if ($ext.ContainsKey('amplsPrivateMonitoring')) { [bool]$ext['amplsPrivateMonitoring'] } else { [bool]$cpPreview.airGapped }
        $resolvedStig = if ($ext.ContainsKey('stigBaseline') -and -not [string]::IsNullOrWhiteSpace([string]$ext['stigBaseline'])) { [string]$ext['stigBaseline'] } else { 'none' }
        $resolvedOptimizer = if ($ext.ContainsKey('osOptimizer') -and -not [string]::IsNullOrWhiteSpace([string]$ext['osOptimizer'])) { [string]$ext['osOptimizer'] } else { 'none' }
        $resolvedAirGapped = if ($ext.ContainsKey('airGapped')) { [bool]$ext['airGapped'] } else { [bool]$cpPreview.airGapped }

        $normalized = @{
            schema                 = 'avd-federalavd-handoff/v1'
            cloud                  = [string]$doc['cloud']
            hostPoolManagement     = $mgmtPreview
            poolType               = if ($ext.ContainsKey('poolType') -and -not [string]::IsNullOrWhiteSpace([string]$ext['poolType'])) { [string]$ext['poolType'] } else { 'pooled' }
            identitySolution       = [string]$doc['identitySolution']
            fslogixContainerType   = $resolvedContainerType
            fslogixStorageService  = $resolvedStorageSvc
            securityType           = $resolvedSecurityType
            diskEncryption         = $resolvedDiskEnc
            avdPublicNetworkAccess = $resolvedAvdAccess
            monitoringTopology     = $resolvedMonTopo
            amplsPrivateMonitoring = $resolvedAmpls
            stigBaseline           = $resolvedStig
            osOptimizer            = $resolvedOptimizer
            vmSku                  = $resolvedVmSku
            osDiskType             = $resolvedOsDisk
            airGapped              = $resolvedAirGapped
        }
        foreach ($optKey in @('fslogixProfileStorageTier', 'fslogixProfileBillingModel', 'fslogixProfileStorageRedundancy', 'fslogixNetAppServiceLevel', 'appDelivery', 'controlPlaneSeparateSubscription', 'monitoringSeparateSubscription')) {
            if ($ext.ContainsKey($optKey) -and $null -ne $ext[$optKey]) {
                $normalized[$optKey] = $ext[$optKey]
            }
        }
        $doc = $normalized
    } elseif ($doc['schema'] -ne 'avd-federalavd-handoff/v1') {
        throw "Unsupported handoff schema: '$($doc['schema'])'. Expected 'avd-federalavd-handoff/v1' or 'federalavd-handoff/v1'."
    }
    $requiredKeys = @(
        'cloud', 'hostPoolManagement', 'poolType', 'identitySolution',
        'fslogixContainerType', 'fslogixStorageService', 'securityType',
        'diskEncryption', 'avdPublicNetworkAccess', 'monitoringTopology',
        'amplsPrivateMonitoring', 'stigBaseline', 'osOptimizer', 'vmSku', 'osDiskType', 'airGapped'
    )
    foreach ($rk in $requiredKeys) {
        if (-not $doc.ContainsKey($rk)) {
            throw "Missing required FederalAVD handoff property '$rk'."
        }
    }

    $cloudProfile = Get-AvdV2CloudProfile -Cloud ([string]$doc['cloud']) -HostPoolManagement ([string]$doc['hostPoolManagement'])
    $idSolution = [string]$doc['identitySolution']
    $joinMap = @{
        'ActiveDirectoryDomainServices' = 'ad-domain-joined'
        'EntraDomainServices'           = 'ad-domain-joined'
        'EntraKerberos-Hybrid'          = 'hybrid-entra-joined'
        'EntraKerberos-CloudOnly'       = 'entra-joined'
        'EntraId'                       = 'entra-joined'
    }
    if (-not $joinMap.ContainsKey($idSolution)) {
        throw "Unsupported identitySolution '$idSolution'."
    }
    $authMap = @{
        'ActiveDirectoryDomainServices' = 'ad-ds'
        'EntraDomainServices'           = 'entra-ds'
        'EntraKerberos-Hybrid'          = 'entra-kerberos'
        'EntraKerberos-CloudOnly'       = 'entra-kerberos'
        'EntraId'                       = 'none'
    }
    $authDetailMap = @{
        'ActiveDirectoryDomainServices' = 'ad-ds'
        'EntraDomainServices'           = 'entra-ds'
        'EntraKerberos-Hybrid'          = 'entra-kerberos-hybrid'
        'EntraKerberos-CloudOnly'       = 'entra-kerberos-cloud-only'
        'EntraId'                       = 'storage-key'
    }

    $fallbackProfileStorageSku = $ProfileStorageSku
    $storageSvc = [string]$doc['fslogixStorageService']
    $profileStorageSku = 'none'
    if ($storageSvc -eq 'AzureFiles') {
        $hasStorageExt = (
            ($doc.ContainsKey('fslogixProfileStorageTier') -and $doc['fslogixProfileStorageTier'] -ne 'none') -or
            ($doc.ContainsKey('fslogixProfileBillingModel') -and $doc['fslogixProfileBillingModel'] -ne 'none') -or
            ($doc.ContainsKey('fslogixProfileStorageRedundancy') -and $doc['fslogixProfileStorageRedundancy'] -ne 'none')
        )
        if ($isAvdOpsHandoff -and -not $hasStorageExt -and -not [string]::IsNullOrWhiteSpace($fallbackProfileStorageSku) -and $fallbackProfileStorageSku -ne 'none') {
            $profileStorageSku = $fallbackProfileStorageSku
        } else {
            $tier = if ($doc.ContainsKey('fslogixProfileStorageTier') -and $doc['fslogixProfileStorageTier'] -ne 'none') { [string]$doc['fslogixProfileStorageTier'] } else { 'Premium' }
            $billing = if ($doc.ContainsKey('fslogixProfileBillingModel') -and $doc['fslogixProfileBillingModel'] -ne 'none') { [string]$doc['fslogixProfileBillingModel'] } else { 'Legacy' }
            $red = if ($doc.ContainsKey('fslogixProfileStorageRedundancy') -and $doc['fslogixProfileStorageRedundancy'] -ne 'none') { [string]$doc['fslogixProfileStorageRedundancy'] } else { 'ZRS' }
            $prefix = if ($billing -eq 'ProvisionedV2') { "${tier}V2" } else { $tier }
            $profileStorageSku = "${prefix}_${red}"
        }
    } elseif ($storageSvc -eq 'AzureNetAppFiles') {
        $lvl = if ($doc.ContainsKey('fslogixNetAppServiceLevel') -and $doc['fslogixNetAppServiceLevel'] -ne 'none') { [string]$doc['fslogixNetAppServiceLevel'] } else { 'Standard' }
        $profileStorageSku = "ANF_${lvl}"
    } elseif ($storageSvc -ne 'none') {
        throw "Unsupported fslogixStorageService '$storageSvc'."
    }

    $plMap = @{
        'Enabled'               = 'none'
        'EnabledForClientsOnly' = 'enabled-for-clients-only'
        'Disabled'              = 'private-only'
    }
    $avdAccess = [string]$doc['avdPublicNetworkAccess']
    if (-not $plMap.ContainsKey($avdAccess)) {
        throw "Unsupported avdPublicNetworkAccess '$avdAccess'."
    }
    $networkEgress = if ($avdAccess -eq 'Disabled') { 'private-link' } else { 'nat-gateway' }

    $mgmt = [string]$doc['hostPoolManagement']
    $isAutomated = ($mgmt -eq 'automated')
    $appDelivery = if ($doc.ContainsKey('appDelivery') -and $doc['appDelivery']) {
        [string]$doc['appDelivery']
    } elseif ($isAutomated) {
        'vm-applications'
    } else {
        'native-image'
    }

    $airGapped = [bool]$doc['airGapped'] -or [bool]$cloudProfile.airGapped
    $cpSeparate = if ($doc.ContainsKey('controlPlaneSeparateSubscription')) { [bool]$doc['controlPlaneSeparateSubscription'] } else { ([string]$doc['monitoringTopology'] -eq 'multi-subscription') }
    $monSeparate = if ($doc.ContainsKey('monitoringSeparateSubscription')) { [bool]$doc['monitoringSeparateSubscription'] } else { ([string]$doc['monitoringTopology'] -eq 'multi-subscription') }

    $targetAdapter = [ordered]@{
        schema                   = 'avd-target-adapter/v1'
        platform                 = 'avd'
        mode                     = 'ExternalAttach'
        cloud                    = [string]$doc['cloud']
        airGapped                = $airGapped
        targetSource             = 'federalavd-handoff'
        hostPoolManagement       = $mgmt
        automatedPoolPolicySafe  = $isAutomated
        multiSubscription        = [ordered]@{
            controlPlaneSeparate = $cpSeparate
            monitoringSeparate   = $monSeparate
        }
        batchPrefix              = 'avd-bm-batch-'
        degradedNonSystemSupported = $isAutomated
        operations               = [ordered]@{
            prepareOrAttach     = $true
            stageAndVerifyGuest = (-not $isAutomated) -or ($appDelivery -eq 'vm-applications')
            collectControlPlane = $true
            cleanupAndVerify    = $true
        }
        teardown                 = [ordered]@{
            entraAdministrativeUnitScoped = $true
            testAccountPrefix             = 'avd-bm-test-'
            crashTtlSweeper               = $true
            keepCopyBeforeDelete          = $true
        }
    }

    $resolvedProfileAuth = if ($isAvdOpsHandoff -and $storageSvc -eq 'none') {
        'none'
    } elseif ($isAvdOpsHandoff -and -not [string]::IsNullOrWhiteSpace($ProfileAuth) -and $ProfileAuth -ne 'none') {
        $ProfileAuth
    } else {
        $authMap[$idSolution]
    }
    $resolvedProfileAuthDetail = if ($isAvdOpsHandoff -and $storageSvc -eq 'none') {
        'none'
    } elseif ($isAvdOpsHandoff -and -not [string]::IsNullOrWhiteSpace($ProfileAuth) -and $ProfileAuth -ne 'none') {
        $ProfileAuth
    } else {
        $authDetailMap[$idSolution]
    }

    return [pscustomobject]@{
        CloudProfile      = $cloudProfile
        TargetAdapter     = $targetAdapter
        JoinType          = $joinMap[$idSolution]
        ProfileAuth       = $resolvedProfileAuth
        ProfileAuthDetail = $resolvedProfileAuthDetail
        ProfileStorageSku = $profileStorageSku
        NetworkEgress     = $networkEgress
        OsDiskType        = [string]$doc['osDiskType']
        VmSku             = [string]$doc['vmSku']
        IdentitySolution  = $idSolution
        HostPoolManagement = $mgmt
        AutomatedPoolPolicySafe = $isAutomated
        AllowOutOfBandVmLifecycle = (-not $isAutomated)
        AllowDirectRunCommand     = (-not $isAutomated)
        TopologyMode      = [string]$doc['monitoringTopology']
        AirGapped         = $airGapped
        Middleware        = [ordered]@{
            profileManager       = if ([string]$doc['fslogixContainerType'] -eq 'none') { 'local' } else { 'fslogix' }
            fslogixContainerMode = [string]$doc['fslogixContainerType']
            profileStorageSku    = $profileStorageSku
            appDelivery          = $appDelivery
            osOptimizer          = [string]$doc['osOptimizer']
            securityStack        = 'defender'
            exclusionScope       = 'full'
        }
        SecurityPosture   = [ordered]@{
            securityType           = [string]$doc['securityType']
            diskEncryption         = [string]$doc['diskEncryption']
            stigBaseline           = [string]$doc['stigBaseline']
            privateLinkTopology    = $plMap[$avdAccess]
            amplsPrivateMonitoring = [bool]$doc['amplsPrivateMonitoring']
        }
    }
}

function New-AvdV2OfflineRunBundle {
    <#
    .SYNOPSIS
        Builds a deterministic, redacted euc-benchmark-run/v2 fixture bundle aligned with cloud and FederalAVD posture.
    .PARAMETER ScenarioId
        Canonical scenario identifier.
    .PARAMETER Cloud
        Target Azure cloud profile (commercial, usgov, ussec, or usnat).
    .PARAMETER VmSku
        Session host VM SKU.
    .PARAMETER Vcpu
        Session host vCPU count.
    .PARAMETER MemoryGiB
        Session host memory in GiB.
    .PARAMETER OsDiskType
        Session host OS disk type.
    .PARAMETER Mode
        Execution mode (OfflineFixture, SandboxBatch, or ExternalAttach).
    .PARAMETER FederalAvdHandoff
        Optional FederalAVD handoff JSON string, hashtable, or object.
    .PARAMETER Platform
        Hosting platform identifier (closed enum or x-* extension, excluding remoting protocols).
    .PARAMETER RemotingProtocol
        Remoting protocol identifier (rdp-shortpath, rdp-turn, rdp-tcp, hdx, blast, dcv, local-console, or x-*).
    .PARAMETER ClientDescriptor
        Optional clientDescriptor dictionary (product, version, osPlatform, decodePath).
    .PARAMETER Capabilities
        Optional capabilities dictionary of boolean observability flags.
    .PARAMETER Covariates
        Optional covariates dictionary (region, driverNetworkPlacement, sessionModel, billingModel, licensingBasis, priceAsOfUtc).
    .PARAMETER BatchId
        Batch identifier stamped on the bundle.
    .PARAMETER TelemetryIntegrity
        Optional telemetryIntegrity dictionary (dailyCapTruncated, ingestionFlushComplete, allLogsUsed).
    .PARAMETER LifecycleAttestation
        Optional lifecycleAttestation dictionary (tornDownClean, residualMetersZero, goBatchApproved, tPlus3Reconciled).
    .PARAMETER RedactedArtifactSha256
        64-character lowercase SHA-256 hex digest of the redacted in-batch artifact bundle.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [ValidateSet('gpu-remoting-ux', 'knowledge-worker-multiapp', 'logon-storm-fslogix', 'storage-micro-io', 'control-plane-autoscale', 'bcdr-profile-recovery')]
        [string]$ScenarioId = 'knowledge-worker-multiapp',

        [Parameter()]
        [string]$Cloud = 'commercial',

        [Parameter()]
        [string]$VmSku = 'Standard_D8ads_v5',

        [Parameter()]
        [int]$Vcpu = 8,

        [Parameter()]
        [double]$MemoryGiB = 32,

        [Parameter()]
        [string]$OsDiskType = 'Premium_LRS',

        [Parameter()]
        [ValidateSet('OfflineFixture', 'SandboxBatch', 'ExternalAttach')]
        [string]$Mode = 'OfflineFixture',

        [Parameter()]
        $FederalAvdHandoff = $null,

        [Parameter()]
        [ValidatePattern('^(?:avd|windows365|citrix-daas|omnissa-horizon|parallels-ras|local|x-[a-z0-9][a-z0-9-]{1,46})$')]
        [string]$Platform = 'avd',

        [Parameter()]
        [ValidatePattern('^(?:rdp-shortpath|rdp-turn|rdp-tcp|hdx|blast|dcv|local-console|x-[a-z0-9][a-z0-9-]{1,46})$')]
        [string]$RemotingProtocol = 'rdp-shortpath',

        [Parameter()]
        [System.Collections.IDictionary]$ClientDescriptor = $null,

        [Parameter()]
        [System.Collections.IDictionary]$Capabilities = $null,

        [Parameter()]
        [System.Collections.IDictionary]$Covariates = $null,

        [Parameter()]
        [ValidatePattern('^[a-z0-9][a-z0-9._-]{2,63}$')]
        [string]$BatchId = 'b20261226-0000-fixture',

        [Parameter()]
        [System.Collections.IDictionary]$TelemetryIntegrity = $null,

        [Parameter()]
        [System.Collections.IDictionary]$LifecycleAttestation = $null,

        [Parameter()]
        [ValidatePattern('^[0-9a-f]{64}$')]
        [string]$RedactedArtifactSha256 = ('a' * 64)
    )

    if ($Platform -eq 'windows365') {
        if ($Mode -eq 'SandboxBatch') {
            throw "Platform 'windows365' rejects Mode 'SandboxBatch'; only 'ExternalAttach' is permitted under the Phase 5 exploratory waiver."
        }
        if (-not $PSBoundParameters.ContainsKey('Mode')) {
            $Mode = 'ExternalAttach'
        } elseif ($Mode -ne 'ExternalAttach') {
            throw "Platform 'windows365' requires Mode 'ExternalAttach' under the Phase 5 exploratory waiver (got '$Mode')."
        }
        if ($null -ne $Capabilities) {
            if ($Capabilities.Contains('systemPrivilegeStaging') -and [bool]$Capabilities['systemPrivilegeStaging']) {
                throw "Platform 'windows365' enforces degraded non-SYSTEM boundary: capabilities.systemPrivilegeStaging must be false."
            }
            if ($Capabilities.Contains('hostTenancyVisibility') -and [bool]$Capabilities['hostTenancyVisibility']) {
                throw "Platform 'windows365' enforces degraded non-SYSTEM boundary: capabilities.hostTenancyVisibility must be false."
            }
        }
    }

    $descriptor = if ($null -ne $FederalAvdHandoff) {
        ConvertFrom-FederalAvdHandoff -Handoff $FederalAvdHandoff -VmSku $VmSku -OsDiskType $OsDiskType
    } else {
        $cp = Get-AvdV2CloudProfile -Cloud $Cloud
        [pscustomobject]@{
            CloudProfile       = $cp
            VmSku              = $VmSku
            OsDiskType         = $OsDiskType
            IdentitySolution   = 'EntraKerberos-CloudOnly'
            HostPoolManagement = 'standard'
            TopologyMode       = 'single-subscription'
            AirGapped          = [bool]$cp.airGapped
            Middleware         = [ordered]@{
                profileManager       = 'fslogix'
                fslogixContainerMode = 'ProfileContainer'
                profileStorageSku    = 'Premium_ZRS'
                appDelivery          = 'native-image'
                osOptimizer          = 'avd-ops-reviewed-v1'
                securityStack        = 'defender'
                exclusionScope       = 'full'
            }
            SecurityPosture    = [ordered]@{
                securityType           = 'TrustedLaunch'
                diskEncryption         = 'pmk'
                stigBaseline           = 'none'
                privateLinkTopology    = 'none'
                amplsPrivateMonitoring = $false
            }
        }
    }

    $dateStr = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
    $dateCompact = $dateStr.Replace('-', '')
    $cloudId = [string]$descriptor.CloudProfile.id
    $manifestHash = ('0' * 64)

    $resolvedClientDescriptor = if ($null -ne $ClientDescriptor) {
        $cd = [ordered]@{}
        foreach ($k in $ClientDescriptor.Keys) { $cd[[string]$k] = $ClientDescriptor[$k] }
        $cd
    } else {
        [ordered]@{
            product    = 'windows-app'
            version    = '2.0.0'
            osPlatform = 'windows'
            decodePath = if ($ScenarioId -eq 'gpu-remoting-ux') { 'hardware' } else { 'software' }
        }
    }

    $resolvedCapabilities = if ($null -ne $Capabilities) {
        $cap = [ordered]@{}
        foreach ($k in $Capabilities.Keys) { $cap[[string]$k] = [bool]$Capabilities[$k] }
        if ($Platform -eq 'windows365') {
            $cap['hostTenancyVisibility'] = $false
            $cap['systemPrivilegeStaging'] = $false
        }
        $cap
    } else {
        [ordered]@{
            guestPerfMon           = $true
            guestEventLogs         = $true
            controlPlaneTelemetry  = $true
            clockCalibration       = $true
            hostTenancyVisibility  = ($Platform -in @('avd', 'local'))
            systemPrivilegeStaging = ($Platform -ne 'windows365' -and [string]$descriptor.HostPoolManagement -ne 'external')
        }
    }

    $defaultRegion = switch ($cloudId) {
        'usgov' { 'usgovvirginia' }
        'ussec' { 'ussecwest' }
        'usnat' { 'usnateast' }
        default { 'eastus2' }
    }
    $resolvedCovariates = if ($null -ne $Covariates) {
        $cov = [ordered]@{}
        foreach ($k in $Covariates.Keys) { $cov[[string]$k] = $Covariates[$k] }
        $cov
    } elseif ($Platform -eq 'windows365') {
        [ordered]@{
            region                 = $defaultRegion
            driverNetworkPlacement = 'external-public'
            sessionModel           = 'single-session-persistent'
            billingModel           = 'per-user-monthly'
            licensingBasis         = 'm365-e3-e5'
            priceAsOfUtc           = "${dateStr}T00:00:00Z"
        }
    } else {
        [ordered]@{
            region                 = $defaultRegion
            driverNetworkPlacement = 'in-vnet-single-az'
            sessionModel           = 'pooled-multisession'
            billingModel           = 'payg-hourly'
            licensingBasis         = 'avd-per-user-access'
            priceAsOfUtc           = "${dateStr}T00:00:00Z"
        }
    }

    $resolvedTelemetryIntegrity = if ($null -ne $TelemetryIntegrity) {
        $ti = [ordered]@{}
        foreach ($k in $TelemetryIntegrity.Keys) { $ti[[string]$k] = [bool]$TelemetryIntegrity[$k] }
        $ti
    } else {
        [ordered]@{
            dailyCapTruncated      = $false
            ingestionFlushComplete = $true
            allLogsUsed            = $false
        }
    }

    $resolvedLifecycleAttestation = if ($null -ne $LifecycleAttestation) {
        $la = [ordered]@{}
        foreach ($k in $LifecycleAttestation.Keys) { $la[[string]$k] = [bool]$LifecycleAttestation[$k] }
        $la
    } else {
        [ordered]@{
            tornDownClean      = $true
            residualMetersZero = $true
            goBatchApproved    = ($Mode -ne 'OfflineFixture')
            tPlus3Reconciled   = $false
        }
    }

    $corr = [ordered]@{
        driftRateMsPerMin    = 0.12
        halfRttUncertaintyMs = 3.5
        wireAttributionValid = $true
        lGlassMs             = [ordered]@{ n = 60; p50 = 62; p90 = 84; p95 = 92; p99 = 110 }
        lGuestMs             = [ordered]@{ n = 60; p50 = 28; p90 = 40; p95 = 46; p99 = 58 }
        lWireMs              = [ordered]@{ n = 60; p50 = 34; p90 = 44; p95 = 46; p99 = 52 }
        inputDelayMs         = [ordered]@{ n = 60; p50 = 22; p90 = 36; p95 = 44; p99 = 61 }
    }
    if ($ScenarioId -eq 'gpu-remoting-ux') {
        $corr['clientDecodedFps'] = [ordered]@{ n = 60; p50 = 30.0; p90 = 30.0; p95 = 30.0; p99 = 30.0 }
    }

    $resolvedSource = if ($Platform -eq 'windows365') { 'lab' } else { 'fixture' }
    $resolvedMgmt = if ($Platform -eq 'windows365') { 'external' } else { [string]$descriptor.HostPoolManagement }
    $resolvedHwVmSku = if (-not [string]::IsNullOrWhiteSpace([string]$descriptor.VmSku) -and -not ($Platform -eq 'windows365' -and -not $PSBoundParameters.ContainsKey('VmSku'))) {
        [string]$descriptor.VmSku
    } elseif ($Platform -eq 'windows365' -and -not $PSBoundParameters.ContainsKey('VmSku')) {
        "Win365_${Vcpu}vCPU_${MemoryGiB}GiB"
    } else {
        $VmSku
    }

    $bundle = [ordered]@{
        schema               = 'euc-benchmark-run/v2'
        runId                = "bmv2-$dateCompact-$ScenarioId-$cloudId"
        date                 = $dateStr
        mode                 = $Mode
        source               = $resolvedSource
        platform             = $Platform
        cloud                = $cloudId
        airGapped            = [bool]$descriptor.AirGapped
        hostPoolManagement   = $resolvedMgmt
        topologyMode         = [string]$descriptor.TopologyMode
        identitySolution     = [string]$descriptor.IdentitySolution
        securityPosture      = $descriptor.SecurityPosture
        remotingProtocol     = $RemotingProtocol
        clientDescriptor     = $resolvedClientDescriptor
        capabilities         = $resolvedCapabilities
        covariates           = $resolvedCovariates
        batchId              = $BatchId
        telemetryIntegrity   = $resolvedTelemetryIntegrity
        lifecycleAttestation = $resolvedLifecycleAttestation
        scenario             = [ordered]@{
            scenarioId     = $ScenarioId
            version        = '1.0.0'
            workloadClass  = 'medium'
            experimentMode = 'FixedDensityAB'
            arm            = 'single'
            manifestSha256 = $manifestHash
        }
        hardwareDescriptor   = [ordered]@{
            vmSku                  = $resolvedHwVmSku
            vcpu                   = $Vcpu
            memoryGiB              = $MemoryGiB
            osDiskType             = if (-not [string]::IsNullOrWhiteSpace([string]$descriptor.OsDiskType)) { [string]$descriptor.OsDiskType } else { $OsDiskType }
            gpuSku                 = if ($ScenarioId -eq 'gpu-remoting-ux') { 'Standard_NV8ads_A10_v5' } else { 'none' }
            gpuVendor              = if ($ScenarioId -eq 'gpu-remoting-ux') { 'nvidia' } else { 'none' }
            gpuDriverMode          = if ($ScenarioId -eq 'gpu-remoting-ux') { 'extension' } else { 'none' }
            graphicsEncodingPolicy = if ($ScenarioId -eq 'gpu-remoting-ux') { 'avc444-hw' } else { 'cpu-default' }
        }
        middleware           = $descriptor.Middleware
        driverTopology       = [ordered]@{
            driverVmSku         = 'Standard_D4s_v5'
            driverCount         = 1
            sessionsPerDriverVm = 1
            singleAz            = $true
            mockSidecarVmSku    = 'Standard_D2s_v5'
        }
        correlation          = $corr
        evaluator            = [ordered]@{
            attemptedSteps        = 60
            completedSteps        = 60
            timedOutSteps         = 0
            taskCompletionRatePct = 100.0
            stepTimeoutRatePct    = 0.0
            partialScore          = 1.0
            censoringApplied      = $false
        }
        validity             = [ordered]@{
            status                = 'valid'
            reasons               = @()
            retryCount            = 0
            circuitBreakerTripped = $false
        }
        redaction            = [ordered]@{
            inBatchScannerRan      = $true
            redactedArtifactSha256 = $RedactedArtifactSha256
        }
    }

    if ($Platform -eq 'windows365') {
        $bundle['executionTransport'] = 'rdp-session-harness'
        $bundle['inferenceClass'] = 'observational-only'
        $bundle['costNormalizationStatus'] = 'unavailable-byo'
    }

    $scan = Protect-AvdV2RunRedaction -RunObject $bundle
    if (-not $scan.Passed) {
        throw "v2 run bundle failed in-batch redaction scan: $($scan.Violations -join ', ')"
    }
    return $bundle
}

function Get-AvdV2BundleFieldInternal {
    param(
        [AllowNull()]$Object,
        [Parameter(Mandatory)][string]$Name
    )
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $null
}

function Test-AvdV2CapabilityComparability {
    <#
    .SYNOPSIS
        Fail-closed gate verifying both baseline and treatment arms support and validly collected a metric.
    .DESCRIPTION
        Enforces the cross-platform capability comparability gate so comparative claims on any
        metric fail closed unless both BaselineBundle and TreatmentBundle declare active
        capabilities and valid collection state for that metric.
    .PARAMETER BaselineBundle
        Baseline euc-benchmark-run/v2 bundle dictionary or object.
    .PARAMETER TreatmentBundle
        Treatment euc-benchmark-run/v2 bundle dictionary or object.
    .PARAMETER Metric
        Metric identifier being compared (lGlassMs, lGuestMs, lWireMs, inputDelayMs, clientDecodedFps, or controlPlane).
    .PARAMETER ThrowOnFailure
        Throw an exception when the comparability gate fails.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$BaselineBundle,
        [Parameter(Mandatory)]$TreatmentBundle,
        [Parameter(Mandatory)]
        [ValidateSet('lGlassMs', 'lGuestMs', 'lWireMs', 'inputDelayMs', 'clientDecodedFps', 'controlPlane')]
        [string]$Metric,
        [switch]$ThrowOnFailure
    )

    $reasons = [System.Collections.Generic.List[string]]::new()
    $arms = @(
        @{ Label = 'baseline'; Bundle = $BaselineBundle },
        @{ Label = 'treatment'; Bundle = $TreatmentBundle }
    )

    foreach ($arm in $arms) {
        $label = $arm.Label
        $b = $arm.Bundle
        $caps = Get-AvdV2BundleFieldInternal -Object $b -Name 'capabilities'
        if ($null -eq $caps) {
            $reasons.Add("${label}: missing capabilities block.")
            continue
        }

        $validity = Get-AvdV2BundleFieldInternal -Object $b -Name 'validity'
        if ($null -ne $validity) {
            $status = [string](Get-AvdV2BundleFieldInternal -Object $validity -Name 'status')
            if ($status -and $status -ne 'valid') {
                $reasons.Add("${label}: validity.status is '$status' (expected 'valid').")
            }
        }

        $corr = Get-AvdV2BundleFieldInternal -Object $b -Name 'correlation'
        switch ($Metric) {
            { $_ -in @('lGuestMs', 'inputDelayMs') } {
                $hasGuest = [bool](Get-AvdV2BundleFieldInternal -Object $caps -Name 'guestPerfMon')
                if (-not $hasGuest) {
                    $reasons.Add("${label}: capabilities.guestPerfMon is false for '$Metric'.")
                }
                $mVal = Get-AvdV2BundleFieldInternal -Object $corr -Name $Metric
                if ($null -eq $mVal) {
                    $reasons.Add("${label}: correlation.$Metric is missing.")
                }
            }
            'lWireMs' {
                if (-not [bool](Get-AvdV2BundleFieldInternal -Object $caps -Name 'guestPerfMon')) {
                    $reasons.Add("${label}: capabilities.guestPerfMon is false for 'lWireMs'.")
                }
                if (-not [bool](Get-AvdV2BundleFieldInternal -Object $caps -Name 'clockCalibration')) {
                    $reasons.Add("${label}: capabilities.clockCalibration is false for 'lWireMs'.")
                }
                if (-not [bool](Get-AvdV2BundleFieldInternal -Object $corr -Name 'wireAttributionValid')) {
                    $reasons.Add("${label}: correlation.wireAttributionValid is false for 'lWireMs'.")
                }
                $mVal = Get-AvdV2BundleFieldInternal -Object $corr -Name 'lWireMs'
                if ($null -eq $mVal) {
                    $reasons.Add("${label}: correlation.lWireMs is missing.")
                }
            }
            'lGlassMs' {
                if (-not [bool](Get-AvdV2BundleFieldInternal -Object $caps -Name 'clockCalibration')) {
                    $reasons.Add("${label}: capabilities.clockCalibration is false for 'lGlassMs'.")
                }
                $mVal = Get-AvdV2BundleFieldInternal -Object $corr -Name 'lGlassMs'
                if ($null -eq $mVal) {
                    $reasons.Add("${label}: correlation.lGlassMs is missing.")
                }
            }
            'clientDecodedFps' {
                $mVal = Get-AvdV2BundleFieldInternal -Object $corr -Name 'clientDecodedFps'
                if ($null -eq $mVal) {
                    $reasons.Add("${label}: correlation.clientDecodedFps is missing.")
                }
            }
            'controlPlane' {
                if (-not [bool](Get-AvdV2BundleFieldInternal -Object $caps -Name 'controlPlaneTelemetry')) {
                    $reasons.Add("${label}: capabilities.controlPlaneTelemetry is false for 'controlPlane'.")
                }
            }
        }
    }

    $result = [pscustomobject]@{
        Comparable = ($reasons.Count -eq 0)
        Metric     = $Metric
        Reasons    = @($reasons)
    }
    if (-not $result.Comparable -and $ThrowOnFailure) {
        throw "Capability comparability gate failed for '$Metric': $($result.Reasons -join '; ')"
    }
    return $result
}

function ConvertFrom-ByoAvdTarget {
    <#
    .SYNOPSIS
        Converts explicit parameters, byo-deployer-handoff/v1 JSON, or a C11 host pool slice into a BYO TargetAdapter.
    .DESCRIPTION
        Cross-checks declared hostPlacement against C11 sessionHosts.arcConnected and
        sessionHosts.azureLocalHosts when present to reject placement spoofing, rejects mixed
        pools and L3 disconnected Azure Local environments, emits targetSource = 'byo-external-attach',
        marks costNormalizationStatus = 'unavailable-byo' and inferenceClass = 'observational-only'
        for non-Azure targets, strips any raw GUIDs/ARM IDs/hostnames, and fails closed on
        live arc-run-command execution until Wave 2C.
    .PARAMETER InputObject
        Optional JSON string, hashtable, or PSObject representing a byo-deployer-handoff/v1 payload or C11 hostPool slice.
    .PARAMETER Platform
        Optional target platform identifier (avd, windows365, vdi-external, or local).
    .PARAMETER Mode
        Optional target adapter mode (ExternalAttach or SandboxBatch; windows365 allows only ExternalAttach).
    .PARAMETER HostPlacement
        Target host placement (azure, azure-local, or avd-hybrid; mixed and L3 disconnected are rejected).
    .PARAMETER Cloud
        Target Azure cloud profile (commercial, usgov, ussec, or usnat).
    .PARAMETER Connectivity
        Connectivity tier (connected or intermittent; disconnected / L3 is rejected).
    .PARAMETER ExecutionTransport
        Benchmark execution or telemetry transport (log-analytics-only, manual-ingest, rdp-session-harness, arc-run-command, or azure-run-command).
    .PARAMETER Hypervisor
        Virtualization layer identifier per ADR 0069.
    .PARAMETER Vcpu
        Nominal vCPU count per session host for performance-only capacity descriptors.
    .PARAMETER MemoryGiB
        Nominal memory in GiB per session host for performance-only capacity descriptors.
    .PARAMETER VmSku
        Optional Azure VM SKU (for hostPlacement = 'azure') or capacity descriptor override.
    .PARAMETER OsDiskType
        OS disk type identifier from the benchmark-run-v2 enum.
    .PARAMETER ProfileStorageSku
        FSLogix profile storage SKU identifier from the benchmark-run-v2 enum.
    .PARAMETER ResidualBillingWindowHours
        Optional residual billing window hours disclosed for BYO/Azure Local resources.
    .PARAMETER ProductionPool
        Whether the target host pool serves production users (must be $false for arc-run-command).
    .PARAMETER AllowInvasiveProbes
        Whether invasive probes are requested (must be $false for arc-run-command).
    .PARAMETER GoBatchApproved
        Whether an explicit 'go batch <id> $<total>' approval was recorded (must be $true for arc-run-command).
    .PARAMETER WrittenCostEstimateUsd
        Written cost estimate ceiling in USD (required when executionTransport is arc-run-command).
    .PARAMETER ApprovalBatchHash
        64-char lowercase hex SHA-256 hash of the approved batch record (required for arc-run-command).
    .PARAMETER TeardownDeadlineUtc
        ISO-8601 UTC teardown deadline timestamp (required for arc-run-command).
    .PARAMETER ExecuteLive
        When set with arc-run-command, fails closed because live Arc Run Command execution ships in Wave 2C.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]$InputObject = $null,
        [Parameter()][string]$Platform = '',
        [Parameter()][string]$Mode = '',
        [Parameter()][string]$HostPlacement = '',
        [Parameter()][string]$Cloud = 'commercial',
        [Parameter()][string]$Connectivity = 'connected',
        [Parameter()][string]$ExecutionTransport = '',
        [Parameter()][string]$Hypervisor = '',
        [Parameter()][int]$Vcpu = 8,
        [Parameter()][int]$MemoryGiB = 32,
        [Parameter()][string]$VmSku = '',
        [Parameter()][string]$OsDiskType = '',
        [Parameter()][string]$ProfileStorageSku = '',
        [Parameter()][double]$ResidualBillingWindowHours = 0,
        [Parameter()][Nullable[bool]]$ProductionPool = $null,
        [Parameter()][Nullable[bool]]$AllowInvasiveProbes = $null,
        [Parameter()][Nullable[bool]]$GoBatchApproved = $null,
        [Parameter()][Nullable[double]]$WrittenCostEstimateUsd = $null,
        [Parameter()][string]$ApprovalBatchHash = '',
        [Parameter()][string]$TeardownDeadlineUtc = '',
        [Parameter()][switch]$ExecuteLive
    )

    $doc = $null
    if ($null -ne $InputObject) {
        $doc = if ($InputObject -is [string]) {
            $InputObject | ConvertFrom-Json -Depth 12 -AsHashtable -DateKind String
        } elseif ($InputObject -is [System.Collections.IDictionary]) {
            $InputObject
        } else {
            $InputObject | ConvertTo-Json -Depth 12 | ConvertFrom-Json -AsHashtable -DateKind String
        }
    }

    $resolvedCloud = if (-not [string]::IsNullOrWhiteSpace($Cloud) -and $Cloud -ne 'commercial') {
        $Cloud
    } elseif ($null -ne $doc -and $doc.ContainsKey('cloud') -and -not [string]::IsNullOrWhiteSpace([string]$doc['cloud'])) {
        [string]$doc['cloud']
    } else {
        $Cloud
    }
    $cloudProfile = Get-AvdV2CloudProfile -Cloud $resolvedCloud

    $resolvedConnectivity = if ($null -ne $doc -and $doc.ContainsKey('connectivity') -and -not [string]::IsNullOrWhiteSpace([string]$doc['connectivity'])) {
        [string]$doc['connectivity']
    } else {
        $Connectivity
    }
    if ($resolvedConnectivity -in @('disconnected', 'L3', 'l3')) {
        throw "Unsupported connectivity '$resolvedConnectivity': L3 disconnected Azure Local is excluded in Wave 2."
    }
    if ($resolvedConnectivity -notin @('connected', 'intermittent')) {
        throw "Unsupported connectivity '$resolvedConnectivity'."
    }

    $resolvedPlatform = if (-not [string]::IsNullOrWhiteSpace($Platform)) {
        $Platform.Trim()
    } elseif ($null -ne $doc -and $doc.ContainsKey('platform') -and -not [string]::IsNullOrWhiteSpace([string]$doc['platform'])) {
        ([string]$doc['platform']).Trim()
    } else {
        ''
    }
    if (-not [string]::IsNullOrWhiteSpace($resolvedPlatform) -and $resolvedPlatform -notin @('avd', 'windows365', 'vdi-external', 'local')) {
        throw "Unsupported platform '$resolvedPlatform'."
    }

    $resolvedMode = if (-not [string]::IsNullOrWhiteSpace($Mode)) {
        $Mode.Trim()
    } elseif ($null -ne $doc -and $doc.ContainsKey('mode') -and -not [string]::IsNullOrWhiteSpace([string]$doc['mode'])) {
        ([string]$doc['mode']).Trim()
    } else {
        'ExternalAttach'
    }

    $isWin365 = ($resolvedPlatform -eq 'windows365')
    if ($isWin365) {
        if ($resolvedMode -ne 'ExternalAttach') {
            throw "Platform 'windows365' rejects mode '$resolvedMode'; only 'ExternalAttach' is permitted under the Phase 5 exploratory waiver."
        }
        if ($null -ne $doc) {
            if ($doc.ContainsKey('capabilities') -and $doc['capabilities'] -is [System.Collections.IDictionary]) {
                $capsDoc = $doc['capabilities']
                if ($capsDoc.ContainsKey('systemPrivilegeStaging') -and [bool]$capsDoc['systemPrivilegeStaging']) {
                    throw "Platform 'windows365' enforces degraded non-SYSTEM boundary: systemPrivilegeStaging must be false."
                }
                if ($capsDoc.ContainsKey('hostTenancyVisibility') -and [bool]$capsDoc['hostTenancyVisibility']) {
                    throw "Platform 'windows365' enforces degraded non-SYSTEM boundary: hostTenancyVisibility must be false."
                }
            }
            if ($doc.ContainsKey('systemPrivilegeStaging') -and [bool]$doc['systemPrivilegeStaging']) {
                throw "Platform 'windows365' enforces degraded non-SYSTEM boundary: systemPrivilegeStaging must be false."
            }
            if ($doc.ContainsKey('hostTenancyVisibility') -and [bool]$doc['hostTenancyVisibility']) {
                throw "Platform 'windows365' enforces degraded non-SYSTEM boundary: hostTenancyVisibility must be false."
            }
            if ($doc.ContainsKey('degradedNonSystemSupported') -and -not [bool]$doc['degradedNonSystemSupported']) {
                throw "Platform 'windows365' requires degradedNonSystemSupported = true."
            }
        }
    }

    $resolvedPlacement = if (-not [string]::IsNullOrWhiteSpace($HostPlacement)) {
        $HostPlacement
    } elseif ($null -ne $doc -and $doc.ContainsKey('hostPlacement') -and -not [string]::IsNullOrWhiteSpace([string]$doc['hostPlacement'])) {
        [string]$doc['hostPlacement']
    } else {
        ''
    }

    if ($resolvedPlacement -eq 'mixed') {
        throw "Host placement 'mixed' is rejected by avd-benchmark target adapters; split or normalize the pool first."
    }
    if ($isWin365) {
        if (-not [string]::IsNullOrWhiteSpace($resolvedPlacement) -and $resolvedPlacement -notin @('azure', 'azure-local', 'avd-hybrid')) {
            throw "Unsupported hostPlacement '$resolvedPlacement'. Expected azure, azure-local, or avd-hybrid."
        }
    } elseif ($resolvedPlacement -notin @('azure', 'azure-local', 'avd-hybrid')) {
        throw "Unsupported hostPlacement '$resolvedPlacement'. Expected azure, azure-local, or avd-hybrid."
    }

    # Cross-check C11 sessionHosts slice if supplied to prevent placement spoofing
    if ($null -ne $doc -and $doc.ContainsKey('sessionHosts') -and $doc['sessionHosts'] -is [System.Collections.IDictionary]) {
        $sh = $doc['sessionHosts']
        $hasArc = $sh.ContainsKey('arcConnected')
        $hasAzLocal = $sh.ContainsKey('azureLocalHosts')
        $arcCount = if ($hasArc) { [int]$sh['arcConnected'] } else { 0 }
        $azLocalCount = if ($hasAzLocal) { [int]$sh['azureLocalHosts'] } else { 0 }

        if ($resolvedPlacement -eq 'azure' -and ($arcCount -gt 0 -or $azLocalCount -gt 0)) {
            throw "Placement spoofing rejected: hostPlacement 'azure' conflicts with C11 sessionHosts (arcConnected=$arcCount, azureLocalHosts=$azLocalCount)."
        }
        if ($resolvedPlacement -eq 'azure-local' -and $hasAzLocal -and $azLocalCount -le 0) {
            throw "Placement mismatch rejected: hostPlacement 'azure-local' requires C11 sessionHosts.azureLocalHosts > 0."
        }
        if ($resolvedPlacement -eq 'avd-hybrid') {
            if ($hasArc -and $arcCount -le 0) {
                throw "Placement mismatch rejected: hostPlacement 'avd-hybrid' requires C11 sessionHosts.arcConnected > 0."
            }
            if ($hasAzLocal -and $azLocalCount -gt 0) {
                throw "Placement mismatch rejected: hostPlacement 'avd-hybrid' conflicts with azureLocalHosts=$azLocalCount (use azure-local or split mixed hosts)."
            }
        }
    }

    $resolvedTransport = if (-not [string]::IsNullOrWhiteSpace($ExecutionTransport)) {
        $ExecutionTransport
    } elseif ($null -ne $doc -and $doc.ContainsKey('executionTransport') -and -not [string]::IsNullOrWhiteSpace([string]$doc['executionTransport'])) {
        [string]$doc['executionTransport']
    } elseif ($isWin365) {
        'rdp-session-harness'
    } elseif ($resolvedPlacement -eq 'azure') {
        'azure-run-command'
    } else {
        'log-analytics-only'
    }

    $validTransports = @('azure-run-command', 'arc-run-command', 'rdp-session-harness', 'log-analytics-only', 'manual-ingest')
    if ($validTransports -notcontains $resolvedTransport) {
        throw "Unsupported executionTransport '$resolvedTransport'."
    }
    if ($isWin365 -and $resolvedTransport -notin @('rdp-session-harness', 'manual-ingest')) {
        throw "Platform 'windows365' rejects executionTransport '$resolvedTransport'; only 'rdp-session-harness' or 'manual-ingest' are allowed."
    }

    if ($ExecuteLive -and $resolvedTransport -eq 'arc-run-command') {
        throw 'Live arc-run-command execution is not implemented until Wave 2C.'
    }

    if ($resolvedTransport -eq 'arc-run-command') {
        $prodVal = if ($null -ne $ProductionPool) { [bool]$ProductionPool } elseif ($null -ne $doc -and $doc.ContainsKey('productionPool')) { [bool]$doc['productionPool'] } else { $true }
        $invVal = if ($null -ne $AllowInvasiveProbes) { [bool]$AllowInvasiveProbes } elseif ($null -ne $doc -and $doc.ContainsKey('allowInvasiveProbes')) { [bool]$doc['allowInvasiveProbes'] } else { $true }
        $goVal = if ($null -ne $GoBatchApproved) { [bool]$GoBatchApproved } elseif ($null -ne $doc -and $doc.ContainsKey('goBatchApproved')) { [bool]$doc['goBatchApproved'] } else { $false }
        $estUsd = if ($null -ne $WrittenCostEstimateUsd) { [double]$WrittenCostEstimateUsd } elseif ($null -ne $doc -and $doc.ContainsKey('writtenCostEstimateUsd')) { [double]$doc['writtenCostEstimateUsd'] } else { -1.0 }
        $batchHashVal = if (-not [string]::IsNullOrWhiteSpace($ApprovalBatchHash)) { $ApprovalBatchHash } elseif ($null -ne $doc -and $doc.ContainsKey('approvalBatchHash')) { [string]$doc['approvalBatchHash'] } else { '' }
        $deadlineVal = if (-not [string]::IsNullOrWhiteSpace($TeardownDeadlineUtc)) {
            $TeardownDeadlineUtc
        } elseif ($null -ne $doc -and $doc.ContainsKey('teardownDeadlineUtc') -and $null -ne $doc['teardownDeadlineUtc']) {
            if ($doc['teardownDeadlineUtc'] -is [DateTime]) {
                ([DateTime]$doc['teardownDeadlineUtc']).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            } elseif ($doc['teardownDeadlineUtc'] -is [DateTimeOffset]) {
                ([DateTimeOffset]$doc['teardownDeadlineUtc']).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            } else {
                [string]$doc['teardownDeadlineUtc']
            }
        } else {
            ''
        }

        if ($prodVal) {
            throw 'arc-run-command requires productionPool = false (L2 non-production pools only).'
        }
        if ($invVal) {
            throw 'arc-run-command requires allowInvasiveProbes = false.'
        }
        if (-not $goVal) {
            throw 'arc-run-command requires goBatchApproved = true.'
        }
        if ($estUsd -lt 0) {
            throw 'arc-run-command requires non-negative writtenCostEstimateUsd.'
        }
        if ($batchHashVal -cnotmatch '^[0-9a-f]{64}$') {
            throw 'arc-run-command requires 64-char lowercase hex approvalBatchHash.'
        }
        $dto = [DateTimeOffset]::MinValue
        if ([string]::IsNullOrWhiteSpace($deadlineVal) -or -not [DateTimeOffset]::TryParse($deadlineVal, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) {
            throw 'arc-run-command requires valid ISO-8601 UTC teardownDeadlineUtc.'
        }
    }

    $resolvedHypervisor = if (-not [string]::IsNullOrWhiteSpace($Hypervisor)) {
        $Hypervisor
    } elseif ($null -ne $doc -and $doc.ContainsKey('hypervisor') -and -not [string]::IsNullOrWhiteSpace([string]$doc['hypervisor'])) {
        [string]$doc['hypervisor']
    } elseif ($isWin365) {
        'other'
    } elseif ($resolvedPlacement -eq 'azure') {
        'azure-iaas'
    } elseif ($resolvedPlacement -eq 'azure-local') {
        'azure-local-hci'
    } else {
        'other'
    }

    $resolvedVmSku = if (-not [string]::IsNullOrWhiteSpace($VmSku)) {
        $VmSku
    } elseif ($isWin365) {
        "Win365_${Vcpu}vCPU_${MemoryGiB}GiB"
    } elseif ($resolvedPlacement -eq 'azure') {
        'Standard_D8ads_v5'
    } elseif ($resolvedPlacement -eq 'azure-local') {
        "AzureLocal_${Vcpu}vCPU_${MemoryGiB}GiB"
    } else {
        "Hybrid_${Vcpu}vCPU_${MemoryGiB}GiB"
    }

    $resolvedOsDisk = if (-not [string]::IsNullOrWhiteSpace($OsDiskType)) {
        $OsDiskType
    } elseif ($isWin365) {
        'Unknown'
    } elseif ($resolvedPlacement -eq 'azure') {
        'Premium_LRS'
    } elseif ($resolvedPlacement -eq 'azure-local') {
        'LocalStorageSpacesDirect'
    } else {
        'Unknown'
    }

    $resolvedProfileStorage = if (-not [string]::IsNullOrWhiteSpace($ProfileStorageSku)) {
        $ProfileStorageSku
    } elseif ($null -ne $doc -and $doc.ContainsKey('profileStorageType')) {
        switch ([string]$doc['profileStorageType']) {
            'azure-files' { 'Premium_ZRS' }
            'azureFiles'  { 'Premium_ZRS' }
            'anf'         { 'ANF_Standard' }
            'local-smb'   { 'LocalSMB' }
            default       { 'none' }
        }
    } else {
        'none'
    }

    $adapterPlatform = if (-not [string]::IsNullOrWhiteSpace($resolvedPlatform)) {
        $resolvedPlatform
    } elseif ($resolvedPlacement -eq 'azure') {
        'avd'
    } else {
        'local'
    }

    $targetAdapter = [ordered]@{
        schema                     = 'avd-target-adapter/v1'
        platform                   = $adapterPlatform
        mode                       = 'ExternalAttach'
        cloud                      = [string]$cloudProfile.id
        airGapped                  = [bool]$cloudProfile.airGapped
        targetSource               = 'byo-external-attach'
    }
    if (-not [string]::IsNullOrWhiteSpace($resolvedPlacement)) {
        $targetAdapter['hostPlacement'] = $resolvedPlacement
    }
    $targetAdapter['executionTransport'] = $resolvedTransport
    $targetAdapter['residualBillingWindowHours'] = [double]$ResidualBillingWindowHours
    $targetAdapter['hostPoolManagement'] = 'external'
    $targetAdapter['automatedPoolPolicySafe'] = $false
    $targetAdapter['multiSubscription'] = [ordered]@{
        controlPlaneSeparate = $false
        monitoringSeparate   = $false
    }
    $targetAdapter['batchPrefix'] = 'avd-bm-batch-'
    $targetAdapter['degradedNonSystemSupported'] = $isWin365
    $targetAdapter['operations'] = [ordered]@{
        prepareOrAttach     = $false
        stageAndVerifyGuest = (-not $isWin365) -and ($resolvedTransport -eq 'arc-run-command')
        collectControlPlane = $true
        cleanupAndVerify    = $true
    }
    $targetAdapter['teardown'] = [ordered]@{
        entraAdministrativeUnitScoped = $true
        testAccountPrefix             = 'avd-bm-test-'
        crashTtlSweeper               = $true
        keepCopyBeforeDelete          = $true
    }

    if ($resolvedTransport -eq 'arc-run-command') {
        $targetAdapter['productionPool'] = [bool]$prodVal
        $targetAdapter['allowInvasiveProbes'] = [bool]$invVal
        $targetAdapter['goBatchApproved'] = [bool]$goVal
        $targetAdapter['writtenCostEstimateUsd'] = [double]$estUsd
        $targetAdapter['approvalBatchHash'] = $batchHashVal
        $targetAdapter['teardownDeadlineUtc'] = $deadlineVal
    }

    $outProps = [ordered]@{
        TargetAdapter           = $targetAdapter
        HostPlacement           = if (-not [string]::IsNullOrWhiteSpace($resolvedPlacement)) { $resolvedPlacement } else { $null }
        Hypervisor              = $resolvedHypervisor
        ExecutionTransport      = $resolvedTransport
        CostNormalizationStatus = if (-not $isWin365 -and $resolvedPlacement -eq 'azure') { 'normalized' } else { 'unavailable-byo' }
        InferenceClass          = if (-not $isWin365 -and $resolvedPlacement -eq 'azure') { 'confirmatory' } else { 'observational-only' }
        VmSku                   = $resolvedVmSku
        Vcpu                    = $Vcpu
        MemoryGiB               = $MemoryGiB
        OsDiskType              = $resolvedOsDisk
        ProfileStorageSku       = $resolvedProfileStorage
        PostIngestionRedaction  = ($resolvedTransport -eq 'log-analytics-only')
    }
    if ($isWin365) {
        $outProps['Phase5Waiver'] = [ordered]@{
            Date     = '2026-12-28'
            Document = 'README.md#phase-5-exploratory-waiver-windows-365-externalattach-2026-12-28'
            Scope    = 'exploratory-single-seat-non-inferential'
        }
    }
    $outObj = [pscustomobject]$outProps

    $scan = Protect-AvdV2RunRedaction -RunObject $outObj
    if (-not $scan.Passed) {
        throw "ConvertFrom-ByoAvdTarget output failed redaction check: $($scan.Violations -join ', ')"
    }
    return $outObj
}

function Export-AvdV2Corpus {
    <#
    .SYNOPSIS
        Applies Decision 6 corpus admission quarantine to filter benchmark records for corpus.json.
    .DESCRIPTION
        Hard-filters out observational-only records, source: estate, source: fixture,
        mode: OfflineFixture, unavailable-byo records, and non-azure hostPlacement records,
        and prevents cross-placement pooling.
    .PARAMETER Records
        Input array of benchmark result or run bundle objects/hashtables.
    .PARAMETER ExpectedPlacement
        Expected placement pool for corpus admission (defaults to 'azure').
    .PARAMETER ThrowOnQuarantined
        Throw an error instead of silently dropping quarantined or cross-placement records.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Records,

        [Parameter()]
        [ValidateSet('azure')]
        [string]$ExpectedPlacement = 'azure',

        [Parameter()]
        [switch]$ThrowOnQuarantined
    )

    $admitted = [System.Collections.Generic.List[object]]::new()
    foreach ($rec in @($Records)) {
        if ($null -eq $rec) { continue }
        $src = [string](Get-AvdV2BundleFieldInternal -Object $rec -Name 'source')
        $mode = [string](Get-AvdV2BundleFieldInternal -Object $rec -Name 'mode')
        $plat = [string](Get-AvdV2BundleFieldInternal -Object $rec -Name 'platform')
        if ([string]::IsNullOrWhiteSpace($plat)) {
            $envObjTmp = Get-AvdV2BundleFieldInternal -Object $rec -Name 'environment'
            if ($null -ne $envObjTmp) {
                $plat = [string](Get-AvdV2BundleFieldInternal -Object $envObjTmp -Name 'platform')
            }
        }
        if ([string]::IsNullOrWhiteSpace($plat)) {
            $taObjTmp = Get-AvdV2BundleFieldInternal -Object $rec -Name 'TargetAdapter'
            if ($null -eq $taObjTmp) { $taObjTmp = Get-AvdV2BundleFieldInternal -Object $rec -Name 'targetAdapter' }
            if ($null -ne $taObjTmp) {
                $plat = [string](Get-AvdV2BundleFieldInternal -Object $taObjTmp -Name 'platform')
            }
        }
        $inf = [string](Get-AvdV2BundleFieldInternal -Object $rec -Name 'inferenceClass')
        $cost = [string](Get-AvdV2BundleFieldInternal -Object $rec -Name 'costNormalizationStatus')
        $hp = [string](Get-AvdV2BundleFieldInternal -Object $rec -Name 'hostPlacement')
        if ([string]::IsNullOrWhiteSpace($hp)) {
            $envObj = Get-AvdV2BundleFieldInternal -Object $rec -Name 'environment'
            if ($null -ne $envObj) {
                $hp = [string](Get-AvdV2BundleFieldInternal -Object $envObj -Name 'hostPlacement')
            }
        }

        $reason = $null
        if ($plat -eq 'windows365') {
            $reason = 'platform=windows365 is quarantined from corpus.json and C25 export (Phase 5 exploratory waiver)'
        } elseif ($inf -eq 'observational-only') {
            $reason = 'inferenceClass=observational-only is quarantined from corpus.json'
        } elseif ($src -in @('estate', 'fixture')) {
            $reason = "source=$src is quarantined from corpus.json"
        } elseif ($mode -eq 'OfflineFixture') {
            $reason = 'mode=OfflineFixture is quarantined from corpus.json'
        } elseif ($cost -eq 'unavailable-byo') {
            $reason = 'costNormalizationStatus=unavailable-byo is quarantined from corpus.json'
        } elseif (-not [string]::IsNullOrWhiteSpace($hp) -and $hp -ne $ExpectedPlacement) {
            $reason = "cross-placement pooling prohibited: hostPlacement='$hp' != '$ExpectedPlacement'"
        }

        if ($null -ne $reason) {
            if ($ThrowOnQuarantined) {
                throw "Corpus admission quarantine rejected record: $reason"
            }
            continue
        }

        $scan = Protect-AvdV2RunRedaction -RunObject $rec
        if (-not $scan.Passed) {
            if ($ThrowOnQuarantined) {
                throw "Corpus admission redaction rejected record: $($scan.Violations -join ', ')"
            }
            continue
        }
        $admitted.Add($rec)
    }

    return @($admitted.ToArray())
}

Export-ModuleMember -Function @(
    'Test-AvdV2ScratchSubpath',
    'Test-AvdV2ManifestPath',
    'Test-AvdV2ScenarioBundle',
    'Test-AvdV2ManifestProvenance',
    'Test-AvdV2GpuSku',
    'Get-AvdV2LatencyDecomposition',
    'New-AvdV2KeyedBeaconTag',
    'Test-AvdV2KeyedBeaconTag',
    'Test-AvdV2RunValidity',
    'Invoke-AvdV2StatisticalComparison',
    'Protect-AvdV2RunRedaction',
    'ConvertTo-AvdV2EstateProjection',
    'Get-AvdV2CloudProfile',
    'ConvertFrom-FederalAvdHandoff',
    'New-AvdV2OfflineRunBundle',
    'Test-AvdV2CapabilityComparability',
    'ConvertFrom-ByoAvdTarget',
    'Export-AvdV2Corpus'
)
