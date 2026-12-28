#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest

$script:MsRdpExPinnedCommit = 'c487c4d44e2f2001adf9009880dc91a55fc04ee7'
$script:LauncherAllowedTransports = @('MsRdpEx', 'PlaywrightWebClient')
$script:LauncherAllowedProfiles = @('multisession-density', 'host-logon-storm')
$script:LauncherAllowedClouds = @('commercial', 'usgov', 'ussec', 'usnat')
$script:LauncherAllowedPersonas = @('light', 'medium', 'heavy', 'power')
$script:LauncherLeakPatterns = [ordered]@{
    'guid'               = '\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'
    'windows-sid'        = '\bS-1-5-(?:\d+-){2,}\d+\b'
    'email-upn'          = '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
    'ipv4'               = '\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
    'ipv6'               = '(?i)(?:(?<![A-Za-z0-9:])(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?![A-Za-z0-9:])|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4}|::1\b)'
    'unc-or-share'       = '(\\\\[A-Za-z0-9._-]+\\[^\s"]+|\.file\.core\.windows\.net)'
    'local-drive-path'   = '(?i)(?:\b[A-Za-z]:\\(?:Users|ProgramData|Program Files|Windows|AvdBmTmp|Temp)\\|[A-Za-z]:\\\\(?:Users|ProgramData|Program Files|Windows|AvdBmTmp|Temp)\\\\)'
    'sovereign-endpoint' = '\.(core\.usgovcloudapi\.net|core\.microsoft\.scloud|core\.eaglex\.ic\.gov|vault\.usgovcloudapi\.net|vault\.microsoft\.scloud|vault\.eaglex\.ic\.gov)\b'
    'azure-id'           = '/subscriptions/[0-9a-fA-F-]{36}'
    'bearer-token'       = '(\bBearer\s+[A-Za-z0-9._-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)'
    'banned-term'        = '(?i)\b(ai[-]brain|m[e]2)\b'
}

function Get-LauncherPercentile {
    param(
        [Parameter(Mandatory)][double[]]$Samples,
        [Parameter(Mandatory)][ValidateRange(0, 100)][double]$Percentile,
        [Parameter()][int]$Digits = 1
    )
    if ($Samples.Count -eq 0) {
        throw 'Cannot calculate percentile of an empty sample array.'
    }
    $sorted = @($Samples | Sort-Object)
    if ($sorted.Count -eq 1) {
        return [Math]::Round([double]$sorted[0], $Digits)
    }
    $rank = ($Percentile / 100.0) * ($sorted.Count - 1)
    $lo = [int][Math]::Floor($rank)
    $hi = [int][Math]::Ceiling($rank)
    if ($lo -eq $hi) {
        return [Math]::Round([double]$sorted[$lo], $Digits)
    }
    $weight = $rank - $lo
    return [Math]::Round($sorted[$lo] + $weight * ($sorted[$hi] - $sorted[$lo]), $Digits)
}

function Assert-LauncherNoLeaks {
    param(
        [Parameter(Mandatory)][string]$Text,
        [Parameter()][string]$Label = 'user-twin launcher output'
    )
    $hits = [System.Collections.Generic.List[string]]::new()
    foreach ($name in $script:LauncherLeakPatterns.Keys) {
        if ($Text -match $script:LauncherLeakPatterns[$name]) {
            $hits.Add($name)
        }
    }
    $masked = $Text
    $masked = [regex]::Replace($masked, '"(?:manifestCommit|assessCommit|benchmarkCommit|msRdpExPinnedCommit)"\s*:\s*"[0-9a-f]{40}"', '"__commit__":"masked"')
    $masked = [regex]::Replace($masked, '"(?:[A-Za-z0-9_]*[Ss]ha256)"\s*:\s*"[0-9a-f]{64}"', '"__sha256__":"masked"')
    $masked = [regex]::Replace($masked, '"runRecordRef"\s*:\s*"[a-z0-9-]+@[0-9a-f]{40}#[A-Za-z0-9_-]+"', '"__runref__":"masked"')
    if ($masked -match '(?<![0-9a-fA-F])(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?![0-9a-fA-F])') {
        $hits.Add('raw-thumbprint')
    }
    if ($hits.Count -gt 0) {
        throw "Fail-closed leak check rejected $Label (matched: $($hits -join ', '))."
    }
}

function Get-LauncherPropValue {
    param(
        [Parameter(Mandatory)]$Object,
        [Parameter(Mandatory)][string]$Name
    )
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    if ($Object.PSObject.Properties[$Name]) {
        return $Object.$Name
    }
    return $null
}

function New-AvdUserTwinLaunchSchedule {
    <#
    .SYNOPSIS
        Builds a deterministic, PII-free multi-session launch schedule for the isolated driver VM.
    .DESCRIPTION
        Enforces minimum session counts, single-session-per-driver isolation for MsRdpEx by default,
        and per-driver browser context ceilings for PlaywrightWebClient. Emits opaque integer slots only.
    .PARAMETER SessionCount
        Total number of synthetic AVD sessions to launch (1..200).
    .PARAMETER MinSessionsRequired
        Minimum number of sessions required by the test profile (1..200).
    .PARAMETER ProfileId
        Target C25 profile (multisession-density or host-logon-storm).
    .PARAMETER Transport
        Brokered AVD session transport bookend (MsRdpEx or PlaywrightWebClient).
    .PARAMETER RampIntervalSec
        Base inter-session stagger interval in seconds (0..600).
    .PARAMETER JitterPct
        Symmetric uniform jitter percentage applied to each ramp interval (0..50).
    .PARAMETER Seed
        PRNG seed for deterministic schedule generation.
    .PARAMETER DriverVmCount
        Number of isolated driver VMs assigned to this launch batch (1..100).
    .PARAMETER AllowMultiSessionSingleDriver
        Opt-in override allowing MsRdpEx to schedule more than one session per driver VM.
    .PARAMETER MaxContextsPerDriver
        Maximum concurrent Playwright Web Client contexts allowed per driver VM (1..20).
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [ValidateRange(1, 200)]
        [int]$SessionCount = 2,

        [Parameter()]
        [ValidateRange(1, 200)]
        [int]$MinSessionsRequired = 2,

        [Parameter()]
        [ValidateSet('multisession-density', 'host-logon-storm')]
        [string]$ProfileId = 'multisession-density',

        [Parameter()]
        [ValidateSet('MsRdpEx', 'PlaywrightWebClient')]
        [string]$Transport = 'MsRdpEx',

        [Parameter()]
        [ValidateRange(0, 600)]
        [double]$RampIntervalSec = 5,

        [Parameter()]
        [ValidateRange(0, 50)]
        [int]$JitterPct = 15,

        [Parameter()]
        [int]$Seed = 42,

        [Parameter()]
        [ValidateRange(1, 100)]
        [int]$DriverVmCount = 2,

        [Parameter()]
        [switch]$AllowMultiSessionSingleDriver,

        [Parameter()]
        [ValidateRange(1, 20)]
        [int]$MaxContextsPerDriver = 10
    )

    if ($SessionCount -lt $MinSessionsRequired) {
        throw "SessionCount ($SessionCount) must be >= MinSessionsRequired ($MinSessionsRequired)."
    }

    if ($Transport -eq 'MsRdpEx') {
        if ((-not $AllowMultiSessionSingleDriver) -and ($DriverVmCount -lt $SessionCount)) {
            throw "MsRdpEx enforces sessionsPerDriverVm = 1 by default: DriverVmCount ($DriverVmCount) must be >= SessionCount ($SessionCount), or pass -AllowMultiSessionSingleDriver."
        }
    } else {
        $maxSessions = $DriverVmCount * $MaxContextsPerDriver
        if ($SessionCount -gt $maxSessions) {
            throw "PlaywrightWebClient SessionCount ($SessionCount) exceeds DriverVmCount ($DriverVmCount) * MaxContextsPerDriver ($MaxContextsPerDriver) = $maxSessions."
        }
    }

    $rng = [System.Random]::new($Seed)
    $slots = [System.Collections.Generic.List[object]]::new()
    $cursorSec = 0.0

    for ($i = 0; $i -lt $SessionCount; $i++) {
        if ($i -gt 0) {
            if ($RampIntervalSec -gt 0) {
                $deltaFrac = 0.0
                if ($JitterPct -gt 0) {
                    $deltaFrac = (($rng.NextDouble() * 2.0) - 1.0) * ([double]$JitterPct / 100.0)
                }
                $step = [Math]::Max(0.0, $RampIntervalSec * (1.0 + $deltaFrac))
                $cursorSec = [Math]::Round($cursorSec + $step, 2)
            }
        }
        $driverIdx = ($i % $DriverVmCount) + 1
        $slots.Add([pscustomobject]@{
            slotIndex         = $i
            driverIndex       = $driverIdx
            scheduledDelaySec = $cursorSec
            profileId         = $ProfileId
            transport         = $Transport
        })
    }

    return $slots.ToArray()
}

function Test-AvdUserTwinRdpFile {
    <#
    .SYNOPSIS
        Validates a brokered AVD .rdp launch file for Entra SSO and zero embedded secrets or raw IP literals.
    .DESCRIPTION
        Confirms the file exists, is not a reparse point, does not exceed 65536 bytes, enables
        enablerdsaadauth:i:1, carries brokered AVD gateway/workspace markers, and excludes raw IPv4/IPv6
        full address literals and embedded password 51:b: blobs.
    .PARAMETER RdpFilePath
        Path to the .rdp file used by msrdc + MsRdpEx on the isolated driver VM.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$RdpFilePath
    )

    $errors = [System.Collections.Generic.List[string]]::new()
    $brokeredAuth = $false

    if (-not (Test-Path -LiteralPath $RdpFilePath -PathType Leaf)) {
        $errors.Add("RDP file not found: $RdpFilePath")
    } else {
        $item = Get-Item -LiteralPath $RdpFilePath -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $errors.Add("RDP file must not be a reparse point: $RdpFilePath")
        } elseif ($item.Length -gt 65536) {
            $errors.Add("RDP file exceeds 65536-byte safety limit ($($item.Length) bytes).")
        } else {
            $content = Get-Content -LiteralPath $RdpFilePath -Raw
            if ($null -eq $content) { $content = '' }

            if ($content -match '(?im)^enablerdsaadauth:i:1\s*$') {
                $brokeredAuth = $true
            } else {
                $errors.Add('RDP file must set enablerdsaadauth:i:1 for brokered Entra ID authentication.')
            }

            $hasBrokerMarker = ($content -match '(?im)^(workspace id|gatewayhostname|armpath):s:.+')
            if (-not $hasBrokerMarker) {
                $errors.Add('RDP file must include at least one brokered AVD marker (workspace id:, gatewayhostname:, or armpath:).')
            }

            if ($content -match '(?im)^full address:s:\s*(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?::\d+)?\s*$') {
                $errors.Add('RDP file must not target a raw IPv4 full address literal.')
            }
            if ($content -match '(?im)^full address:s:\s*\[?[0-9a-fA-F:]+:[0-9a-fA-F:]+\]?(?::\d+)?\s*$') {
                $errors.Add('RDP file must not target a raw IPv6 full address literal.')
            }
            if ($content -match '(?im)^password 51:b:') {
                $errors.Add('RDP file must not contain embedded password 51:b: secrets.')
            }
        }
    }

    return [pscustomobject]@{
        IsValid             = ($errors.Count -eq 0)
        BrokeredAuthEnabled = $brokeredAuth
        Errors              = $errors.ToArray()
    }
}

function Test-AvdUserTwinWebClientUrl {
    <#
    .SYNOPSIS
        Validates an AVD Web Client HTTPS URL against the target sovereign cloud allowlist.
    .DESCRIPTION
        Enforces HTTPS, rejects embedded userinfo, raw IPv4/IPv6 host literals, and query strings,
        and restricts hostnames to approved commercial, usgov, ussec, or usnat AVD Web Client /
        Windows App domains aligned with contracts/cloud-profiles.json and Microsoft Learn.
        Use -AllowMockInternalHost only for offline local lab/test mock URLs.
    .PARAMETER Url
        Candidate AVD Web Client URL.
    .PARAMETER CloudProfile
        Target cloud profile (commercial, usgov, ussec, or usnat).
    .PARAMETER AllowMockInternalHost
        Opt-in switch permitting RFC 2606 *.internal.example.com hosts for offline mock tests only.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Url,

        [Parameter()]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$CloudProfile = 'commercial',

        [Parameter()]
        [switch]$AllowMockInternalHost
    )

    $errors = [System.Collections.Generic.List[string]]::new()
    $normalized = ''

    $uri = $null
    if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$uri)) {
        $errors.Add('Web Client URL is not a valid absolute URI.')
    } else {
        if ($uri.Scheme -ine 'https') {
            $errors.Add("Web Client URL must use https:// (got '$($uri.Scheme)').")
        }
        if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
            $errors.Add('Web Client URL must not embed user:pass@ credentials.')
        }
        if (-not [string]::IsNullOrEmpty($uri.Query)) {
            $errors.Add('Web Client URL must not contain query string parameters.')
        }
        $hostName = $uri.DnsSafeHost.ToLowerInvariant()
        $parsedIp = $null
        if ([System.Net.IPAddress]::TryParse($hostName, [ref]$parsedIp)) {
            $errors.Add('Web Client URL must not use a raw IP address literal.')
        } else {
            [object[]]$allowedDomains = @(switch ($CloudProfile) {
                'commercial' {
                    @{ Domain = 'windows.cloud.microsoft'; AllowApex = $true }
                    @{ Domain = 'wvd.microsoft.com'; AllowApex = $false }
                }
                'usgov' {
                    @{ Domain = 'windows.usgovcloud.microsoft'; AllowApex = $true }
                    @{ Domain = 'wvd.azure.us'; AllowApex = $false }
                }
                'ussec' {
                    @{ Domain = 'wvd.azure.microsoft.scloud'; AllowApex = $true }
                }
                'usnat' {
                    @{ Domain = 'wvd.azure.eaglex.ic.gov'; AllowApex = $true }
                }
            })
            if ($AllowMockInternalHost) {
                $allowedDomains += @{ Domain = 'internal.example.com'; AllowApex = $false }
            }

            $matched = $false
            foreach ($rule in $allowedDomains) {
                $dom = [string]$rule.Domain
                if ([bool]$rule.AllowApex -and ($hostName -ieq $dom)) {
                    $matched = $true
                    break
                }
                $suffix = ".$dom"
                if ($hostName.EndsWith($suffix, [System.StringComparison]::OrdinalIgnoreCase) -and $hostName.Length -gt $suffix.Length) {
                    $matched = $true
                    break
                }
            }
            if (-not $matched) {
                $names = @($allowedDomains | ForEach-Object { if ($_.AllowApex) { "$($_.Domain) / *.$($_.Domain)" } else { "*.$($_.Domain)" } })
                $errors.Add("Web Client host '$hostName' is not allowlisted for cloud profile '$CloudProfile' ($($names -join ', ')).")
            }
        }
        if ($errors.Count -eq 0) {
            $normalized = $uri.GetLeftPart([System.UriPartial]::Path)
        }
    }

    return [pscustomobject]@{
        IsValid       = ($errors.Count -eq 0)
        NormalizedUrl = $normalized
        Errors        = $errors.ToArray()
    }
}

function Merge-AvdUserTwinSessionResults {
    <#
    .SYNOPSIS
        Aggregates per-session avd-benchmark-measured/v1 outputs into one leak-scanned C25 v2 batch artifact.
    .DESCRIPTION
        Validates schema, generator kind, persona, manifestCommit, and unique sessionId across all
        per-session inputs without emitting raw session identifiers. Pools actionLatencyMs and
        inputDelayMs with exact-hf7 quantiles, applies ADR 0059 right-censoring tail omission
        (omits p95 when timeout rate > 5% and p99 when timeout rate > 1%), optionally folds driver
        launch metrics (timeToConnectMs, connectionFailureRatePct) and sessionsPerVcpuTested, and
        fails closed on leak scanning.
    .PARAMETER SessionResults
        Array of avd-benchmark-measured/v1 objects (hashtables or PSCustomObjects) or JSON file paths.
    .PARAMETER MinSessionsRequired
        Minimum number of distinct sessions required to form a valid aggregate (default 2).
    .PARAMETER ProfileId
        Target C25 profile identifier (multisession-density or host-logon-storm).
    .PARAMETER LaunchResults
        Optional array of driver-VM slot launch results ({ slotIndex, succeeded, timedOut, durationMs }).
    .PARAMETER LaunchTimeoutSec
        Wall-clock launch timeout in seconds used for right-censoring timed-out launches.
    .PARAMETER SampleHostsCount
        Number of SUT session hosts tested in this batch.
    .PARAMETER HostVcpuCount
        vCPUs per SUT session host (when > 0, emits sessionsPerVcpuTested).
    .PARAMETER WindowHours
        Measurement window duration in hours.
    .PARAMETER TwinVersion
        Optional override for extensions.generator.version.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$SessionResults,

        [Parameter()]
        [ValidateRange(1, 200)]
        [int]$MinSessionsRequired = 2,

        [Parameter()]
        [ValidateSet('multisession-density', 'host-logon-storm')]
        [string]$ProfileId = 'multisession-density',

        [Parameter()]
        [AllowEmptyCollection()]
        [object[]]$LaunchResults = @(),

        [Parameter()]
        [ValidateRange(1, 600)]
        [double]$LaunchTimeoutSec = 120,

        [Parameter()]
        [ValidateRange(1, 10000)]
        [int]$SampleHostsCount = 1,

        [Parameter()]
        [ValidateRange(0, 512)]
        [int]$HostVcpuCount = 0,

        [Parameter()]
        [ValidateRange(0.01, 168)]
        [double]$WindowHours = 1,

        [Parameter()]
        [string]$TwinVersion = ''
    )

    if ($null -eq $SessionResults -or $SessionResults.Count -lt $MinSessionsRequired) {
        $got = if ($null -eq $SessionResults) { 0 } else { $SessionResults.Count }
        throw "Merge requires at least $MinSessionsRequired session results (got $got)."
    }

    $parsed = [System.Collections.Generic.List[object]]::new()
    $seenSessionIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($entry in $SessionResults) {
        $obj = $entry
        if ($entry -is [string]) {
            if (-not (Test-Path -LiteralPath $entry -PathType Leaf)) {
                throw "Session result file not found: $entry"
            }
            $item = Get-Item -LiteralPath $entry -Force
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Session result file must not be a reparse point: $entry"
            }
            $obj = Get-Content -LiteralPath $entry -Raw | ConvertFrom-Json
        }
        if ($null -eq $obj) {
            throw 'Session result entry must not be null.'
        }

        $schema = [string](Get-LauncherPropValue -Object $obj -Name 'schema')
        if ($schema -ne 'avd-benchmark-measured/v1') {
            throw "Unsupported session result schema '$schema' (expected 'avd-benchmark-measured/v1')."
        }

        $ext = Get-LauncherPropValue -Object $obj -Name 'extensions'
        $gen = if ($null -ne $ext) { Get-LauncherPropValue -Object $ext -Name 'generator' } else { $null }
        $genKind = if ($null -ne $gen) { [string](Get-LauncherPropValue -Object $gen -Name 'kind') } else { '' }
        if ($genKind -ne 'user-twin') {
            throw "Session result extensions.generator.kind must be 'user-twin' (got '$genKind')."
        }

        $sidVal = Get-LauncherPropValue -Object $obj -Name 'sessionId'
        if ($null -ne $sidVal -and (-not [string]::IsNullOrWhiteSpace([string]$sidVal))) {
            $sidStr = [string]$sidVal
            if (-not $seenSessionIds.Add($sidStr)) {
                throw 'Duplicate sessionId detected across session results; each session must be unique.'
            }
        }

        $parsed.Add($obj)
    }

    $first = $parsed[0]
    $persona = [string](Get-LauncherPropValue -Object $first -Name 'workloadClass')
    if ($script:LauncherAllowedPersonas -notcontains $persona) {
        throw "Invalid persona workloadClass '$persona'."
    }
    $manifestCommit = [string](Get-LauncherPropValue -Object $first -Name 'manifestCommit')
    if ($manifestCommit -notmatch '^[0-9a-f]{40}$') {
        throw "Invalid manifestCommit '$manifestCommit' (expected 40-char lowercase hex SHA)."
    }

    $resolvedVersion = $TwinVersion
    if ([string]::IsNullOrWhiteSpace($resolvedVersion)) {
        $firstExt = Get-LauncherPropValue -Object $first -Name 'extensions'
        $firstGen = if ($null -ne $firstExt) { Get-LauncherPropValue -Object $firstExt -Name 'generator' } else { $null }
        $v = if ($null -ne $firstGen) { [string](Get-LauncherPropValue -Object $firstGen -Name 'version') } else { '' }
        $resolvedVersion = if ([string]::IsNullOrWhiteSpace($v)) { '9.9.2' } else { $v }
    }

    $totalSteps = 0
    $totalCensored = 0
    $weightedSuccess = 0.0
    $actionMin = [double]::PositiveInfinity
    $actionMax = [double]::NegativeInfinity
    $censoredLowerBound = [double]::PositiveInfinity
    $maxStepTimeoutSec = 0.0
    $actionRepSamples = [System.Collections.Generic.List[double]]::new()

    $inputTotalN = 0
    $inputP50Samples = [System.Collections.Generic.List[double]]::new()
    $inputP95Samples = [System.Collections.Generic.List[double]]::new()
    $inputMax = [double]::NegativeInfinity

    $dailyCapTruncated = $false
    $ingestionFlushComplete = $true
    $allLogsUsed = $true

    foreach ($obj in $parsed) {
        $p = [string](Get-LauncherPropValue -Object $obj -Name 'workloadClass')
        if ($p -ne $persona) {
            throw "Mismatched persona workloadClass across sessions (expected '$persona', got '$p')."
        }
        $mc = [string](Get-LauncherPropValue -Object $obj -Name 'manifestCommit')
        if ($mc -ne $manifestCommit) {
            throw "Mismatched manifestCommit across sessions (expected '$manifestCommit', got '$mc')."
        }

        $ti = Get-LauncherPropValue -Object $obj -Name 'telemetryIntegrity'
        if ($null -ne $ti) {
            if ([bool](Get-LauncherPropValue -Object $ti -Name 'dailyCapTruncated')) { $dailyCapTruncated = $true }
            $ifc = Get-LauncherPropValue -Object $ti -Name 'ingestionFlushComplete'
            if ($null -ne $ifc -and (-not [bool]$ifc)) { $ingestionFlushComplete = $false }
            $alu = Get-LauncherPropValue -Object $ti -Name 'allLogsUsed'
            if ($null -ne $alu -and (-not [bool]$alu)) { $allLogsUsed = $false }
        } else {
            $allLogsUsed = $false
        }

        $metrics = Get-LauncherPropValue -Object $obj -Name 'metrics'
        if ($null -eq $metrics) {
            throw 'Session result is missing metrics object.'
        }

        $act = Get-LauncherPropValue -Object $metrics -Name 'actionLatencyMs'
        if ($null -eq $act) {
            throw 'Session result is missing metrics.actionLatencyMs.'
        }
        $n = [int](Get-LauncherPropValue -Object $act -Name 'n')
        if ($n -lt 1) {
            throw 'Session actionLatencyMs.n must be >= 1.'
        }
        $cCountRaw = Get-LauncherPropValue -Object $act -Name 'censoredCount'
        $cCount = if ($null -ne $cCountRaw) { [int]$cCountRaw } else { 0 }
        $totalSteps += $n
        $totalCensored += $cCount

        $srRaw = Get-LauncherPropValue -Object $metrics -Name 'stepSuccessRatePct'
        $sr = if ($null -ne $srRaw) { [double]$srRaw } else { 100.0 }
        $weightedSuccess += ($sr * $n)

        $lbRaw = Get-LauncherPropValue -Object $act -Name 'censoredLowerBound'
        if ($null -ne $lbRaw) {
            $lb = [double]$lbRaw
            if ($lb -lt $censoredLowerBound) { $censoredLowerBound = $lb }
        }
        $toRaw = Get-LauncherPropValue -Object $act -Name 'stepTimeoutSec'
        if ($null -ne $toRaw) {
            $to = [double]$toRaw
            if ($to -gt $maxStepTimeoutSec) { $maxStepTimeoutSec = $to }
        }

        $minRaw = Get-LauncherPropValue -Object $act -Name 'min'
        $maxRaw = Get-LauncherPropValue -Object $act -Name 'max'
        $p10Raw = Get-LauncherPropValue -Object $act -Name 'p10'
        $p50Raw = Get-LauncherPropValue -Object $act -Name 'p50'
        $p90Raw = Get-LauncherPropValue -Object $act -Name 'p90'
        $p95Raw = Get-LauncherPropValue -Object $act -Name 'p95'
        $p99Raw = Get-LauncherPropValue -Object $act -Name 'p99'

        foreach ($cand in @($minRaw, $p10Raw, $p50Raw, $p90Raw, $p95Raw, $p99Raw, $maxRaw)) {
            if ($null -ne $cand) {
                $actionRepSamples.Add([double]$cand)
            }
        }
        if ($null -ne $minRaw -and [double]$minRaw -lt $actionMin) { $actionMin = [double]$minRaw }
        if ($null -ne $maxRaw -and [double]$maxRaw -gt $actionMax) { $actionMax = [double]$maxRaw }

        $inp = Get-LauncherPropValue -Object $metrics -Name 'inputDelayMs'
        if ($null -ne $inp) {
            $inN = [int](Get-LauncherPropValue -Object $inp -Name 'n')
            if ($inN -ge 1) {
                $inputTotalN += $inN
                $inP50 = Get-LauncherPropValue -Object $inp -Name 'p50'
                $inP95 = Get-LauncherPropValue -Object $inp -Name 'p95'
                $inP99 = Get-LauncherPropValue -Object $inp -Name 'p99'
                $inMax = Get-LauncherPropValue -Object $inp -Name 'max'
                if ($null -ne $inP50) { $inputP50Samples.Add([double]$inP50) }
                if ($null -ne $inP95) { $inputP95Samples.Add([double]$inP95) }
                foreach ($im in @($inMax, $inP99, $inP95)) {
                    if ($null -ne $im -and [double]$im -gt $inputMax) { $inputMax = [double]$im }
                }
            }
        }
    }

    if ($actionRepSamples.Count -eq 0) {
        throw 'Session results contained zero actionLatencyMs quantile values to aggregate.'
    }

    $repArr = $actionRepSamples.ToArray()
    if ([double]::IsInfinity($actionMin)) { $actionMin = ($repArr | Measure-Object -Minimum).Minimum }
    if ([double]::IsInfinity($actionMax)) { $actionMax = ($repArr | Measure-Object -Maximum).Maximum }
    if ([double]::IsInfinity($censoredLowerBound)) {
        $censoredLowerBound = if ($maxStepTimeoutSec -gt 0) { [Math]::Round($maxStepTimeoutSec * 1000.0, 1) } else { [Math]::Round($actionMax, 1) }
    }

    $successRatePct = [Math]::Round($weightedSuccess / [double]$totalSteps, 1)
    $timeoutRatePct = [Math]::Round(([double]$totalCensored / [double]$totalSteps) * 100.0, 1)

    $actionDist = [ordered]@{
        n                  = [int]$totalSteps
        quantileMethod     = 'exact-hf7'
        censoredCount      = [int]$totalCensored
        censoredLowerBound = [Math]::Round($censoredLowerBound, 1)
        min                = [Math]::Round($actionMin, 1)
        p50                = Get-LauncherPercentile -Samples $repArr -Percentile 50 -Digits 1
        p90                = Get-LauncherPercentile -Samples $repArr -Percentile 90 -Digits 1
    }
    if ($maxStepTimeoutSec -gt 0) {
        $actionDist['stepTimeoutSec'] = [Math]::Round($maxStepTimeoutSec, 1)
    }
    if ($timeoutRatePct -le 5.0) {
        $actionDist['p95'] = Get-LauncherPercentile -Samples $repArr -Percentile 95 -Digits 1
    }
    if ($timeoutRatePct -le 1.0) {
        $actionDist['p99'] = Get-LauncherPercentile -Samples $repArr -Percentile 99 -Digits 1
    }
    $actionDist['max'] = [Math]::Round($actionMax, 1)

    $mergedMetrics = [ordered]@{
        actionLatencyMs    = $actionDist
        stepSuccessRatePct = $successRatePct
        stepTimeoutRatePct = $timeoutRatePct
    }

    if ($inputTotalN -ge 1 -and $inputP50Samples.Count -ge 1) {
        $inpDist = [ordered]@{
            n              = [int]$inputTotalN
            quantileMethod = 'exact-hf7'
            p50            = Get-LauncherPercentile -Samples $inputP50Samples.ToArray() -Percentile 50 -Digits 1
        }
        if ($inputP95Samples.Count -ge 1) {
            $inpDist['p95'] = Get-LauncherPercentile -Samples $inputP95Samples.ToArray() -Percentile 95 -Digits 1
        }
        if (-not [double]::IsInfinity($inputMax)) {
            $inpDist['max'] = [Math]::Round($inputMax, 1)
        }
        $mergedMetrics['inputDelayMs'] = $inpDist
    }

    $connFailureRatePct = 0.0
    if ($null -ne $LaunchResults -and $LaunchResults.Count -gt 0) {
        $launchDurations = [System.Collections.Generic.List[double]]::new()
        $launchFailed = 0
        $launchTimedOut = 0
        $launchLowerBoundMs = [Math]::Round($LaunchTimeoutSec * 1000.0, 1)
        foreach ($lr in $LaunchResults) {
            $lrTimedOut = [bool](Get-LauncherPropValue -Object $lr -Name 'timedOut')
            $lrOk = [bool](Get-LauncherPropValue -Object $lr -Name 'succeeded')
            $lrDurRaw = Get-LauncherPropValue -Object $lr -Name 'durationMs'
            if ($lrTimedOut) {
                $launchTimedOut++
                $launchFailed++
                $launchDurations.Add($launchLowerBoundMs)
            } else {
                if (-not $lrOk) { $launchFailed++ }
                $dVal = if ($null -ne $lrDurRaw) { [Math]::Max(0.0, [double]$lrDurRaw) } else { 0.0 }
                $launchDurations.Add([Math]::Round($dVal, 1))
            }
        }
        $lArr = $launchDurations.ToArray()
        $lSorted = @($lArr | Sort-Object)
        $launchTimeoutRatePct = [Math]::Round(([double]$launchTimedOut / [double]$lArr.Count) * 100.0, 1)
        $connFailureRatePct = [Math]::Round(([double]$launchFailed / [double]$lArr.Count) * 100.0, 1)

        $ttcDist = [ordered]@{
            n                  = [int]$lArr.Count
            quantileMethod     = 'exact-hf7'
            censoredCount      = [int]$launchTimedOut
            censoredLowerBound = $launchLowerBoundMs
            stepTimeoutSec     = [Math]::Round($LaunchTimeoutSec, 1)
            min                = [Math]::Round([double]$lSorted[0], 1)
            p50                = Get-LauncherPercentile -Samples $lSorted -Percentile 50 -Digits 1
            p90                = Get-LauncherPercentile -Samples $lSorted -Percentile 90 -Digits 1
        }
        if ($launchTimeoutRatePct -le 5.0) {
            $ttcDist['p95'] = Get-LauncherPercentile -Samples $lSorted -Percentile 95 -Digits 1
        }
        if ($launchTimeoutRatePct -le 1.0) {
            $ttcDist['p99'] = Get-LauncherPercentile -Samples $lSorted -Percentile 99 -Digits 1
        }
        $ttcDist['max'] = [Math]::Round([double]$lSorted[$lSorted.Count - 1], 1)

        $mergedMetrics['timeToConnectMs'] = $ttcDist
        $mergedMetrics['connectionFailureRatePct'] = $connFailureRatePct
    }

    if ($HostVcpuCount -gt 0) {
        $mergedMetrics['sessionsPerVcpuTested'] = [Math]::Round([double]$parsed.Count / ([double]$SampleHostsCount * [double]$HostVcpuCount), 2)
    }

    if ($ProfileId -eq 'host-logon-storm') {
        $gate = 'insufficient'
    } else {
        $hasInputDelay = $mergedMetrics.Contains('inputDelayMs')
        $inpDistCheck = if ($hasInputDelay) { $mergedMetrics['inputDelayMs'] } else { $null }
        if ((-not $hasInputDelay) -or ([int]$inpDistCheck['n'] -lt 20) -or ($WindowHours -lt 0.25) -or (-not $inpDistCheck.Contains('p95')) -or ($null -eq $inpDistCheck['p95'])) {
            $gate = 'insufficient'
        } elseif ([double]$inpDistCheck['p95'] -gt 100.0) {
            $gate = 'fail'
        } else {
            $gate = 'pass'
        }
    }

    $defaultClaims = if ($ProfileId -eq 'host-logon-storm') {
        @([ordered]@{ claim = 'ref:fslogix-prerequisites#exclusion-scope'; observation = 'obs:fslogix-exclusions-partial'; verdict = 'extends' })
    } else {
        @([ordered]@{ claim = 'ref:session-host-sizing#multisession-vcpu-range'; observation = 'obs:sizing-floor-not-measured'; verdict = 'extends' })
    }

    $aggregate = [ordered]@{
        schema              = 'avd-benchmark-measured/v1'
        profileId           = $ProfileId
        source              = 'sandbox'
        workloadClass       = $persona
        manifestCommit      = $manifestCommit
        sampleHostsCount    = [int]$SampleHostsCount
        sampleSessionsCount = [int]$parsed.Count
        windowHours         = [double]$WindowHours
        gate                = $gate
        extensions          = [ordered]@{
            generator = [ordered]@{
                kind    = 'user-twin'
                version = $resolvedVersion
                persona = $persona
            }
        }
        telemetryIntegrity  = [ordered]@{
            dailyCapTruncated      = $dailyCapTruncated
            ingestionFlushComplete = $ingestionFlushComplete
            allLogsUsed            = $allLogsUsed
        }
        metrics             = $mergedMetrics
        claims              = @($defaultClaims)
    }

    $jsonText = $aggregate | ConvertTo-Json -Depth 10
    Assert-LauncherNoLeaks -Text $jsonText -Label 'merged user-twin measured output'

    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $schemaPath = Join-Path $repoRoot 'contracts' 'benchmark-result.schema.json'
    if (-not (Test-Path -LiteralPath $schemaPath -PathType Leaf)) {
        throw "Pinned closed schema not found: $schemaPath"
    }
    $schemaObj = Get-Content -LiteralPath $schemaPath -Raw | ConvertFrom-Json
    $allowedMetricProps = @($schemaObj.properties.metrics.properties.PSObject.Properties.Name)
    foreach ($mk in $mergedMetrics.Keys) {
        if ($allowedMetricProps -notcontains [string]$mk) {
            throw "Merged metric '$mk' is not permitted by closed schema contracts/benchmark-result.schema.json."
        }
    }

    $c25Projection = [ordered]@{
        schema             = 'avd-benchmark-result/v2'
        id                 = 'bm-20261228-user-twin-merge-check'
        date               = '2026-12-28'
        source             = 'sandbox'
        tier               = 'synthetic'
        extensions         = $aggregate['extensions']
        experiment         = [ordered]@{
            maturity             = 'pilot'
            batchId              = 'avd-bm-batch-merge'
            runRecordRef         = "avd-benchmark@$manifestCommit#merge-check"
            rawArtifactSha256    = ('0' * 64)
            lifecycleAttestation = [ordered]@{
                tornDownClean      = $false
                residualMetersZero = $false
                goBatchApproved    = $false
                tPlus3Reconciled   = $false
            }
        }
        telemetryIntegrity = $aggregate['telemetryIntegrity']
        profile            = [ordered]@{
            id               = $ProfileId
            version          = '1.0.0'
            workloadClass    = $persona
            assessCommit     = $manifestCommit
            benchmarkCommit  = $manifestCommit
            manifestCommit   = $manifestCommit
            predicatesSha256 = ('0' * 64)
        }
        environment        = [ordered]@{
            vmSku              = 'Standard_D2as_v6'
            vcpu               = 2
            memoryGiB          = 8
            osDiskType         = 'Premium_LRS'
            joinType           = 'entra-joined'
            sampleHostsBand    = '1-2'
            sampleSessionsBand = '1-2'
            windowHours        = [double]$WindowHours
        }
        metrics            = $mergedMetrics
        verdict            = [ordered]@{
            experienceGate = $gate
            claims         = @($defaultClaims)
        }
    }
    $projJson = $c25Projection | ConvertTo-Json -Depth 12
    $null = $projJson | Test-Json -SchemaFile $schemaPath -ErrorAction Stop

    return $aggregate
}

Export-ModuleMember -Function @(
    'New-AvdUserTwinLaunchSchedule',
    'Test-AvdUserTwinRdpFile',
    'Test-AvdUserTwinWebClientUrl',
    'Merge-AvdUserTwinSessionResults',
    'Assert-LauncherNoLeaks'
)
