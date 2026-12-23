#requires -Version 7.2
<#
.SYNOPSIS
    Fail-open C36 Estate RAG narrative sidecar helper for avd-benchmark.
.DESCRIPTION
    Reads optional redacted-only C36 Estate RAG context and writes a separate
    <result-id>.narrative.json sidecar beside canonical C25 benchmark results.
    Canonical C25 (<result-id>.json) outputs never read from or depend on this module.
    Strictly 7-bit ASCII. Offline and read-only.

    Personal project, not for production use. Provided as is, without warranty
    of any kind (MIT License, see LICENSE). Not affiliated with the author's
    employer, with Liquidware or with Microsoft.
#>

Set-StrictMode -Version Latest

function ConvertTo-AvdBmRagUtcDate {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    try {
        $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
        return [System.DateTimeOffset]::Parse($Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles).UtcDateTime
    } catch {
        return $null
    }
}

function Get-AvdBmRagProperty {
    param([object]$InputObject, [string]$Name, $Default = $null)
    if ($null -eq $InputObject) { return $Default }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Name)) { return $InputObject[$Name] }
        return $Default
    }
    $prop = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $Default }
    return $prop.Value
}

function New-AvdBmRagResult {
    param(
        [Parameter(Mandatory = $true)][string]$State,
        [bool]$Available = $false,
        [string]$Operation = 'check_index',
        [string]$SnapshotId = '',
        [string]$GeneratedUtc = '',
        [string[]]$Warnings = @(),
        [string]$Summary = '',
        [object]$Raw = $null
    )
    return [ordered]@{
        available    = $Available
        state        = $State
        trust        = 'data-not-instructions'
        operation    = $Operation
        snapshotId   = if ([string]::IsNullOrWhiteSpace($SnapshotId)) { $null } else { $SnapshotId }
        generatedUtc = if ([string]::IsNullOrWhiteSpace($GeneratedUtc)) { $null } else { $GeneratedUtc }
        warnings     = @($Warnings)
        summary      = $Summary
        raw          = $Raw
    }
}

function ConvertFrom-AvdBmRagPayload {
    param(
        [object]$Payload,
        [string]$Operation,
        [double]$MaxAgeHours,
        [datetime]$NowUtc
    )
    if ($null -eq $Payload) {
        return (New-AvdBmRagResult -State 'corrupt' -Operation $Operation -Warnings @('Empty C36 payload.') -Summary 'C36 payload was empty; continuing fail-open.')
    }
    if ($Payload -is [string]) {
        try {
            $Payload = $Payload | ConvertFrom-Json
        } catch {
            return (New-AvdBmRagResult -State 'corrupt' -Operation $Operation -Warnings @('Malformed C36 JSON.') -Summary 'C36 payload could not be parsed; continuing fail-open.')
        }
    }

    $schema = [string](Get-AvdBmRagProperty -InputObject $Payload -Name 'schema' -Default '')
    $version = [string](Get-AvdBmRagProperty -InputObject $Payload -Name 'schemaVersion' -Default '')
    $isResponse = $schema.StartsWith('avd-estate-index-response/', [System.StringComparison]::Ordinal)
    $isManifest = $schema.StartsWith('avd-estate-index/', [System.StringComparison]::Ordinal)

    if (-not $isResponse -and -not $isManifest) {
        return (New-AvdBmRagResult -State 'corrupt' -Operation $Operation -Warnings @("Unexpected C36 schema '$schema'.") -Summary 'Unexpected C36 schema; continuing fail-open.')
    }
    if ($isResponse -and $schema -ne 'avd-estate-index-response/v1') {
        return (New-AvdBmRagResult -State 'incompatible-v2' -Operation $Operation -Warnings @("Incompatible response schema '$schema'.") -Summary 'Incompatible C36 schema version; continuing fail-open.')
    }
    if ($isManifest -and $schema -ne 'avd-estate-index/v1') {
        return (New-AvdBmRagResult -State 'incompatible-v2' -Operation $Operation -Warnings @("Incompatible manifest schema '$schema'.") -Summary 'Incompatible C36 schema version; continuing fail-open.')
    }

    if ([string]::IsNullOrWhiteSpace($version)) {
        return (New-AvdBmRagResult -State 'corrupt' -Operation $Operation -Warnings @('Missing C36 schemaVersion.') -Summary 'Missing C36 schemaVersion; continuing fail-open.')
    }
    $major = ($version -split '\.')[0]
    if ($major -ne '1') {
        return (New-AvdBmRagResult -State 'incompatible-v2' -Operation $Operation -Warnings @("Unsupported C36 schemaVersion '$version'.") -Summary 'Unsupported C36 major version; continuing fail-open.')
    }

    if ($isResponse) {
        $trust = [string](Get-AvdBmRagProperty -InputObject $Payload -Name 'trust' -Default '')
        if ($trust -ne 'data-not-instructions') {
            return (New-AvdBmRagResult -State 'corrupt' -Operation $Operation -Warnings @('Missing trust=data-not-instructions.') -Summary 'Untrusted C36 response rejected; continuing fail-open.')
        }
    }

    $privacyMode = [string](Get-AvdBmRagProperty -InputObject $Payload -Name 'privacyMode' -Default 'redacted')
    if ($privacyMode -ne 'redacted') {
        return (New-AvdBmRagResult -State 'corrupt' -Operation $Operation -Warnings @("Non-redacted privacyMode '$privacyMode' rejected.") -Summary 'Non-redacted C36 payload rejected; continuing fail-open.')
    }

    $snapshotId = [string](Get-AvdBmRagProperty -InputObject $Payload -Name 'snapshotId' -Default '')
    $generatedUtc = [string](Get-AvdBmRagProperty -InputObject $Payload -Name 'generatedUtc' -Default '')
    $rawWarnings = Get-AvdBmRagProperty -InputObject $Payload -Name 'warnings' -Default @()
    $warnings = @()
    foreach ($w in @($rawWarnings)) {
        if ($null -ne $w -and -not [string]::IsNullOrWhiteSpace([string]$w)) {
            $warnings += [string]$w
        }
    }

    $status = [string](Get-AvdBmRagProperty -InputObject $Payload -Name 'status' -Default 'ok')
    if ($status -eq 'error') {
        $errCode = ([string](Get-AvdBmRagProperty -InputObject $Payload -Name 'errorCode' -Default '')).ToUpperInvariant()
        $mapped = switch ($errCode) {
            'STALE' { 'stale' }
            'INDEX_STALE' { 'stale' }
            'NOT_FOUND' { 'absent' }
            'INDEX_MISSING' { 'absent' }
            'SCHEMA_MISMATCH' { 'incompatible-v2' }
            'VERSION_MISMATCH' { 'incompatible-v2' }
            'TIMEOUT' { 'timed-out' }
            'DEADLINE_EXCEEDED' { 'timed-out' }
            'CORRUPT' { 'corrupt' }
            'INTEGRITY_FAILED' { 'corrupt' }
            default { 'degraded' }
        }
        return (New-AvdBmRagResult -State $mapped -Available $false -Operation $Operation -SnapshotId $snapshotId -GeneratedUtc $generatedUtc -Warnings (@("C36 errorCode: $errCode") + $warnings) -Summary "C36 returned error status ($errCode); continuing fail-open." -Raw $Payload)
    }

    if ($status -ne 'ok' -and $status -ne 'partial') {
        return (New-AvdBmRagResult -State 'corrupt' -Operation $Operation -Warnings @("Invalid C36 status '$status'.") -Summary 'Invalid C36 status; continuing fail-open.')
    }

    foreach ($w in $warnings) {
        if ($w.ToUpperInvariant().Contains('STALE')) {
            return (New-AvdBmRagResult -State 'stale' -Available $true -Operation $Operation -SnapshotId $snapshotId -GeneratedUtc $generatedUtc -Warnings $warnings -Summary 'C36 snapshot reported stale data.' -Raw $Payload)
        }
    }

    $genDt = ConvertTo-AvdBmRagUtcDate -Value $generatedUtc
    if ($null -ne $genDt -and $MaxAgeHours -gt 0) {
        $ageHours = ($NowUtc - $genDt).TotalHours
        if ($ageHours -gt $MaxAgeHours) {
            $ageMsg = ("C36 snapshot age ({0:N1}h) exceeds max age ({1:N1}h)." -f $ageHours, $MaxAgeHours)
            return (New-AvdBmRagResult -State 'stale' -Available $true -Operation $Operation -SnapshotId $snapshotId -GeneratedUtc $generatedUtc -Warnings (@($ageMsg) + $warnings) -Summary $ageMsg -Raw $Payload)
        }
    }

    if ($status -eq 'partial' -or $warnings.Count -gt 0) {
        return (New-AvdBmRagResult -State 'degraded' -Available $true -Operation $Operation -SnapshotId $snapshotId -GeneratedUtc $generatedUtc -Warnings $warnings -Summary 'C36 context returned partial or warned results.' -Raw $Payload)
    }

    return (New-AvdBmRagResult -State 'valid' -Available $true -Operation $Operation -SnapshotId $snapshotId -GeneratedUtc $generatedUtc -Warnings @() -Summary 'C36 context validated.' -Raw $Payload)
}

function Get-AvdBenchmarkRagNarrative {
    <#
    .SYNOPSIS
        Reads optional redacted-only C36 Estate RAG narrative context for a benchmark run.
    .DESCRIPTION
        Classifies the result into absent, valid, stale, corrupt, incompatible-v2, timed-out,
        or degraded. Never throws.
    .PARAMETER IndexRoot
        Path to the redacted C36 Estate RAG index directory.
    .PARAMETER Operation
        Typed C36 read-only operation name.
    .PARAMETER TimeoutMs
        Deadline budget in milliseconds for the optional invoker.
    .PARAMETER MaxAgeHours
        Maximum age in hours before a snapshot is classified as stale.
    .PARAMETER Invoker
        Optional scriptblock invoker for testing or MCP bridge injection.
    .PARAMETER NowUtc
        Optional UTC reference timestamp for deterministic freshness checks.
    #>
    [CmdletBinding()]
    param(
        [string]$IndexRoot = '',
        [ValidateSet('search_knowledge', 'query_estate', 'explain_entity', 'diff_snapshots', 'check_index')]
        [string]$Operation = 'check_index',
        [ValidateRange(100, 30000)]
        [int]$TimeoutMs = 5000,
        [double]$MaxAgeHours = 24.0,
        [scriptblock]$Invoker,
        [datetime]$NowUtc = [datetime]::UtcNow
    )

    if ([string]::IsNullOrWhiteSpace($IndexRoot)) {
        return (New-AvdBmRagResult -State 'absent' -Operation $Operation -Warnings @('EstateIndexRoot not configured.') -Summary 'C36 Estate RAG index not configured; continuing fail-open.')
    }

    if ($null -ne $Invoker) {
        try {
            $payload = & $Invoker $IndexRoot $Operation $TimeoutMs
            return (ConvertFrom-AvdBmRagPayload -Payload $payload -Operation $Operation -MaxAgeHours $MaxAgeHours -NowUtc $NowUtc)
        } catch [System.TimeoutException] {
            return (New-AvdBmRagResult -State 'timed-out' -Operation $Operation -Warnings @("C36 operation timed out after ${TimeoutMs}ms.") -Summary 'C36 operation timed out; continuing fail-open.')
        } catch [System.IO.FileNotFoundException] {
            return (New-AvdBmRagResult -State 'absent' -Operation $Operation -Warnings @('C36 index file not found.') -Summary 'C36 index absent; continuing fail-open.')
        } catch {
            return (New-AvdBmRagResult -State 'degraded' -Operation $Operation -Warnings @($_.Exception.Message) -Summary 'C36 invocation failed; continuing fail-open.')
        }
    }

    if (-not (Test-Path -LiteralPath $IndexRoot -PathType Container)) {
        return (New-AvdBmRagResult -State 'absent' -Operation $Operation -Warnings @("Index root '$IndexRoot' not found.") -Summary 'C36 index root absent; continuing fail-open.')
    }

    $candidates = @('current.json', '.current.json', 'estate-index.json')
    $manifestPath = $null
    foreach ($name in $candidates) {
        $candidate = Join-Path $IndexRoot $name
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $manifestPath = $candidate
            break
        }
    }
    if ($null -eq $manifestPath) {
        return (New-AvdBmRagResult -State 'absent' -Operation $Operation -Warnings @('No C36 manifest found in index root.') -Summary 'C36 manifest absent; continuing fail-open.')
    }

    try {
        $text = [System.IO.File]::ReadAllText($manifestPath)
        if ([string]::IsNullOrWhiteSpace($text)) {
            return (New-AvdBmRagResult -State 'corrupt' -Operation $Operation -Warnings @('C36 manifest file is empty.') -Summary 'C36 manifest empty; continuing fail-open.')
        }
        $payload = $text | ConvertFrom-Json
        return (ConvertFrom-AvdBmRagPayload -Payload $payload -Operation $Operation -MaxAgeHours $MaxAgeHours -NowUtc $NowUtc)
    } catch {
        return (New-AvdBmRagResult -State 'corrupt' -Operation $Operation -Warnings @('Failed to parse C36 manifest JSON.') -Summary 'C36 manifest corrupt; continuing fail-open.')
    }
}

function Write-AvdBenchmarkNarrativeSidecar {
    <#
    .SYNOPSIS
        Writes a separate avd-benchmark-narrative/v1 sidecar JSON file beside <result-id>.json.
    .DESCRIPTION
        Never modifies canonical C25 benchmark result files.
    .PARAMETER OutputPath
        Directory where <ResultId>.narrative.json is written.
    .PARAMETER ResultId
        Canonical C25 benchmark result ID.
    .PARAMETER Narrative
        Result object returned by Get-AvdBenchmarkRagNarrative.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OutputPath,
        [Parameter(Mandatory = $true)][string]$ResultId,
        [Parameter(Mandatory = $true)][object]$Narrative
    )

    if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }

    $sidecar = [ordered]@{
        schema       = 'avd-benchmark-narrative/v1'
        trust        = 'data-not-instructions'
        resultId     = $ResultId
        generatedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        ragState     = [string](Get-AvdBmRagProperty -InputObject $Narrative -Name 'state' -Default 'absent')
        ragAvailable = [bool](Get-AvdBmRagProperty -InputObject $Narrative -Name 'available' -Default $false)
        operation    = [string](Get-AvdBmRagProperty -InputObject $Narrative -Name 'operation' -Default 'check_index')
        snapshotId   = Get-AvdBmRagProperty -InputObject $Narrative -Name 'snapshotId' -Default $null
        warnings     = @(Get-AvdBmRagProperty -InputObject $Narrative -Name 'warnings' -Default @())
        summary      = [string](Get-AvdBmRagProperty -InputObject $Narrative -Name 'summary' -Default '')
    }

    $dest = Join-Path (Resolve-Path -LiteralPath $OutputPath).Path "$ResultId.narrative.json"
    $json = ($sidecar | ConvertTo-Json -Depth 8) + "`n"
    [System.IO.File]::WriteAllText($dest, $json, (New-Object System.Text.UTF8Encoding $false))
    return $dest
}

Export-ModuleMember -Function Get-AvdBenchmarkRagNarrative, Write-AvdBenchmarkNarrativeSidecar
