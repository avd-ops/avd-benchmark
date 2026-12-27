#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Builds an air-gapped offline avd-benchmark artifact bundle for Azure/FederalAVD lab staging.
.DESCRIPTION
    Copies guest installer, RPA helper, cloud profiles, scenarios, optional User Digital Twin templates,
    and any operator-supplied pre-staged binaries into OutputPath and writes a verified manifest.sha256.json
    compatible with Test-AvdV2ManifestProvenance.
    Refuses proprietary Outlook Redemption and freeware AutoItX binaries by default so public bundles remain MIT-only.
.PARAMETER OutputPath
    Destination directory where the offline bundle and manifest.sha256.json are written.
.PARAMETER AdditionalBinaryPaths
    Optional array of pre-staged binary file paths to include under bin/ in the bundle.
.PARAMETER IncludeUserTwinTemplates
    Includes templates/user-twin/*.json and contracts/user-twin-*.schema.json in the generated offline bundle.
.PARAMETER AllowExternalByoRedemption
    Allows operator-supplied Redemption.dll or Redemption64.dll in AdditionalBinaryPaths for licensed external labs only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OutputPath,

    [Parameter()]
    [string[]]$AdditionalBinaryPaths = @(),

    [Parameter()]
    [switch]$IncludeUserTwinTemplates,

    [Parameter()]
    [switch]$AllowExternalByoRedemption
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (Test-Path -LiteralPath $OutputPath) {
    Remove-Item -LiteralPath $OutputPath -Recurse -Force
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null

$copyMap = @(
    @{ Src = (Join-Path $PSScriptRoot 'Install-AvdBenchmarkGuest.ps1'); Rel = 'Install-AvdBenchmarkGuest.ps1' },
    @{ Src = (Join-Path $PSScriptRoot 'Enroll-AvdAutomatedHostMtls.ps1'); Rel = 'Enroll-AvdAutomatedHostMtls.ps1' },
    @{ Src = (Join-Path $repoRoot 'scripts' 'rpa' 'Invoke-AvdRpaWorkload.ps1'); Rel = 'scripts/rpa/Invoke-AvdRpaWorkload.ps1' },
    @{ Src = (Join-Path $repoRoot 'scripts' 'probes' 'Invoke-AvdStorageProbe.ps1'); Rel = 'scripts/probes/Invoke-AvdStorageProbe.ps1' },
    @{ Src = (Join-Path $repoRoot 'contracts' 'cloud-profiles.json'); Rel = 'contracts/cloud-profiles.json' }
)

$scenariosDir = Join-Path $repoRoot 'scenarios'
if (Test-Path -LiteralPath $scenariosDir -PathType Container) {
    foreach ($sf in (Get-ChildItem -LiteralPath $scenariosDir -Filter '*.json' -File)) {
        $copyMap += @{ Src = $sf.FullName; Rel = "scenarios/$($sf.Name)" }
    }
}

if ($IncludeUserTwinTemplates) {
    $twinTemplatesDir = Join-Path $repoRoot 'templates' 'user-twin'
    if (Test-Path -LiteralPath $twinTemplatesDir -PathType Container) {
        foreach ($tf in (Get-ChildItem -LiteralPath $twinTemplatesDir -Filter '*.json' -File)) {
            $copyMap += @{ Src = $tf.FullName; Rel = "templates/user-twin/$($tf.Name)" }
        }
    }
    foreach ($schemaName in @('user-twin-config.schema.json', 'user-twin-timeline.schema.json')) {
        $schemaPath = Join-Path $repoRoot 'contracts' $schemaName
        if (Test-Path -LiteralPath $schemaPath -PathType Leaf) {
            $copyMap += @{ Src = $schemaPath; Rel = "contracts/$schemaName" }
        }
    }
    foreach ($twinScriptRel in @(
        'scripts/twin/AvdUserTwin.psm1',
        'scripts/twin/Invoke-AvdUserTwinWorkload.ps1',
        'scripts/probes/Measure-AvdInputDelayPerfMon.ps1'
    )) {
        $twinScriptPath = Join-Path $repoRoot ($twinScriptRel.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        if ((Test-Path -LiteralPath $twinScriptPath -PathType Leaf) -and (@($copyMap | Where-Object { $_.Rel -eq $twinScriptRel }).Count -eq 0)) {
            $copyMap += @{ Src = $twinScriptPath; Rel = $twinScriptRel }
        }
    }
}

foreach ($bin in $AdditionalBinaryPaths) {
    if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
        throw "Pre-staged binary not found: $bin"
    }
    $leaf = Split-Path -Leaf $bin
    if ($leaf -match '^(Interop\.)?AutoItX.*\.(dll|exe)$') {
        throw "Non-OSS binary disallowed in offline bundle: $leaf"
    }
    if (($leaf -match '^(Interop\.)?Redemption(64)?\.dll$') -and (-not $AllowExternalByoRedemption)) {
        throw "Proprietary binary disallowed in MIT-only offline bundle: $leaf (use -AllowExternalByoRedemption only for licensed external labs)"
    }
    $copyMap += @{ Src = $bin; Rel = "bin/$leaf" }
}

$entries = [System.Collections.Generic.List[hashtable]]::new()
foreach ($item in $copyMap) {
    if (-not (Test-Path -LiteralPath $item.Src -PathType Leaf)) {
        throw "Required bundle source file missing: $($item.Src)"
    }
    $dest = Join-Path $OutputPath $item.Rel
    $destDir = Split-Path -Parent $dest
    if (-not (Test-Path -LiteralPath $destDir -PathType Container)) {
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
    }
    Copy-Item -LiteralPath $item.Src -Destination $dest -Force
    $hash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
    $entries.Add(@{
        path   = $item.Rel.Replace('\', '/')
        sha256 = $hash
    })
}

$manifest = [ordered]@{
    schema      = 'avd-benchmark-manifest/v1'
    generatedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    files       = $entries.ToArray()
}

$manifestPath = Join-Path $OutputPath 'manifest.sha256.json'
Set-Content -LiteralPath $manifestPath -Value ($manifest | ConvertTo-Json -Depth 6) -Encoding ascii

[pscustomobject]@{
    OutputPath   = $OutputPath
    ManifestPath = $manifestPath
    FileCount    = $entries.Count
}
