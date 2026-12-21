#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer, Liquidware or Microsoft. MIT.
<#
.SYNOPSIS
    Builds an air-gapped offline avd-benchmark artifact bundle for Azure/FederalAVD lab staging.
.DESCRIPTION
    Copies guest installer, RPA helper, cloud profiles, scenarios, and any operator-supplied pre-staged
    binaries into OutputPath and writes a verified manifest.sha256.json compatible with Test-AvdV2ManifestProvenance.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OutputPath,

    [Parameter()]
    [string[]]$AdditionalBinaryPaths = @()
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

foreach ($bin in $AdditionalBinaryPaths) {
    if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
        throw "Pre-staged binary not found: $bin"
    }
    $leaf = Split-Path -Leaf $bin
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
