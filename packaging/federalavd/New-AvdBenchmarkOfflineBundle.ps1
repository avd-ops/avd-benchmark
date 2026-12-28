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
    Includes templates/user-twin/*.json, contracts/user-twin-*.schema.json, Set-AvdUserTwinPhase2bIsolation.ps1, and User Twin runtime scripts in the generated offline bundle.
.PARAMETER AllowExternalByoRedemption
    Allows operator-supplied Redemption.dll or Redemption64.dll in AdditionalBinaryPaths for licensed external labs only.
.PARAMETER TwinBinaryDirectory
    Optional directory containing a trimmed MIT-only Ghosts.Client.Universal publish tree to stage under twin/ in the bundle.
    Skips root manifest.sha256.json and enforces the 128-character relative path limit required by Test-AvdV2ManifestProvenance.
.PARAMETER WebDriverPath
    Optional path to a pre-staged msedgedriver.exe or chromedriver.exe binary staged directly under twin/ beside ghosts.exe.
.PARAMETER ExpectedWebDriverSha256
    Optional 64-character hex SHA-256 digest verified against WebDriverPath before copying into the bundle.
.PARAMETER ExpectedBrowserMajorVersion
    Optional expected browser major version verified against WebDriverPath PE FileVersionInfo before copying (0 skips version check).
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
    [switch]$AllowExternalByoRedemption,

    [Parameter()]
    [string]$TwinBinaryDirectory = '',

    [Parameter()]
    [string]$WebDriverPath = '',

    [Parameter()]
    [string]$ExpectedWebDriverSha256 = '',

    [Parameter()]
    [ValidateRange(0, 9999)]
    [int]$ExpectedBrowserMajorVersion = 0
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
    $isoScriptPath = Join-Path $PSScriptRoot 'Set-AvdUserTwinPhase2bIsolation.ps1'
    if (Test-Path -LiteralPath $isoScriptPath -PathType Leaf) {
        $copyMap += @{ Src = $isoScriptPath; Rel = 'Set-AvdUserTwinPhase2bIsolation.ps1' }
    }
    foreach ($twinScriptRel in @(
        'scripts/twin/AvdUserTwin.psm1',
        'scripts/twin/Invoke-AvdUserTwinWorkload.ps1',
        'scripts/twin/Invoke-AvdUserTwinSession1.ps1',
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

if (-not [string]::IsNullOrWhiteSpace($TwinBinaryDirectory)) {
    if (-not (Test-Path -LiteralPath $TwinBinaryDirectory -PathType Container)) {
        throw "TwinBinaryDirectory not found: $TwinBinaryDirectory"
    }
    $twinDirItem = Get-Item -LiteralPath $TwinBinaryDirectory -Force
    if (($twinDirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "TwinBinaryDirectory must not be a reparse point: $TwinBinaryDirectory"
    }
    $resolvedTwinDir = (Resolve-Path -LiteralPath $TwinBinaryDirectory).Path
    $pendingDirs = [System.Collections.Generic.Queue[string]]::new()
    $pendingDirs.Enqueue($resolvedTwinDir)
    while ($pendingDirs.Count -gt 0) {
        $curDir = $pendingDirs.Dequeue()
        foreach ($child in (Get-ChildItem -LiteralPath $curDir -Force)) {
            if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Reparse point disallowed inside TwinBinaryDirectory: $($child.FullName)"
            }
            if ($child.PSIsContainer) {
                $pendingDirs.Enqueue($child.FullName)
                continue
            }
            $innerRel = [System.IO.Path]::GetRelativePath($resolvedTwinDir, $child.FullName).Replace('\', '/')
            if ($innerRel -ieq 'manifest.sha256.json') { continue }
            $leaf = $child.Name
            if ($leaf -match '^(Interop\.)?AutoItX.*\.(dll|exe)$') {
                throw "Non-OSS binary disallowed in TwinBinaryDirectory: $innerRel"
            }
            if (($leaf -match '^(Interop\.)?Redemption(64)?\.dll$') -and (-not $AllowExternalByoRedemption)) {
                throw "Proprietary binary disallowed in MIT-only TwinBinaryDirectory: $innerRel (use -AllowExternalByoRedemption only for licensed external labs)"
            }
            $bundleRel = "twin/$innerRel"
            if ($bundleRel -notmatch '^[A-Za-z0-9._/-]{1,128}$') {
                throw "Twin bundle relative path exceeds 128-character or character-set limit: $bundleRel"
            }
            $copyMap += @{ Src = $child.FullName; Rel = $bundleRel }
        }
    }
}

if (-not [string]::IsNullOrWhiteSpace($WebDriverPath)) {
    if (-not (Test-Path -LiteralPath $WebDriverPath -PathType Leaf)) {
        throw "WebDriverPath not found: $WebDriverPath"
    }
    $wdItem = Get-Item -LiteralPath $WebDriverPath -Force
    if (($wdItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "WebDriverPath must not be a reparse point: $WebDriverPath"
    }
    $wdLeaf = $wdItem.Name
    if ($wdLeaf -notmatch '^(msedgedriver|chromedriver)\.exe$') {
        throw "WebDriverPath must be msedgedriver.exe or chromedriver.exe (got '$wdLeaf')."
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedWebDriverSha256)) {
        if ($ExpectedWebDriverSha256 -notmatch '^[0-9a-fA-F]{64}$') {
            throw 'ExpectedWebDriverSha256 must be a 64-character hex string.'
        }
        $actualWdSha = (Get-FileHash -LiteralPath $wdItem.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualWdSha -ne $ExpectedWebDriverSha256.ToLowerInvariant()) {
            throw "WebDriver SHA-256 mismatch for '$wdLeaf' (expected $($ExpectedWebDriverSha256.ToLowerInvariant()), got $actualWdSha)."
        }
    }
    if ($ExpectedBrowserMajorVersion -gt 0) {
        $verInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($wdItem.FullName)
        $wdMajor = if ($verInfo.ProductMajorPart -gt 0) { [int]$verInfo.ProductMajorPart } else { [int]$verInfo.FileMajorPart }
        if ($wdMajor -le 0 -or $wdMajor -ne $ExpectedBrowserMajorVersion) {
            throw "WebDriver major version mismatch for '$wdLeaf' (expected $ExpectedBrowserMajorVersion, got $wdMajor)."
        }
    }
    $wdRel = "twin/$wdLeaf"
    if ($wdRel -notmatch '^[A-Za-z0-9._/-]{1,128}$') {
        throw "WebDriver bundle relative path exceeds 128-character limit: $wdRel"
    }
    $copyMap = @($copyMap | Where-Object { $_.Rel -ine $wdRel })
    $copyMap += @{ Src = $wdItem.FullName; Rel = $wdRel }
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
