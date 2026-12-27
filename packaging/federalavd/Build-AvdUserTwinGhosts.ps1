#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Builds and packages a trimmed MIT-only self-contained win-x64 Ghosts.Client.Universal bundle.
.DESCRIPTION
    Checks out (or reads a local copy of) cmu-sei/GHOSTS pinned at 5f630d870c1759727d8d20e44ecc7d0e34e9236c (v9.9.2),
    verifies LICENSE.md is MIT, trims non-OSS Outlook Redemption and AutoItX references from a temporary copy of
    Ghosts.Client.Universal.csproj, publishes a self-contained win-x64 binary, replaces upstream config/application.json
    with the validated offline config, blocks any leaked non-OSS DLLs, and writes a verified manifest.sha256.json.
.PARAMETER OutputPath
    Destination directory for the staged MIT-only twin package and manifest.sha256.json.
.PARAMETER SourceDirectory
    Optional path to an existing local checkout of cmu-sei/GHOSTS. When omitted, the script clones the pinned commit into a temporary directory.
.PARAMETER PinnedCommit
    40-character lowercase hexadecimal Git commit SHA for cmu-sei/GHOSTS. Defaults to 5f630d870c1759727d8d20e44ecc7d0e34e9236c (v9.9.2).
.PARAMETER Configuration
    Dotnet build configuration (Release or Debug). Defaults to Release.
.PARAMETER TargetFramework
    Target framework moniker passed to dotnet publish. Defaults to net11.0-windows.
.PARAMETER RuntimeIdentifier
    Runtime identifier passed to dotnet publish. Defaults to win-x64.
.PARAMETER OfflineConfigPath
    Path to the offline application.json template. Defaults to templates/user-twin/application.offline.json in this repository.
.PARAMETER DryRunTrimOnly
    Verifies LICENSE.md and trims a copy of Ghosts.Client.Universal.csproj without invoking dotnet publish.
.PARAMETER DotnetExecutor
    Optional scriptblock accepting ($ProjectPath, $PublishDir, $TargetFramework, $RuntimeIdentifier, $Configuration) for offline testing.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OutputPath,

    [Parameter()]
    [string]$SourceDirectory = '',

    [Parameter()]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$PinnedCommit = '5f630d870c1759727d8d20e44ecc7d0e34e9236c',

    [Parameter()]
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release',

    [Parameter()]
    [string]$TargetFramework = 'net11.0-windows',

    [Parameter()]
    [string]$RuntimeIdentifier = 'win-x64',

    [Parameter()]
    [string]$OfflineConfigPath = '',

    [Parameter()]
    [switch]$DryRunTrimOnly,

    [Parameter()]
    [scriptblock]$DotnetExecutor = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-NoReparsePoint {
    param([Parameter(Mandatory)][string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Reparse point rejected: $Path"
        }
    }
}

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$twinModulePath = Join-Path $repoRoot 'scripts' 'twin' 'AvdUserTwin.psm1'
Import-Module $twinModulePath -Force -ErrorAction Stop

if ([string]::IsNullOrWhiteSpace($OfflineConfigPath)) {
    $OfflineConfigPath = Join-Path $repoRoot 'templates' 'user-twin' 'application.offline.json'
}
Assert-NoReparsePoint -Path $OfflineConfigPath
if (-not (Test-Path -LiteralPath $OfflineConfigPath -PathType Leaf)) {
    throw "Offline application config not found: $OfflineConfigPath"
}
$offlineConfigRaw = Get-Content -LiteralPath $OfflineConfigPath -Raw
$offlineConfigObj = $offlineConfigRaw | ConvertFrom-Json
$cfgCheck = Test-AvdUserTwinConfig -Config $offlineConfigObj
if (-not $cfgCheck.IsValid) {
    throw "Offline application config failed validation: $($cfgCheck.Errors -join '; ')"
}

Assert-NoReparsePoint -Path $OutputPath
if (-not [string]::IsNullOrWhiteSpace($SourceDirectory)) {
    Assert-NoReparsePoint -Path $SourceDirectory
    if (-not (Test-Path -LiteralPath $SourceDirectory -PathType Container)) {
        throw "SourceDirectory does not exist: $SourceDirectory"
    }
}

$tempWorkRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('avd-ghosts-build-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempWorkRoot -Force | Out-Null

$nonOssLeafPattern = '^(Interop\.)?(Redemption(64)?\.dll|AutoItX.*\.(dll|exe))$'
$publishSucceeded = $false

try {
    $sourceRoot = ''
    if ([string]::IsNullOrWhiteSpace($SourceDirectory)) {
        if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
            throw 'git CLI is required when -SourceDirectory is not specified.'
        }
        $cloneDir = Join-Path $tempWorkRoot 'src-repo'
        & git clone --no-checkout 'https://github.com/cmu-sei/GHOSTS.git' $cloneDir 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "git clone failed for cmu-sei/GHOSTS (exit $LASTEXITCODE)."
        }
        & git -C $cloneDir checkout --detach $PinnedCommit 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "git checkout failed for commit $PinnedCommit (exit $LASTEXITCODE)."
        }
        $sourceRoot = $cloneDir
    } else {
        $sourceRoot = (Resolve-Path -LiteralPath $SourceDirectory).Path
        $gitMarker = Join-Path $sourceRoot '.git'
        if ((Test-Path -LiteralPath $gitMarker) -and (Get-Command git -ErrorAction SilentlyContinue)) {
            $headSha = (& git -C $sourceRoot rev-parse HEAD 2>$null | Out-String).Trim().ToLowerInvariant()
            if ($LASTEXITCODE -ne 0 -or $headSha -ne $PinnedCommit) {
                throw "SourceDirectory HEAD ($headSha) does not match PinnedCommit ($PinnedCommit)."
            }
        }
    }

    $licensePath = Join-Path $sourceRoot 'LICENSE.md'
    Assert-NoReparsePoint -Path $licensePath
    if (-not (Test-Path -LiteralPath $licensePath -PathType Leaf)) {
        throw "Upstream LICENSE.md missing at $licensePath"
    }
    $licenseText = Get-Content -LiteralPath $licensePath -Raw
    if ($licenseText -notmatch '(?is)Permission is hereby granted,\s+free of charge,\s+to any person obtaining a copy of this software') {
        throw 'Upstream LICENSE.md verification failed: MIT permission grant text not found.'
    }

    $clientRel = Join-Path 'src' 'Ghosts.Client.Universal'
    $srcClientDir = Join-Path $sourceRoot $clientRel
    if (-not (Test-Path -LiteralPath $srcClientDir -PathType Container)) {
        throw "Upstream Ghosts.Client.Universal directory not found: $srcClientDir"
    }

    $stageSrcRoot = Join-Path $tempWorkRoot 'build-src'
    $stageClientDir = Join-Path $stageSrcRoot $clientRel
    New-Item -ItemType Directory -Path (Split-Path -Parent $stageClientDir) -Force | Out-Null
    Copy-Item -LiteralPath $srcClientDir -Destination $stageClientDir -Recurse -Force

    $domainRel = Join-Path 'src' 'Ghosts.Domain'
    $srcDomainDir = Join-Path $sourceRoot $domainRel
    if (Test-Path -LiteralPath $srcDomainDir -PathType Container) {
        $stageDomainDir = Join-Path $stageSrcRoot $domainRel
        Copy-Item -LiteralPath $srcDomainDir -Destination $stageDomainDir -Recurse -Force
    }

    $csprojPath = Join-Path $stageClientDir 'Ghosts.Client.Universal.csproj'
    if (-not (Test-Path -LiteralPath $csprojPath -PathType Leaf)) {
        throw "Ghosts.Client.Universal.csproj not found: $csprojPath"
    }
    $origCsproj = Get-Content -LiteralPath $csprojPath -Raw
    $trimResult = ConvertTo-AvdUserTwinMitOnlyCsproj -CsprojXml $origCsproj
    Set-Content -LiteralPath $csprojPath -Value $trimResult.CsprojXml -Encoding utf8NoBOM

    $emailContentPath = Join-Path $stageClientDir 'Infrastructure' 'Email' 'EmailContent.cs'
    if (Test-Path -LiteralPath $emailContentPath -PathType Leaf) {
        $origEmailContent = Get-Content -LiteralPath $emailContentPath -Raw
        $trimmedEmail = ConvertTo-AvdUserTwinMitOnlyEmailContent -SourceCode $origEmailContent
        Set-Content -LiteralPath $emailContentPath -Value $trimmedEmail.SourceCode -Encoding utf8NoBOM
    }

    $stageLibDir = Join-Path $stageClientDir 'lib'
    if (Test-Path -LiteralPath $stageLibDir -PathType Container) {
        foreach ($libFile in @(Get-ChildItem -LiteralPath $stageLibDir -File -Force)) {
            if ($libFile.Name -match $nonOssLeafPattern) {
                Remove-Item -LiteralPath $libFile.FullName -Force
            }
        }
    }

    if ($DryRunTrimOnly) {
        if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) {
            New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
        }
        $trimmedOutPath = Join-Path $OutputPath 'Ghosts.Client.Universal.mit-only.csproj'
        Set-Content -LiteralPath $trimmedOutPath -Value $trimResult.CsprojXml -Encoding utf8NoBOM
        return [pscustomobject]@{
            PinnedCommit         = $PinnedCommit
            LicenseVerified      = $true
            BuildProfile         = 'mit-only'
            RemovedPackages      = $trimResult.RemovedPackages
            RemovedReferences    = $trimResult.RemovedReferences
            RemovedContent       = $trimResult.RemovedContent
            ExcludedCompileFiles = $trimResult.ExcludedCompileFiles
            TrimmedCsprojPath    = $trimmedOutPath
        }
    }

    if (Test-Path -LiteralPath $OutputPath) {
        Remove-Item -LiteralPath $OutputPath -Recurse -Force
    }
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null

    if ($null -ne $DotnetExecutor) {
        & $DotnetExecutor $csprojPath $OutputPath $TargetFramework $RuntimeIdentifier $Configuration
    } else {
        if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
            throw 'dotnet SDK is required to publish Ghosts.Client.Universal.'
        }
        & dotnet publish $csprojPath -c $Configuration -f $TargetFramework -r $RuntimeIdentifier --self-contained true -o $OutputPath
        if ($LASTEXITCODE -ne 0) {
            throw "dotnet publish failed (exit $LASTEXITCODE)."
        }
    }

    $publishConfigDir = Join-Path $OutputPath 'config'
    if (-not (Test-Path -LiteralPath $publishConfigDir -PathType Container)) {
        New-Item -ItemType Directory -Path $publishConfigDir -Force | Out-Null
    }
    Copy-Item -LiteralPath $OfflineConfigPath -Destination (Join-Path $publishConfigDir 'application.json') -Force

    foreach ($staleName in @('application.example.yaml', 'timeline.example.yaml', 'timeline.json')) {
        $stalePath = Join-Path $publishConfigDir $staleName
        if (Test-Path -LiteralPath $stalePath -PathType Leaf) {
            Remove-Item -LiteralPath $stalePath -Force
        }
    }

    Copy-Item -LiteralPath $licensePath -Destination (Join-Path $OutputPath 'UPSTREAM-GHOSTS-LICENSE.md') -Force

    $allPublished = @(Get-ChildItem -LiteralPath $OutputPath -Recurse -File -Force)
    foreach ($pf in $allPublished) {
        if ($pf.Name -match $nonOssLeafPattern) {
            throw "Fail-closed non-OSS binary leaked into publish output: $($pf.Name)"
        }
    }

    $resolvedOut = (Resolve-Path -LiteralPath $OutputPath).Path
    $entries = [System.Collections.Generic.List[hashtable]]::new()
    $sortedFiles = @($allPublished | Where-Object { $_.Name -ne 'manifest.sha256.json' } | Sort-Object {
        [System.IO.Path]::GetRelativePath($resolvedOut, $_.FullName).Replace('\', '/')
    })

    foreach ($f in $sortedFiles) {
        Assert-NoReparsePoint -Path $f.FullName
        $rel = [System.IO.Path]::GetRelativePath($resolvedOut, $f.FullName).Replace('\', '/')
        $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $entries.Add(@{
            path   = $rel
            sha256 = $hash
        })
    }

    $manifest = [ordered]@{
        schema            = 'avd-benchmark-manifest/v1'
        upstreamRepo      = 'cmu-sei/GHOSTS'
        upstreamCommit    = $PinnedCommit
        buildProfile      = 'mit-only'
        targetFramework   = $TargetFramework
        runtimeIdentifier = $RuntimeIdentifier
        generatedAt       = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        files             = $entries.ToArray()
    }

    $manifestPath = Join-Path $OutputPath 'manifest.sha256.json'
    Set-Content -LiteralPath $manifestPath -Value ($manifest | ConvertTo-Json -Depth 6) -Encoding ascii

    $manifestObj = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $mitCheck = Test-AvdUserTwinManifestMitOnly -Manifest $manifestObj
    if (-not $mitCheck.IsValid) {
        throw "Generated twin manifest failed MIT-only validation: $($mitCheck.Errors -join '; ')"
    }

    $publishSucceeded = $true
    return [pscustomobject]@{
        OutputPath   = $OutputPath
        ManifestPath = $manifestPath
        FileCount    = $entries.Count
        PinnedCommit = $PinnedCommit
        BuildProfile = 'mit-only'
    }
} finally {
    if (-not $DryRunTrimOnly -and -not $publishSucceeded -and (Test-Path -LiteralPath $OutputPath)) {
        Remove-Item -LiteralPath $OutputPath -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $tempWorkRoot) {
        Remove-Item -LiteralPath $tempWorkRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
