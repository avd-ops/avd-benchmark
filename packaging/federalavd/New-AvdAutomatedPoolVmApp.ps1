#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Builds an Azure Compute Gallery VM Application staging package for Commercial Automated Host Pools.
.DESCRIPTION
    Enforces Azure Commercial-only eligibility (automated host pools are unsupported in USGov/USSec/USNat),
    stages the SHA-256-verified offline bundle including Enroll-AvdAutomatedHostMtls.ps1, blocks any
    baked-in secrets, private keys, or non-OSS binaries, verifies manifest.sha256.json provenance via
    Test-AvdV2ManifestProvenance, creates AvdBenchmarkGuest.zip, and emits vmApplications.manifest.json
    (matching Azure/FederalAVD Publish-VMApplications.ps1), sessionHostVmApplications.snippet.json
    (strict SemVer, never /versions/latest), vmApplication.json, and sessionHostConfiguration.json with
    [verify in cloud] markers and zero Run Command usage.
.PARAMETER OutputPath
    Destination directory where AvdBenchmarkGuest.zip, vmApplications.manifest.json, sessionHostVmApplications.snippet.json, vmApplication.json, and sessionHostConfiguration.json are written.
.PARAMETER Cloud
    Target Azure cloud profile. Only 'commercial' is permitted for automated host pools; non-commercial values fail closed.
.PARAMETER Version
    Semantic version string (Major.Minor.Patch without leading zeros) for the Compute Gallery VM Application package.
.PARAMETER BatchId
    Batch identifier (matching ^[a-z0-9-]+$) referenced in the automated host pool mTLS enrollment command template.
.PARAMETER KeyVaultName
    Ephemeral batch Key Vault name referenced in the automated host pool mTLS enrollment command template.
.PARAMETER TargetRegions
    Target Azure regions (names or objects with name, regionalReplicaCount, storageAccountType) for VM Application replication. Defaults to @('eastus2') with 1 replica and Standard_LRS.
.PARAMETER PackageBlob
    Relative blob path within the staging container for the uploaded .zip package. Defaults to vmapp/AvdBenchmarkGuest-<Version>.zip.
.PARAMETER GalleryResourceId
    Optional Azure Compute Gallery ARM resource ID used to construct the strict SemVer packageReferenceId.
.PARAMETER ImagePublisher
    Marketplace image publisher for sessionHostConfiguration.json when CustomImageResourceId is omitted.
.PARAMETER ImageOffer
    Marketplace image offer for sessionHostConfiguration.json when CustomImageResourceId is omitted.
.PARAMETER ImageSku
    Marketplace image SKU for sessionHostConfiguration.json when CustomImageResourceId is omitted.
.PARAMETER ImageVersion
    Pinned Marketplace image version for sessionHostConfiguration.json ('latest' is rejected).
.PARAMETER CustomImageResourceId
    Optional ARM resource ID of a managed image or Compute Gallery image version (rejects '/versions/latest').
.PARAMETER AdditionalBinaryPaths
    Optional array of operator-supplied pre-staged binaries to bundle under bin/.
.PARAMETER IncludeUserTwinTemplates
    Includes templates/user-twin/*.json and user-twin schemas in the packaged offline bundle.
.PARAMETER AllowExternalByoRedemption
    Allows operator-supplied Redemption.dll or Redemption64.dll for licensed external labs only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OutputPath,

    [Parameter()]
    [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
    [string]$Cloud = 'commercial',

    [Parameter()]
    [ValidatePattern('^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')]
    [string]$Version = '1.0.0',

    [Parameter()]
    [ValidatePattern('^[a-z0-9-]+$')]
    [string]$BatchId = 'b20261226-0000',

    [Parameter()]
    [ValidatePattern('^[A-Za-z0-9-]{3,24}$')]
    [string]$KeyVaultName = 'kv-avdbm-batch',

    [Parameter()]
    [object[]]$TargetRegions = @('eastus2'),

    [Parameter()]
    [string]$PackageBlob = '',

    [Parameter()]
    [string]$GalleryResourceId = '',

    [Parameter()]
    [string]$ImagePublisher = 'microsoftwindowsdesktop',

    [Parameter()]
    [string]$ImageOffer = 'windows-11',

    [Parameter()]
    [string]$ImageSku = 'win11-24h2-avd-m365',

    [Parameter()]
    [string]$ImageVersion = '',

    [Parameter()]
    [string]$CustomImageResourceId = '',

    [Parameter()]
    [string[]]$AdditionalBinaryPaths = @(),

    [Parameter()]
    [switch]$IncludeUserTwinTemplates,

    [Parameter()]
    [switch]$AllowExternalByoRedemption
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($Cloud -cne 'commercial') {
    throw "Automated host pools are supported only in Azure Commercial (got '$Cloud')."
}

if (-not [string]::IsNullOrWhiteSpace($ImageVersion)) {
    if ($ImageVersion.Trim() -ieq 'latest') {
        throw "ImageVersion 'latest' is disallowed; specify an explicit pinned image version."
    }
    if ($ImageVersion -notmatch '^[A-Za-z0-9._-]{1,64}$') {
        throw "Invalid ImageVersion '$ImageVersion'."
    }
}

if (-not [string]::IsNullOrWhiteSpace($CustomImageResourceId)) {
    if ($CustomImageResourceId -match '/versions/latest(?:$|[/?#])') {
        throw "CustomImageResourceId must use a pinned image version and must not reference '/versions/latest'."
    }
    $customImagePattern = '^/subscriptions/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/resourceGroups/[A-Za-z0-9._()-]{1,90}/providers/Microsoft\.Compute/(?:images/[A-Za-z0-9._-]{1,80}|galleries/[A-Za-z0-9._-]{1,80}/images/[A-Za-z0-9._-]{1,80}/versions/[A-Za-z0-9._-]{1,64})$'
    if ($CustomImageResourceId -notmatch $customImagePattern) {
        throw "Invalid CustomImageResourceId '$CustomImageResourceId'."
    }
}

if (-not [string]::IsNullOrWhiteSpace($GalleryResourceId)) {
    $galleryPattern = '^/subscriptions/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/resourceGroups/[A-Za-z0-9._()-]{1,90}/providers/Microsoft\.Compute/galleries/[A-Za-z0-9._-]{1,80}$'
    if ($GalleryResourceId -notmatch $galleryPattern) {
        throw "Invalid GalleryResourceId '$GalleryResourceId'."
    }
}

$resolvedPackageBlob = if ([string]::IsNullOrWhiteSpace($PackageBlob)) {
    "vmapp/AvdBenchmarkGuest-$Version.zip"
} else {
    $PackageBlob.Trim()
}
if ($resolvedPackageBlob.StartsWith('/') -or $resolvedPackageBlob -match '[?#\\]' -or $resolvedPackageBlob -match '(^|/)\.\.(/|$)') {
    throw "PackageBlob '$resolvedPackageBlob' must be a relative forward-slash blob path without query strings or traversal."
}
if ($resolvedPackageBlob -notmatch '\.zip$') {
    throw "PackageBlob '$resolvedPackageBlob' must reference a .zip package."
}
$packageFileName = [System.IO.Path]::GetFileName($resolvedPackageBlob)
if ([string]::IsNullOrWhiteSpace($packageFileName) -or $packageFileName -notmatch '\.zip$') {
    throw "PackageBlob '$resolvedPackageBlob' must include a valid .zip filename."
}

$rawRegions = @($TargetRegions)
if ($rawRegions.Count -eq 0) {
    throw 'TargetRegions must contain at least one region.'
}
$seenRegions = @{}
$normalizedRegions = [System.Collections.Generic.List[object]]::new()
foreach ($entry in $rawRegions) {
    $regionName = ''
    $replicaCount = 1
    $storageType = 'Standard_LRS'
    if ($entry -is [string]) {
        $regionName = $entry.Trim()
    }
    elseif ($null -ne $entry) {
        $nameProp = if ($entry -is [System.Collections.IDictionary]) { $entry['name'] } elseif ($null -ne $entry.PSObject.Properties['name']) { $entry.PSObject.Properties['name'].Value } else { $null }
        $repProp = if ($entry -is [System.Collections.IDictionary]) { $entry['regionalReplicaCount'] } elseif ($null -ne $entry.PSObject.Properties['regionalReplicaCount']) { $entry.PSObject.Properties['regionalReplicaCount'].Value } else { $null }
        $stProp = if ($entry -is [System.Collections.IDictionary]) { $entry['storageAccountType'] } elseif ($null -ne $entry.PSObject.Properties['storageAccountType']) { $entry.PSObject.Properties['storageAccountType'].Value } else { $null }
        $regionName = [string]$nameProp
        if ($null -ne $repProp) { $replicaCount = [int]$repProp }
        if ($null -ne $stProp -and -not [string]::IsNullOrWhiteSpace([string]$stProp)) { $storageType = [string]$stProp }
    }
    if ([string]::IsNullOrWhiteSpace($regionName) -or $regionName -notmatch '^[a-z0-9-]+$') {
        throw "Invalid target region name '$regionName'."
    }
    $regionKey = $regionName.ToLowerInvariant()
    if ($seenRegions.ContainsKey($regionKey)) {
        throw "Duplicate target region '$regionName'."
    }
    $seenRegions[$regionKey] = $true
    if ($replicaCount -lt 1) {
        throw "regionalReplicaCount for '$regionName' must be at least 1."
    }
    if ($storageType -notin @('Standard_LRS', 'Standard_ZRS', 'Premium_LRS', 'PremiumV2_LRS')) {
        throw "Invalid storageAccountType '$storageType' for region '$regionName'."
    }
    $normalizedRegions.Add([ordered]@{
        name                 = $regionKey
        regionalReplicaCount = $replicaCount
        storageAccountType   = $storageType
    })
}

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$v2ModulePath = Join-Path $repoRoot 'scripts' 'AvdBenchmarkV2.psm1'
Import-Module $v2ModulePath -Force

$null = Get-AvdV2CloudProfile -Cloud $Cloud -HostPoolManagement 'automated'

foreach ($binPath in $AdditionalBinaryPaths) {
    $leaf = Split-Path -Leaf $binPath
    if ($leaf -match '\.(pfx|p12|key|pem|cer|crt)$' -or $leaf -match '(?i)(secret|password|token)') {
        throw "Baked-in key or secret material is disallowed in VM Application packages: $leaf"
    }
}

if (Test-Path -LiteralPath $OutputPath) {
    $outItem = Get-Item -LiteralPath $OutputPath -Force
    if (($outItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing reparse point OutputPath: $OutputPath"
    }
    Remove-Item -LiteralPath $OutputPath -Recurse -Force
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null

$stagingDir = Join-Path $OutputPath 'staging'
$bundleScript = Join-Path $PSScriptRoot 'New-AvdBenchmarkOfflineBundle.ps1'
$bundleParams = @{
    OutputPath                 = $stagingDir
    AdditionalBinaryPaths      = $AdditionalBinaryPaths
    IncludeUserTwinTemplates   = [bool]$IncludeUserTwinTemplates
    AllowExternalByoRedemption = [bool]$AllowExternalByoRedemption
}
$bundleResult = & $bundleScript @bundleParams

$prov = Test-AvdV2ManifestProvenance -RootPath $stagingDir -ManifestPath $bundleResult.ManifestPath
if (-not $prov.IsValid) {
    throw "VM Application staging provenance failed: $($prov.Errors -join '; ')"
}

foreach ($stagedFile in (Get-ChildItem -LiteralPath $stagingDir -Recurse -File)) {
    if ($stagedFile.Name -match '\.(pfx|p12|key|pem|cer|crt)$' -or $stagedFile.Name -match '(?i)(secret|password)') {
        throw "Disallowed key or secret file detected in VM Application staging: $($stagedFile.Name)"
    }
    if ($stagedFile.Extension -in @('.ps1', '.json', '.txt', '.md')) {
        $rawText = Get-Content -LiteralPath $stagedFile.FullName -Raw
        if ($rawText -match '-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----' -or $rawText -match '\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}') {
            throw "Embedded private key or token detected in staged file: $($stagedFile.Name)"
        }
    }
}

$zipPath = Join-Path $OutputPath 'AvdBenchmarkGuest.zip'
Compress-Archive -Path (Join-Path $stagingDir '*') -DestinationPath $zipPath -CompressionLevel Optimal -Force
$zipSha256 = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()

$installCmd = "powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"`$ErrorActionPreference = 'Stop'; Expand-Archive -LiteralPath '.\$packageFileName' -DestinationPath '.\package' -Force; `$LASTEXITCODE = 0; & '.\package\Install-AvdBenchmarkGuest.ps1' -Action Install -SourcePath '.\package'; if (`$null -ne `$LASTEXITCODE -and `$LASTEXITCODE -ne 0) { exit `$LASTEXITCODE }; & '.\package\Enroll-AvdAutomatedHostMtls.ps1' -BatchId '$BatchId' -KeyVaultName '$KeyVaultName' -CloudProfile 'commercial'; if (`$null -ne `$LASTEXITCODE -and `$LASTEXITCODE -ne 0) { exit `$LASTEXITCODE }`""
$updateCmd = $installCmd
$removeCmd = "powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"`$ErrorActionPreference = 'Stop'; `$pkgZip = Join-Path (Get-Location).Path '$packageFileName'; `$uninstDir = Join-Path `$env:TEMP ('avdbm-uninstall-' + [guid]::NewGuid().ToString('N')); if (Test-Path -LiteralPath `$pkgZip -PathType Leaf) { Expand-Archive -LiteralPath `$pkgZip -DestinationPath `$uninstDir -Force; `$uninstScript = Join-Path `$uninstDir 'Install-AvdBenchmarkGuest.ps1' } else { `$uninstScript = Join-Path `$env:ProgramFiles 'AvdBenchmark\Install-AvdBenchmarkGuest.ps1' }; Set-Location -LiteralPath `$env:TEMP; try { `$LASTEXITCODE = 0; & `$uninstScript -Action Uninstall; if (`$null -ne `$LASTEXITCODE -and `$LASTEXITCODE -ne 0) { exit `$LASTEXITCODE } } finally { if (Test-Path -LiteralPath `$uninstDir) { Remove-Item -LiteralPath `$uninstDir -Recurse -Force -ErrorAction SilentlyContinue } }`""

if ($installCmd.Length -gt 4096 -or $removeCmd.Length -gt 4096 -or $updateCmd.Length -gt 4096) {
    throw 'Generated VM Application command exceeds the 4096-character limit.'
}

$effectiveGalleryId = if (-not [string]::IsNullOrWhiteSpace($GalleryResourceId)) {
    $GalleryResourceId
} else {
    '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-avd-images/providers/Microsoft.Compute/galleries/gal_avd_images'
}
$packageReferenceId = "$effectiveGalleryId/applications/AvdBenchmarkGuest/versions/$Version"

$vmAppsManifest = [ordered]@{
    applications = @(
        [ordered]@{
            name                      = 'AvdBenchmarkGuest'
            version                   = $Version
            packageBlob               = $resolvedPackageBlob
            packageFileName           = $packageFileName
            supportedOSType           = 'Windows'
            description               = 'Transient, SHA-256-verified avd-benchmark lab guest bundle with Managed Identity mTLS enrollment (zero Run Command, zero baked-in secrets).'
            install                   = $installCmd
            remove                    = $removeCmd
            update                    = $updateCmd
            targetRegions             = @($normalizedRegions.ToArray())
            excludeFromLatest         = $false
            scriptBehaviorAfterReboot = 'None'
        }
    )
}

$vmAppsSnippet = [ordered]@{
    sessionHostVmApplications = @(
        [ordered]@{
            packageReferenceId              = $packageReferenceId
            order                           = 1
            treatFailureAsDeploymentFailure = $true
        }
    )
}

$vmApp = [ordered]@{
    schema                         = 'avd-automated-vmapp/v1'
    name                           = 'AvdBenchmarkGuest'
    version                        = $Version
    cloud                          = 'commercial'
    description                    = 'Transient, SHA-256-verified avd-benchmark lab guest bundle with Managed Identity mTLS enrollment (zero Run Command, zero baked-in secrets).'
    packageBlob                    = $resolvedPackageBlob
    packageFileName                = $packageFileName
    packageSha256                  = $zipSha256
    packageReferenceId             = $packageReferenceId
    targetRegions                  = @($normalizedRegions.ToArray())
    installCommand                 = $installCmd
    removeCommand                  = $removeCmd
    updateCommand                  = $updateCmd
    supportedOperatingSystem       = 'Windows'
    configurationReferenceRequired = $false
    runCommandAllowed              = $false
    bakedInSecrets                 = $false
    miEnrollmentScript             = 'Enroll-AvdAutomatedHostMtls.ps1'
    manifestFile                   = 'vmApplications.manifest.json'
    snippetFile                    = 'sessionHostVmApplications.snippet.json'
}

$imageInfo = if (-not [string]::IsNullOrWhiteSpace($CustomImageResourceId)) {
    [ordered]@{
        type               = 'CustomImage'
        resourceId         = $CustomImageResourceId
        verificationStatus = '[verify in cloud]'
    }
} else {
    [ordered]@{
        type               = 'MarketplaceWithPlan [verify in cloud]'
        publisher          = $ImagePublisher
        offer              = $ImageOffer
        sku                = $ImageSku
        version            = $(if (-not [string]::IsNullOrWhiteSpace($ImageVersion)) { $ImageVersion } else { '[verify in cloud]' })
        verificationStatus = '[verify in cloud]'
    }
}

$sessionHostConfig = [ordered]@{
    schema                       = 'avd-automated-sessionhost-config/v1'
    cloud                        = 'commercial'
    hostPoolManagement           = 'automated'
    verificationStatus           = '[verify in cloud]'
    galleryResourceId            = $(if (-not [string]::IsNullOrWhiteSpace($GalleryResourceId)) { $GalleryResourceId } else { "$effectiveGalleryId [verify in cloud]" })
    customConfigurationScriptUrl = 'https://<storage-account>.blob.<storage-suffix>/vmapp/Install-AvdBenchmarkGuest.ps1 [verify in cloud]'
    imageInfo                    = $imageInfo
    sessionHostVmApplications    = @($vmAppsSnippet.sessionHostVmApplications)
    vmApplications               = @(
        [ordered]@{
            name                = 'AvdBenchmarkGuest'
            version             = $Version
            packageBlob         = $resolvedPackageBlob
            packageFileName     = $packageFileName
            packageSha256       = $zipSha256
            packageReferenceId  = $packageReferenceId
            installOrder        = 1
            treatFailureAsFatal = $true
        }
    )
    runCommandUsage              = 'forbidden'
}

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$vmAppsManifestPath = Join-Path $OutputPath 'vmApplications.manifest.json'
$snippetPath = Join-Path $OutputPath 'sessionHostVmApplications.snippet.json'
$vmAppPath = Join-Path $OutputPath 'vmApplication.json'
$shcPath = Join-Path $OutputPath 'sessionHostConfiguration.json'

[System.IO.File]::WriteAllText($vmAppsManifestPath, ($vmAppsManifest | ConvertTo-Json -Depth 10), $utf8NoBom)
[System.IO.File]::WriteAllText($snippetPath, ($vmAppsSnippet | ConvertTo-Json -Depth 8), $utf8NoBom)
[System.IO.File]::WriteAllText($vmAppPath, ($vmApp | ConvertTo-Json -Depth 10), $utf8NoBom)
[System.IO.File]::WriteAllText($shcPath, ($sessionHostConfig | ConvertTo-Json -Depth 10), $utf8NoBom)

[pscustomobject]@{
    OutputPath                           = $OutputPath
    PackageZipPath                       = $zipPath
    PackageSha256                        = $zipSha256
    PackageBlob                          = $resolvedPackageBlob
    PackageReferenceId                   = $packageReferenceId
    TargetRegions                        = @($normalizedRegions.ToArray())
    VmApplicationsManifestPath           = $vmAppsManifestPath
    SessionHostVmApplicationsSnippetPath = $snippetPath
    VmApplicationMetadataPath            = $vmAppPath
    SessionHostConfigurationPath         = $shcPath
    ManifestPath                         = $bundleResult.ManifestPath
    FileCount                            = $bundleResult.FileCount
    Cloud                                = $Cloud
    RunCommandAllowed                    = $false
}
