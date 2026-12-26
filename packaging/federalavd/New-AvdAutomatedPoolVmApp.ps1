#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Builds an Azure Compute Gallery VM Application staging package for Commercial Automated Host Pools.
.DESCRIPTION
    Enforces Azure Commercial-only eligibility (automated host pools are unsupported in USGov/USSec/USNat),
    stages the SHA-256-verified offline bundle including Enroll-AvdAutomatedHostMtls.ps1, blocks any
    baked-in secrets, private keys, or non-OSS binaries, verifies manifest.sha256.json provenance via
    Test-AvdV2ManifestProvenance, creates AvdBenchmarkGuest.zip, and emits vmApplication.json alongside
    a sessionHostConfiguration.json snippet carrying [verify in cloud] markers and zero Run Command usage.
.PARAMETER OutputPath
    Destination directory where AvdBenchmarkGuest.zip, vmApplication.json, and sessionHostConfiguration.json are written.
.PARAMETER Cloud
    Target Azure cloud profile. Only 'commercial' is permitted for automated host pools; non-commercial values fail closed.
.PARAMETER Version
    Semantic version string (major.minor.patch) for the Compute Gallery VM Application package.
.PARAMETER BatchId
    Batch identifier referenced in the automated host pool mTLS enrollment command template.
.PARAMETER KeyVaultName
    Ephemeral batch Key Vault name referenced in the automated host pool mTLS enrollment command template.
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
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')]
    [string]$Version = '1.0.0',

    [Parameter()]
    [ValidatePattern('^[a-z0-9][a-z0-9._-]{2,63}$')]
    [string]$BatchId = 'b20261226-0000',

    [Parameter()]
    [ValidatePattern('^[A-Za-z0-9-]{3,24}$')]
    [string]$KeyVaultName = 'kv-avdbm-batch',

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

$installCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command `"& .\Install-AvdBenchmarkGuest.ps1 -Action Install; & .\Enroll-AvdAutomatedHostMtls.ps1 -BatchId '$BatchId' -KeyVaultName '$KeyVaultName' -CloudProfile 'commercial'`""
$updateCmd = $installCmd
$removeCmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File Install-AvdBenchmarkGuest.ps1 -Action Uninstall'

$vmApp = [ordered]@{
    schema                         = 'avd-automated-vmapp/v1'
    name                           = 'AvdBenchmarkGuest'
    version                        = $Version
    cloud                          = 'commercial'
    description                    = 'Transient, SHA-256-verified avd-benchmark lab guest bundle with Managed Identity mTLS enrollment (zero Run Command, zero baked-in secrets).'
    packageFileName                = 'AvdBenchmarkGuest.zip'
    packageSha256                  = $zipSha256
    installCommand                 = $installCmd
    removeCommand                  = $removeCmd
    updateCommand                  = $updateCmd
    supportedOperatingSystem       = 'Windows'
    configurationReferenceRequired = $false
    runCommandAllowed              = $false
    bakedInSecrets                 = $false
    miEnrollmentScript             = 'Enroll-AvdAutomatedHostMtls.ps1'
}

$sessionHostConfig = [ordered]@{
    schema                       = 'avd-automated-sessionhost-config/v1'
    cloud                        = 'commercial'
    hostPoolManagement           = 'automated'
    verificationStatus           = '[verify in cloud]'
    customConfigurationScriptUrl = 'https://<storage-account>.blob.<storage-suffix>/vmapp/Install-AvdBenchmarkGuest.ps1 [verify in cloud]'
    imageInfo                    = [ordered]@{
        type               = 'MarketplaceWithPlan [verify in cloud]'
        publisher          = 'microsoftwindowsdesktop'
        offer              = 'windows-11'
        sku                = 'win11-24h2-avd-m365'
        verificationStatus = '[verify in cloud]'
    }
    vmApplications               = @(
        [ordered]@{
            name                = 'AvdBenchmarkGuest'
            version             = $Version
            packageFileName     = 'AvdBenchmarkGuest.zip'
            packageSha256       = $zipSha256
            installOrder        = 1
            treatFailureAsFatal = $true
        }
    )
    runCommandUsage              = 'forbidden'
}

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$vmAppPath = Join-Path $OutputPath 'vmApplication.json'
$shcPath = Join-Path $OutputPath 'sessionHostConfiguration.json'
[System.IO.File]::WriteAllText($vmAppPath, ($vmApp | ConvertTo-Json -Depth 8), $utf8NoBom)
[System.IO.File]::WriteAllText($shcPath, ($sessionHostConfig | ConvertTo-Json -Depth 8), $utf8NoBom)

[pscustomobject]@{
    OutputPath                   = $OutputPath
    PackageZipPath               = $zipPath
    PackageSha256                = $zipSha256
    VmApplicationMetadataPath    = $vmAppPath
    SessionHostConfigurationPath = $shcPath
    ManifestPath                 = $bundleResult.ManifestPath
    FileCount                    = $bundleResult.FileCount
    Cloud                        = $Cloud
    RunCommandAllowed            = $false
}
