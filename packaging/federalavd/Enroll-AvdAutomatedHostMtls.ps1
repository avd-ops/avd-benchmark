# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Enrolls an AVD SUT host into the batch ephemeral mTLS CA using Managed Identity over Private Endpoint.
.DESCRIPTION
    Windows PowerShell 5.1+ and PowerShell 7.2+ compatible, zero Run Command dependency, zero baked-in secrets.
    Generates an ECDSA P-256 private key locally inside %ProgramData%\AvdBenchmark\Secrets (protected ACL for
    NT AUTHORITY\SYSTEM and BUILTIN\Administrators only, refusing all reparse points), constructs a PKCS#10 CSR
    with the sut role EKU OID (1.3.6.1.4.1.61111.1.2) and SANs, acquires a Managed Identity token from IMDS,
    and submits the CSR over the batch Key Vault Private Endpoint.
.PARAMETER BatchId
    Immutable benchmark batch identifier (matching ^[a-z0-9][a-z0-9._-]{2,63}$).
.PARAMETER KeyVaultName
    Name of the ephemeral per-batch Key Vault hosting the batch CA issuer.
.PARAMETER HostId
    Short host identifier stamped in the leaf certificate Common Name (defaults to sanitized computer name).
.PARAMETER SecretsRoot
    Local SYSTEM/Administrators-only directory where private key and leaf certificate are stored.
.PARAMETER CloudProfile
    Target Azure cloud profile (commercial, usgov, ussec, or usnat).
.PARAMETER KeyVaultSuffix
    Optional Key Vault DNS suffix override (required for air-gapped clouds when not supplied in contracts/cloud-profiles.json).
.PARAMETER PlannedCeilingHours
    Planned batch timeout ceiling in hours used to compute leaf certificate TTL (minimum 1 hour).
.PARAMETER EnrollmentApiVersion
    Key Vault certificate/CA API version. Defaults to 7.4.
.PARAMETER ImdsTokenFetcher
    Optional dependency-injected scriptblock returning an IMDS access token for offline testing.
.PARAMETER CaEnrollmentClient
    Optional dependency-injected scriptblock accepting an enrollment request dictionary and returning signed certificate PEM/DER data for offline testing.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z0-9][a-z0-9._-]{2,63}$')]
    [string]$BatchId,

    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9-]{3,24}$')]
    [string]$KeyVaultName,

    [Parameter()]
    [ValidatePattern('^[A-Za-z0-9._-]{1,48}$')]
    [string]$HostId = $(if (-not [string]::IsNullOrWhiteSpace($env:COMPUTERNAME)) { ($env:COMPUTERNAME -replace '[^A-Za-z0-9._-]', '-').ToLowerInvariant() } else { 'sut-host' }),

    [Parameter()]
    [string]$SecretsRoot = $(if (-not [string]::IsNullOrWhiteSpace($env:ProgramData)) { Join-Path (Join-Path $env:ProgramData 'AvdBenchmark') 'Secrets' } else { '/etc/avdbm/secrets' }),

    [Parameter()]
    [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
    [string]$CloudProfile = 'commercial',

    [Parameter()]
    [string]$KeyVaultSuffix = '',

    [Parameter()]
    [ValidateRange(1, 168)]
    [int]$PlannedCeilingHours = 4,

    [Parameter()]
    [string]$EnrollmentApiVersion = '7.4',

    [Parameter()]
    [scriptblock]$ImdsTokenFetcher = $null,

    [Parameter()]
    [scriptblock]$CaEnrollmentClient = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-ReparsePointEntry {
    param([Parameter(Mandatory)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force
    return (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Assert-SafeSecretPath {
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$Label = 'SecretsRoot'
    )
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "$Label cannot be empty."
    }
    foreach ($ch in $Path.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 0x20 -or ($code -ge 0x7F -and $code -le 0x9F)) {
            throw "$Label contains disallowed control characters."
        }
    }
    if ($Path.StartsWith('\\') -or $Path.StartsWith('//')) {
        throw "$Label rejects UNC or device paths: $Path"
    }
    $colonCheck = $Path
    if ($colonCheck -match '^[A-Za-z]:(.*)$') {
        $colonCheck = $Matches[1]
    }
    if ($colonCheck.Contains(':')) {
        throw "$Label rejects alternate data streams or colons: $Path"
    }
    if ($Path -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "$Label rejects parent traversal segments: $Path"
    }

    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($full)
    $rel = if (-not [string]::IsNullOrEmpty($root) -and $full.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        $full.Substring($root.Length)
    } else {
        $full
    }
    $cur = $root
    foreach ($seg in ($rel -split '[\\/]+')) {
        if ([string]::IsNullOrEmpty($seg)) { continue }
        $cur = if ([string]::IsNullOrEmpty($cur)) { $seg } else { Join-Path $cur $seg }
        if (Test-Path -LiteralPath $cur) {
            if (Test-ReparsePointEntry -Path $cur) {
                throw "Refusing reparse point in $Label path chain: $cur"
            }
        }
    }
    return $full
}

function Test-IsWindowsPlatform {
    return ($PSVersionTable.PSEdition -eq 'Desktop') -or ($env:OS -eq 'Windows_NT')
}

function Test-IsElevatedWindows {
    if (-not (Test-IsWindowsPlatform)) { return $true }
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($id)
    return $id.IsSystem -or $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Set-DirectoryAclCompat {
    param(
        [Parameter(Mandatory)][string]$DirectoryPath,
        [Parameter(Mandatory)][System.Security.AccessControl.DirectorySecurity]$Acl
    )
    $di = New-Object System.IO.DirectoryInfo($DirectoryPath)
    $extType = [System.Type]::GetType('System.IO.FileSystemAclExtensions, System.IO.FileSystem.AccessControl')
    if ($null -ne $extType) {
        [System.IO.FileSystemAclExtensions]::SetAccessControl($di, $Acl)
    } else {
        $di.SetAccessControl($Acl)
    }
}

function Set-RestrictedSecretsAcl {
    param([Parameter(Mandatory)][string]$DirectoryPath)
    if (-not (Test-IsWindowsPlatform)) { return }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', $inherit, $prop, 'Allow')))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', $inherit, $prop, 'Allow')))
    if (-not (Test-IsElevatedWindows)) {
        $currentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($currentUserSid, 'FullControl', $inherit, $prop, 'Allow')))
    }
    Set-DirectoryAclCompat -DirectoryPath $DirectoryPath -Acl $acl
}

function Get-OptionalPropertyValue {
    param(
        [AllowNull()]$InputObject,
        [Parameter(Mandatory)][string]$Name
    )
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Name)) { return $InputObject[$Name] }
        return $null
    }
    $prop = $InputObject.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $null
}

function Format-PemBlock {
    param(
        [Parameter(Mandatory)][string]$Label,
        [Parameter(Mandatory)][byte[]]$DerBytes
    )
    $b64 = [System.Convert]::ToBase64String($DerBytes, [System.Base64FormattingOptions]::InsertLineBreaks)
    return "-----BEGIN $Label-----`n$b64`n-----END $Label-----`n"
}

function Resolve-KeyVaultDnsSuffix {
    param(
        [Parameter(Mandatory)][string]$Cloud,
        [string]$ExplicitSuffix
    )
    if (-not [string]::IsNullOrWhiteSpace($ExplicitSuffix)) {
        return $ExplicitSuffix.TrimStart('.')
    }
    $candidates = @(
        (Join-Path (Join-Path $PSScriptRoot 'contracts') 'cloud-profiles.json'),
        (Join-Path (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'contracts') 'cloud-profiles.json')
    )
    foreach ($cand in $candidates) {
        if (Test-Path -LiteralPath $cand -PathType Leaf) {
            $catalog = Get-Content -LiteralPath $cand -Raw | ConvertFrom-Json
            $entry = $catalog.clouds.$Cloud
            if ($null -ne $entry -and -not [string]::IsNullOrWhiteSpace($entry.keyVaultSuffix)) {
                return ([string]$entry.keyVaultSuffix).TrimStart('.')
            }
        }
    }
    throw "Could not resolve KeyVaultSuffix for cloud '$Cloud'. Supply -KeyVaultSuffix or bundle contracts/cloud-profiles.json."
}

$safeSecrets = Assert-SafeSecretPath -Path $SecretsRoot -Label 'SecretsRoot'
if (-not (Test-Path -LiteralPath $safeSecrets -PathType Container)) {
    New-Item -ItemType Directory -Path $safeSecrets -Force | Out-Null
}
$null = Assert-SafeSecretPath -Path $safeSecrets -Label 'SecretsRoot'

$kvSuffix = Resolve-KeyVaultDnsSuffix -Cloud $CloudProfile -ExplicitSuffix $KeyVaultSuffix
$kvBaseUri = "https://$KeyVaultName.$kvSuffix"
$role = 'sut'
$dnsSan = "$role.$BatchId.avdbm.local"
$uriSan = "urn:avdbm:role:${role}:$BatchId"
$subjectCn = "CN=$role-$HostId.$BatchId"
$ekuOids = @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.61111.1.2')

$ecKey = $null
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    $ecKey = New-Object System.Security.Cryptography.ECDsaCng([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
} else {
    $ecKey = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
}

$csrDer = $null
$pkcs8Der = $null
try {
    $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(
        $subjectCn,
        $ecKey,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256
    )

    $oidCollection = New-Object System.Security.Cryptography.OidCollection
    foreach ($oidVal in $ekuOids) {
        [void]$oidCollection.Add((New-Object System.Security.Cryptography.Oid($oidVal)))
    }
    $ekuExt = New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($oidCollection, $true)
    $req.CertificateExtensions.Add($ekuExt)

    $sanBuilder = New-Object System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder
    $sanBuilder.AddDnsName($dnsSan)
    $sanBuilder.AddUri(([Uri]$uriSan))
    $req.CertificateExtensions.Add($sanBuilder.Build($false))

    $csrDer = $req.CreateSigningRequest()
    if ($null -ne $ecKey.PSObject.Methods['ExportPkcs8PrivateKey']) {
        $pkcs8Der = $ecKey.ExportPkcs8PrivateKey()
    } else {
        $pkcs8Der = $ecKey.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
    }
} finally {
    if ($null -ne $ecKey) { $ecKey.Dispose() }
}

$csrPem = Format-PemBlock -Label 'CERTIFICATE REQUEST' -DerBytes $csrDer
$keyPem = Format-PemBlock -Label 'PRIVATE KEY' -DerBytes $pkcs8Der

$resourceUri = "https://$kvSuffix"
$imdsUri = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=$([Uri]::EscapeDataString($resourceUri))"
$accessToken = $null
if ($null -ne $ImdsTokenFetcher) {
    $accessToken = [string](& $ImdsTokenFetcher $imdsUri $resourceUri)
} else {
    $tokResp = Invoke-RestMethod -Method Get -Uri $imdsUri -Headers @{ Metadata = 'true' } -TimeoutSec 10
    $accessToken = [string]$tokResp.access_token
}
if ([string]::IsNullOrWhiteSpace($accessToken)) {
    throw 'Managed Identity token acquisition returned an empty access token.'
}

$leafTtlHours = [Math]::Max(1, $PlannedCeilingHours)
$enrollEndpoint = "$kvBaseUri/certificates/avdbm-batch-root-ca/sign?api-version=$EnrollmentApiVersion"
$enrollRequest = @{
    batchId        = $BatchId
    role           = $role
    hostId         = $HostId
    endpoint       = $enrollEndpoint
    accessToken    = $accessToken
    csrPem         = $csrPem
    csrBase64      = [System.Convert]::ToBase64String($csrDer)
    leafTtlHours   = $leafTtlHours
    ttlHours       = $leafTtlHours
    expectedDnsSan = $dnsSan
    expectedUriSan = $uriSan
    expectedEkus   = $ekuOids
}

$rawResp = $null
if ($null -ne $CaEnrollmentClient) {
    $rawResp = & $CaEnrollmentClient $enrollRequest
} else {
    $headers = @{
        Authorization  = "Bearer $accessToken"
        'Content-Type' = 'application/json'
    }
    $bodyJson = [ordered]@{
        role         = $role
        batchId      = $BatchId
        hostId       = $HostId
        leafTtlHours = $leafTtlHours
        csrPem       = $csrPem
    } | ConvertTo-Json -Depth 4
    $rawResp = Invoke-RestMethod -Method Post -Uri $enrollEndpoint -Headers $headers -Body $bodyJson -TimeoutSec 15
}

$signedCertPem = $null
$caCertPem = $null
if ($rawResp -is [string]) {
    $signedCertPem = $rawResp
} elseif ($null -ne $rawResp) {
    foreach ($leafKey in @('LeafCertificatePem', 'leafCertificatePem', 'certificatePem')) {
        $cand = Get-OptionalPropertyValue -InputObject $rawResp -Name $leafKey
        if (-not [string]::IsNullOrWhiteSpace([string]$cand)) {
            $signedCertPem = [string]$cand
            break
        }
    }
    if ([string]::IsNullOrWhiteSpace($signedCertPem)) {
        $cerB64 = Get-OptionalPropertyValue -InputObject $rawResp -Name 'cer'
        if (-not [string]::IsNullOrWhiteSpace([string]$cerB64)) {
            $cerBytes = [System.Convert]::FromBase64String([string]$cerB64)
            $signedCertPem = Format-PemBlock -Label 'CERTIFICATE' -DerBytes $cerBytes
        }
    }
    foreach ($caKey in @('CaCertificatePem', 'caCertificatePem')) {
        $caCand = Get-OptionalPropertyValue -InputObject $rawResp -Name $caKey
        if (-not [string]::IsNullOrWhiteSpace([string]$caCand)) {
            $caCertPem = [string]$caCand
            break
        }
    }
}

if ([string]::IsNullOrWhiteSpace($signedCertPem)) {
    throw 'CA enrollment returned an empty certificate payload.'
}
if ($signedCertPem -match 'PRIVATE KEY' -or ($null -ne $caCertPem -and $caCertPem -match 'PRIVATE KEY')) {
    throw 'Security invariant violated: CA response must never contain private key material.'
}

$keyPath = Join-Path $safeSecrets "$role.key"
$certPath = Join-Path $safeSecrets "$role.crt"
$caCertPath = if (-not [string]::IsNullOrWhiteSpace($caCertPem)) { Join-Path $safeSecrets 'ca.crt' } else { $null }
$metaPath = Join-Path $safeSecrets "$role-enrollment.json"
$targetFiles = @($keyPath, $certPath, $metaPath)
if ($null -ne $caCertPath) {
    $targetFiles += $caCertPath
}
foreach ($targetFile in $targetFiles) {
    $existingItem = Get-Item -LiteralPath $targetFile -Force -ErrorAction SilentlyContinue
    if ($null -ne $existingItem) {
        if (Test-ReparsePointEntry -Path $targetFile) {
            throw "Refusing to write to reparse point: $targetFile"
        }
    }
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$metaObj = [ordered]@{
    schema            = 'avdbm-mtls-enrollment/v1'
    batchId           = $BatchId
    role              = $role
    hostId            = $HostId
    subject           = $subjectCn
    dnsSan            = $dnsSan
    uriSan            = $uriSan
    ekuOids           = $ekuOids
    ttlHours          = $leafTtlHours
    keyVaultEndpoint  = $kvBaseUri
    caCertificatePath = $caCertPath
    enrolledAtUtc     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}
$metaJson = $metaObj | ConvertTo-Json -Depth 5

try {
    [System.IO.File]::WriteAllText($keyPath, $keyPem, $utf8NoBom)
    [System.IO.File]::WriteAllText($certPath, $signedCertPem, $utf8NoBom)
    if ($null -ne $caCertPath) {
        [System.IO.File]::WriteAllText($caCertPath, $caCertPem, $utf8NoBom)
    }
    [System.IO.File]::WriteAllText($metaPath, $metaJson, $utf8NoBom)
} catch [System.UnauthorizedAccessException] {
    if ((Test-IsWindowsPlatform) -and -not (Test-IsElevatedWindows)) {
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $prop = [System.Security.AccessControl.PropagationFlags]::None
        $ownerAcl = New-Object System.Security.AccessControl.DirectorySecurity
        $ownerAcl.SetAccessRuleProtection($true, $false)
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $ownerAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'FullControl', $inherit, $prop, 'Allow')))
        Set-DirectoryAclCompat -DirectoryPath $safeSecrets -Acl $ownerAcl
        [System.IO.File]::WriteAllText($keyPath, $keyPem, $utf8NoBom)
        [System.IO.File]::WriteAllText($certPath, $signedCertPem, $utf8NoBom)
        if ($null -ne $caCertPath) {
            [System.IO.File]::WriteAllText($caCertPath, $caCertPem, $utf8NoBom)
        }
        [System.IO.File]::WriteAllText($metaPath, $metaJson, $utf8NoBom)
    } else {
        throw
    }
} finally {
    Set-RestrictedSecretsAcl -DirectoryPath $safeSecrets
}

[pscustomobject]@{
    Enrolled          = $true
    Role              = $role
    BatchId           = $BatchId
    HostId            = $HostId
    Subject           = $subjectCn
    DnsSan            = $dnsSan
    UriSan            = $uriSan
    EkuOids           = $ekuOids
    TtlHours          = $leafTtlHours
    CertificatePath   = $certPath
    CaCertificatePath = $caCertPath
    PrivateKeyPath    = $keyPath
    MetadataPath      = $metaPath
    KeyVaultEndpoint  = $kvBaseUri
}
