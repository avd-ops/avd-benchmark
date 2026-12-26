#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Manages the ephemeral per-batch Key Vault root CA (exportable = false) and signs role CSRs.

.DESCRIPTION
Creates an ephemeral per-batch Key Vault certificate authority policy with key_props.exportable
strictly set to $false so the root CA private key never leaves Key Vault, computes leaf TTL
as ceil(PlannedCeilingHours) hours (minimum 1 hour), and signs validated PKCS#10 CSRs for
driver, sut, and sidecar roles enforcing role-distinct EKU OIDs and SANs.
Supports dependency-injected -KeyVaultSigner and -OfflineMock for $0 offline Pester verification.

.PARAMETER Action
Operation to perform: CreateCA or SignCsr.

.PARAMETER BatchId
Immutable batch identifier matching ^b[0-9]{8}-[0-9]{4}(?:-[a-z0-9._-]{1,24})?$.

.PARAMETER KeyVaultName
Name of the ephemeral batch Key Vault hosting the non-exportable root CA.

.PARAMETER CloudProfile
Target Azure cloud profile (commercial, usgov, ussec, or usnat). Defaults to commercial.

.PARAMETER PlannedCeilingHours
Planned ceiling duration in hours (H_planned_ceiling); leaf TTL is ceil(PlannedCeilingHours).

.PARAMETER TargetRole
Expected leaf certificate role when Action is SignCsr (driver, sut, or sidecar).

.PARAMETER CsrPem
PKCS#10 certificate signing request in PEM format when Action is SignCsr.

.PARAMETER CsrPath
Optional path to a PKCS#10 CSR PEM file when CsrPem is not passed inline.

.PARAMETER CaCertificateName
Key Vault certificate name for the batch root CA. Defaults to avdbm-batch-root-ca.

.PARAMETER AirGapKeyVaultSuffix
Optional Key Vault DNS suffix override for air-gapped ussec/usnat clouds.

.PARAMETER ImdsTokenFetcher
Optional dependency-injected scriptblock returning an Azure IMDS access token string.

.PARAMETER KeyVaultSigner
Optional dependency-injected scriptblock implementing CreateCA and SignCsr over Key Vault.

.PARAMETER OfflineMock
Uses an in-process ephemeral mock Key Vault CA for $0 offline verification without exporting the CA key.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateSet('CreateCA', 'SignCsr')]
    [string]$Action = 'CreateCA',

    [Parameter(Mandatory)]
    [ValidatePattern('\Ab[0-9]{8}-[0-9]{4}(?:-[a-z0-9._-]{1,24})?\z')]
    [string]$BatchId,

    [Parameter()]
    [ValidatePattern('\A[a-zA-Z0-9-]{3,24}\z')]
    [string]$KeyVaultName = 'kv-avdbm-batch',

    [Parameter()]
    [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
    [string]$CloudProfile = 'commercial',

    [Parameter()]
    [ValidateRange(0.01, 720.0)]
    [double]$PlannedCeilingHours = 2.0,

    [Parameter()]
    [Alias('Role')]
    [ValidateSet('driver', 'sut', 'sidecar')]
    [string]$TargetRole = 'driver',

    [Parameter()]
    [string]$CsrPem = '',

    [Parameter()]
    [string]$CsrPath = '',

    [Parameter()]
    [ValidatePattern('\A[a-zA-Z0-9-]{3,64}\z')]
    [string]$CaCertificateName = 'avdbm-batch-root-ca',

    [Parameter()]
    [string]$AirGapKeyVaultSuffix = '',

    [Parameter()]
    [scriptblock]$ImdsTokenFetcher,

    [Parameter()]
    [scriptblock]$KeyVaultSigner,

    [Parameter()]
    [switch]$OfflineMock
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Get-Variable -Name 'AvdBmOfflineMockVaults' -Scope Script -ErrorAction SilentlyContinue)) {
    $script:AvdBmOfflineMockVaults = @{}
}

function Get-OrCreateOfflineMockCa {
    param([Parameter(Mandatory)][string]$VaultKey)

    if (-not $script:AvdBmOfflineMockVaults.ContainsKey($VaultKey)) {
        $caKey = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $caReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            "CN=avdbm-batch-ca.$VaultKey",
            $caKey,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256
        )
        $caReq.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $true, 0, $true)
        )
        $caReq.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign -bor
                [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CrlSign,
                $true
            )
        )
        $skiExt = [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($caReq.PublicKey, $false)
        $caReq.CertificateExtensions.Add($skiExt)
        $caReq.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromSubjectKeyIdentifier($skiExt)
        )
        $now = [DateTimeOffset]::UtcNow
        $caCert = $caReq.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays(35))
        $caPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $caCert.RawData))
        $script:AvdBmOfflineMockVaults[$VaultKey] = @{
            CaCert = $caCert
            CaPem  = $caPem
        }
        $caKey.Dispose()
    }
    return $script:AvdBmOfflineMockVaults[$VaultKey]
}

function Resolve-BatchKeyVaultUri {
    param(
        [Parameter(Mandatory)][string]$VaultName,
        [Parameter(Mandatory)][string]$Cloud,
        [string]$OverrideSuffix
    )
    $repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
    $profilesPath = Join-Path $repoRoot 'contracts' 'cloud-profiles.json'
    if (-not (Test-Path -LiteralPath $profilesPath -PathType Leaf)) {
        throw "Missing cloud profiles contract: $profilesPath"
    }
    $catalog = Get-Content -LiteralPath $profilesPath -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
    $cloudKey = $Cloud.ToLowerInvariant()
    if (-not $catalog.clouds.ContainsKey($cloudKey)) {
        throw "Unsupported CloudProfile: $Cloud"
    }
    $suffix = if (-not [string]::IsNullOrWhiteSpace($OverrideSuffix)) {
        $OverrideSuffix.Trim().TrimStart('.')
    }
    else {
        [string]$catalog.clouds[$cloudKey].keyVaultSuffix
    }
    if ([string]::IsNullOrWhiteSpace($suffix)) {
        throw "Empty Key Vault DNS suffix for cloud '$cloudKey'."
    }
    return [pscustomobject]@{
        KeyVaultUri    = "https://$VaultName.$suffix"
        KeyVaultSuffix = $suffix
    }
}

function Get-RoleCertificateContract {
    param(
        [Parameter(Mandatory)][string]$Role,
        [Parameter(Mandatory)][string]$Batch
    )
    $roleOids = @{
        'driver'  = '1.3.6.1.4.1.61111.1.1'
        'sut'     = '1.3.6.1.4.1.61111.1.2'
        'sidecar' = '1.3.6.1.4.1.61111.1.3'
    }
    $standardEkus = switch ($Role) {
        'driver'  { @('1.3.6.1.5.5.7.3.2') }
        'sut'     { @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2') }
        'sidecar' { @('1.3.6.1.5.5.7.3.1') }
        default   { throw "Unsupported role: $Role" }
    }
    return [pscustomobject]@{
        Role         = $Role
        RoleEkuOid   = $roleOids[$Role]
        StandardEkus = $standardEkus
        ExpectedDns  = "$Role.$Batch.avdbm.local"
        ExpectedUri  = "urn:avdbm:role:${Role}:${Batch}"
    }
}

function Get-CsrExtensionsSummary {
    param([Parameter(Mandatory)][string]$PemText)

    $csrReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::LoadSigningRequestPem(
        $PemText,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.X509Certificates.CertificateRequestLoadOptions]::UnsafeLoadCertificateExtensions,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    )

    $ekuOids = [System.Collections.Generic.List[string]]::new()
    $dnsSans = [System.Collections.Generic.List[string]]::new()
    $uriSans = [System.Collections.Generic.List[string]]::new()

    foreach ($ext in $csrReq.CertificateExtensions) {
        if ($ext.Oid.Value -eq '2.5.29.37') {
            $ekuExt = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]$ext
            foreach ($oid in $ekuExt.EnhancedKeyUsages) {
                $ekuOids.Add($oid.Value)
            }
        }
        elseif ($ext.Oid.Value -eq '2.5.29.17') {
            $reader = [System.Formats.Asn1.AsnReader]::new(
                $ext.RawData,
                [System.Formats.Asn1.AsnEncodingRules]::DER
            )
            $seq = $reader.ReadSequence()
            while ($seq.HasData) {
                $tag = $seq.PeekTag()
                if ($tag.TagClass -eq [System.Formats.Asn1.TagClass]::ContextSpecific -and $tag.TagValue -eq 2) {
                    $dnsSans.Add([System.Text.Encoding]::ASCII.GetString($seq.ReadOctetString($tag)))
                }
                elseif ($tag.TagClass -eq [System.Formats.Asn1.TagClass]::ContextSpecific -and $tag.TagValue -eq 6) {
                    $uriSans.Add([System.Text.Encoding]::ASCII.GetString($seq.ReadOctetString($tag)))
                }
                else {
                    [void]$seq.ReadEncodedValue()
                }
            }
        }
    }

    return [pscustomobject]@{
        Request = $csrReq
        EkuOids = @($ekuOids.ToArray())
        DnsSans = @($dnsSans.ToArray())
        UriSans = @($uriSans.ToArray())
    }
}

function Get-BatchImdsToken {
    param(
        [Parameter(Mandatory)][string]$VaultSuffix,
        [scriptblock]$Fetcher
    )
    $resource = "https://$VaultSuffix"
    if ($null -ne $Fetcher) {
        $tok = & $Fetcher $resource
        if ([string]::IsNullOrWhiteSpace([string]$tok)) {
            throw 'ImdsTokenFetcher returned an empty token.'
        }
        return [string]$tok
    }
    $uri = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=$([Uri]::EscapeDataString($resource))"
    $headers = @{ Metadata = 'true' }
    $resp = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers -TimeoutSec 5
    if ($null -eq $resp -or [string]::IsNullOrWhiteSpace([string]$resp.access_token)) {
        throw 'IMDS token endpoint did not return an access_token.'
    }
    return [string]$resp.access_token
}

$kvInfo = Resolve-BatchKeyVaultUri -VaultName $KeyVaultName -Cloud $CloudProfile -OverrideSuffix $AirGapKeyVaultSuffix
$leafTtlHours = [Math]::Max(1, [int][Math]::Ceiling($PlannedCeilingHours))

if ($Action -eq 'CreateCA') {
    $caPolicy = [ordered]@{
        key_props = [ordered]@{
            exportable = $false
            kty        = 'EC'
            crv        = 'P-256'
            reuse_key  = $false
        }
        secret_props = [ordered]@{
            contentType = 'application/x-pem-file'
        }
        x509_props = [ordered]@{
            subject            = "CN=avdbm-batch-ca.$BatchId"
            key_usage          = @('keyCertSign', 'cRLSign', 'digitalSignature')
            basic_constraints  = [ordered]@{ ca = $true; path_len_constraint = 0 }
            validity_in_months = 1
        }
        issuer = [ordered]@{
            name = 'Self'
        }
        attributes = [ordered]@{
            enabled = $true
        }
    }

    $createRequest = [ordered]@{
        action            = 'CreateCA'
        batchId           = $BatchId
        keyVaultName      = $KeyVaultName
        keyVaultUri       = $kvInfo.KeyVaultUri
        caCertificateName = $CaCertificateName
        exportable        = $false
        leafTtlHours      = $leafTtlHours
        policy            = $caPolicy
    }

    if ($null -ne $KeyVaultSigner) {
        $resp = & $KeyVaultSigner 'CreateCA' $createRequest
        $caCertPem = if ($resp -is [System.Collections.IDictionary]) { [string]$resp['CaCertificatePem'] } else { [string]$resp.CaCertificatePem }
    }
    elseif ($OfflineMock) {
        $vaultEntry = Get-OrCreateOfflineMockCa -VaultKey $BatchId
        $caCertPem = [string]$vaultEntry.CaPem
    }
    else {
        $token = Get-BatchImdsToken -VaultSuffix $kvInfo.KeyVaultSuffix -Fetcher $ImdsTokenFetcher
        $kvUri = "$($kvInfo.KeyVaultUri)/certificates/$CaCertificateName/create?api-version=7.4"
        $kvBody = @{ policy = $caPolicy } | ConvertTo-Json -Depth 10
        $kvResp = Invoke-RestMethod -Method Post -Uri $kvUri -Headers @{ Authorization = "Bearer $token"; 'Content-Type' = 'application/json' } -Body $kvBody -TimeoutSec 15
        $cerBytes = [System.Convert]::FromBase64String([string]$kvResp.cer)
        $caCertPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $cerBytes))
    }

    if ($caCertPem -match 'PRIVATE KEY') {
        throw 'Security invariant violated: CA private key must never be exported from Key Vault.'
    }

    return [pscustomobject]@{
        Action            = 'CreateCA'
        BatchId           = $BatchId
        KeyVaultName      = $KeyVaultName
        KeyVaultUri       = $kvInfo.KeyVaultUri
        CaCertificateName = $CaCertificateName
        Exportable        = $false
        LeafTtlHours      = $leafTtlHours
        CaCertificatePem  = $caCertPem
        CaPrivateKeyPem   = $null
        Policy            = $caPolicy
    }
}

$resolvedCsrPem = $CsrPem
if ([string]::IsNullOrWhiteSpace($resolvedCsrPem) -and -not [string]::IsNullOrWhiteSpace($CsrPath)) {
    if (-not (Test-Path -LiteralPath $CsrPath -PathType Leaf)) {
        throw "CSR file not found: $CsrPath"
    }
    $resolvedCsrPem = Get-Content -LiteralPath $CsrPath -Raw -Encoding utf8
}
if ([string]::IsNullOrWhiteSpace($resolvedCsrPem)) {
    throw 'CsrPem or CsrPath is required when Action is SignCsr.'
}

$roleContract = Get-RoleCertificateContract -Role $TargetRole -Batch $BatchId
$csrInfo = Get-CsrExtensionsSummary -PemText $resolvedCsrPem

if ($csrInfo.EkuOids -notcontains $roleContract.RoleEkuOid) {
    throw "CSR missing required role EKU OID '$($roleContract.RoleEkuOid)' for role '$TargetRole'."
}
$extraRoleOids = @($csrInfo.EkuOids | Where-Object { $_ -match '^1\.3\.6\.1\.4\.1\.61111\.1\.' -and $_ -cne $roleContract.RoleEkuOid })
if ($extraRoleOids.Count -gt 0) {
    throw "CSR contains extra or conflicting role EKU OID(s): $($extraRoleOids -join ', ')"
}
foreach ($stdOid in $roleContract.StandardEkus) {
    if ($csrInfo.EkuOids -notcontains $stdOid) {
        throw "CSR missing required standard EKU OID '$stdOid' for role '$TargetRole'."
    }
}
$expectedDnsRx = "^$([regex]::Escape($roleContract.ExpectedDns))$"
$expectedUriRx = "^$([regex]::Escape($roleContract.ExpectedUri))$"
if ($csrInfo.DnsSans.Count -eq 0 -or (@($csrInfo.DnsSans | Where-Object { $_ -notmatch $expectedDnsRx }).Count -gt 0)) {
    throw "CSR DNS SANs must match '$($roleContract.ExpectedDns)' without conflicting entries."
}
if ($csrInfo.UriSans.Count -eq 0 -or (@($csrInfo.UriSans | Where-Object { $_ -notmatch $expectedUriRx }).Count -gt 0)) {
    throw "CSR URI SANs must match '$($roleContract.ExpectedUri)' without conflicting entries."
}
foreach ($other in @('driver', 'sut', 'sidecar')) {
    if ($other -eq $TargetRole) { continue }
    if (@($csrInfo.DnsSans | Where-Object { $_.ToLowerInvariant().StartsWith("$other.") }).Count -gt 0 -or
        @($csrInfo.UriSans | Where-Object { $_.ToLowerInvariant().StartsWith("urn:avdbm:role:${other}:") }).Count -gt 0) {
        throw "CSR contains conflicting SAN for role '$other'."
    }
}

$notBeforeUtc = [DateTimeOffset]::UtcNow.AddMinutes(-1)
$notAfterUtc = $notBeforeUtc.AddHours($leafTtlHours).AddMinutes(1)

$signRequest = [ordered]@{
    action            = 'SignCsr'
    batchId           = $BatchId
    keyVaultName      = $KeyVaultName
    keyVaultUri       = $kvInfo.KeyVaultUri
    caCertificateName = $CaCertificateName
    role              = $TargetRole
    roleEkuOid        = $roleContract.RoleEkuOid
    standardEkus      = $roleContract.StandardEkus
    dnsSan            = $roleContract.ExpectedDns
    uriSan            = $roleContract.ExpectedUri
    leafTtlHours      = $leafTtlHours
    notBeforeUtc      = $notBeforeUtc.ToString('o')
    notAfterUtc       = $notAfterUtc.ToString('o')
    csrPem            = $resolvedCsrPem
    exportableCaKey   = $false
}

if ($null -ne $KeyVaultSigner) {
    $signResp = & $KeyVaultSigner 'SignCsr' $signRequest
    $leafPem = if ($signResp -is [System.Collections.IDictionary]) { [string]$signResp['LeafCertificatePem'] } else { [string]$signResp.LeafCertificatePem }
    $caPemOut = if ($signResp -is [System.Collections.IDictionary]) { [string]$signResp['CaCertificatePem'] } else { [string]$signResp.CaCertificatePem }
}
elseif ($OfflineMock) {
    $vaultEntry = Get-OrCreateOfflineMockCa -VaultKey $BatchId
    $serial = [byte[]]::new(16)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
    $hasAki = @($csrInfo.Request.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.35' }).Count -gt 0
    if (-not $hasAki) {
        $csrInfo.Request.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($vaultEntry.CaCert, $true, $false)
        )
    }
    $leafCert = $csrInfo.Request.Create($vaultEntry.CaCert, $notBeforeUtc, $notAfterUtc, $serial)
    try {
        $leafPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $leafCert.RawData))
    }
    finally {
        $leafCert.Dispose()
    }
    $caPemOut = [string]$vaultEntry.CaPem
}
else {
    $token = Get-BatchImdsToken -VaultSuffix $kvInfo.KeyVaultSuffix -Fetcher $ImdsTokenFetcher
    $signUri = "$($kvInfo.KeyVaultUri)/certificates/$CaCertificateName/sign?api-version=7.4"
    $signBody = $signRequest | ConvertTo-Json -Depth 8
    $kvSignResp = Invoke-RestMethod -Method Post -Uri $signUri -Headers @{ Authorization = "Bearer $token"; 'Content-Type' = 'application/json' } -Body $signBody -TimeoutSec 15
    $leafPem = [string]$kvSignResp.leafCertificatePem
    $caPemOut = [string]$kvSignResp.caCertificatePem
}

if ([string]::IsNullOrWhiteSpace($leafPem) -or $leafPem -match 'PRIVATE KEY' -or $caPemOut -match 'PRIVATE KEY') {
    throw 'Invalid signing response: private keys must never be returned by Key Vault CA.'
}

return [pscustomobject]@{
    Action             = 'SignCsr'
    BatchId            = $BatchId
    Role               = $TargetRole
    RoleEkuOid         = $roleContract.RoleEkuOid
    DnsSan             = $roleContract.ExpectedDns
    UriSan             = $roleContract.ExpectedUri
    ExportableCaKey    = $false
    LeafTtlHours       = $leafTtlHours
    NotBeforeUtc       = $notBeforeUtc
    NotAfterUtc        = $notAfterUtc
    LeafCertificatePem = $leafPem
    CaCertificatePem   = $caPemOut
    CaPrivateKeyPem    = $null
}
