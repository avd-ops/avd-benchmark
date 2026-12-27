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

.PARAMETER CaKeyId
Optional Key Vault key identifier URI (kid) for signing CSRs when known.

.PARAMETER CaCertificatePem
Optional PEM-encoded CA certificate when signing CSRs against an existing Key Vault key.

.PARAMETER AirGapKeyVaultSuffix
Optional Key Vault DNS suffix override for air-gapped ussec/usnat clouds.

.PARAMETER ImdsTokenFetcher
Optional dependency-injected scriptblock returning an Azure IMDS access token string.

.PARAMETER KeyVaultSigner
Optional dependency-injected scriptblock implementing CreateCA and SignCsr over Key Vault.

.PARAMETER HttpRequester
Optional dependency-injected scriptblock executing Key Vault HTTP requests ($Method, $Uri, $Headers, $Body).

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
    [string]$CaKeyId = '',

    [Parameter()]
    [string]$CaCertificatePem = '',

    [Parameter()]
    [string]$AirGapKeyVaultSuffix = '',

    [Parameter()]
    [scriptblock]$ImdsTokenFetcher,

    [Parameter()]
    [scriptblock]$KeyVaultSigner,

    [Parameter()]
    [scriptblock]$HttpRequester,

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
        Request            = $csrReq
        EkuOids            = @($ekuOids.ToArray())
        DnsSans            = @($dnsSans.ToArray())
        UriSans            = @($uriSans.ToArray())
        HasBasicConstraint = (@($csrReq.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' }).Count -gt 0)
        RequestsCa         = (@($csrReq.CertificateExtensions | Where-Object {
            $_.Oid.Value -eq '2.5.29.19' -and ([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$_).CertificateAuthority
        }).Count -gt 0)
    }
}

function Get-BatchOptionalProp {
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

function Test-BatchKeyVaultKeyUri {
    param(
        [Parameter(Mandatory)][string]$KeyUri,
        [Parameter(Mandatory)][string]$ExpectedVaultUri
    )
    if ([string]::IsNullOrWhiteSpace($KeyUri)) {
        throw 'Key Vault key identifier (kid) cannot be empty.'
    }
    $parsedKey = $null
    if (-not [Uri]::TryCreate($KeyUri, [System.UriKind]::Absolute, [ref]$parsedKey)) {
        throw "Invalid Key Vault kid URI: $KeyUri"
    }
    if ($parsedKey.Scheme -ine 'https') {
        throw "Refusing non-HTTPS Key Vault kid URI: $KeyUri"
    }
    if (-not [string]::IsNullOrEmpty($parsedKey.UserInfo)) {
        throw "Refusing Key Vault kid URI containing userinfo: $KeyUri"
    }
    $expected = [Uri]$ExpectedVaultUri
    if ($parsedKey.Host -ine $expected.Host) {
        throw "Refusing Key Vault kid URI with mismatched host '$($parsedKey.Host)' (expected '$($expected.Host)')."
    }
    if (-not $parsedKey.IsDefaultPort -and $parsedKey.Port -ne $expected.Port) {
        throw "Refusing Key Vault kid URI with unexpected port '$($parsedKey.Port)'."
    }
    return $parsedKey
}

function Invoke-BatchKeyVaultHttp {
    param(
        [Parameter(Mandatory)][ValidateSet('Get', 'Post', 'Put')][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][hashtable]$Headers,
        [AllowNull()][string]$Body = $null,
        [scriptblock]$Requester = $null,
        [int]$TimeoutSec = 15
    )
    if ($null -ne $Requester) {
        return (& $Requester $Method $Uri $Headers $Body)
    }
    if ($Method -eq 'Get') {
        return Invoke-RestMethod -Method Get -Uri $Uri -Headers $Headers -TimeoutSec $TimeoutSec
    }
    if ($Method -eq 'Put') {
        return Invoke-RestMethod -Method Put -Uri $Uri -Headers $Headers -Body $Body -TimeoutSec $TimeoutSec
    }
    return Invoke-RestMethod -Method Post -Uri $Uri -Headers $Headers -Body $Body -TimeoutSec $TimeoutSec
}

function ConvertTo-BatchBase64Url {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    return ([System.Convert]::ToBase64String($Bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function ConvertFrom-BatchBase64Url {
    param([Parameter(Mandatory)][string]$Text)
    $padded = $Text.Replace('-', '+').Replace('_', '/')
    $mod = $padded.Length % 4
    if ($mod -eq 2) { $padded += '==' }
    elseif ($mod -eq 3) { $padded += '=' }
    elseif ($mod -eq 1) { throw 'Invalid base64url length.' }
    return ,([byte[]][System.Convert]::FromBase64String($padded))
}

function Convert-BatchIeeeP1363ToDerEcdsaSignature {
    param([Parameter(Mandatory)][byte[]]$RawSignature)
    if ($RawSignature.Length -ne 64) {
        throw "Expected 64-byte ES256 P1363 signature from Key Vault, got $($RawSignature.Length) bytes."
    }
    $encodeDerInt = {
        param([byte[]]$Slice)
        $idx = 0
        while ($idx -lt ($Slice.Length - 1) -and $Slice[$idx] -eq 0) {
            $idx++
        }
        $trimmedLen = $Slice.Length - $idx
        $needPad = (($Slice[$idx] -band 0x80) -ne 0)
        $intLen = $trimmedLen + $(if ($needPad) { 1 } else { 0 })
        $out = [byte[]]::new(2 + $intLen)
        $out[0] = 0x02
        $out[1] = [byte]$intLen
        $destOffset = 2
        if ($needPad) {
            $out[2] = 0x00
            $destOffset = 3
        }
        [System.Buffer]::BlockCopy($Slice, $idx, $out, $destOffset, $trimmedLen)
        return ,([byte[]]$out)
    }

    $rSlice = [byte[]]::new(32)
    $sSlice = [byte[]]::new(32)
    [System.Buffer]::BlockCopy($RawSignature, 0, $rSlice, 0, 32)
    [System.Buffer]::BlockCopy($RawSignature, 32, $sSlice, 0, 32)
    [byte[]]$rDer = & $encodeDerInt $rSlice
    [byte[]]$sDer = & $encodeDerInt $sSlice
    $seqLen = $rDer.Length + $sDer.Length
    $seq = [byte[]]::new(2 + $seqLen)
    $seq[0] = 0x30
    $seq[1] = [byte]$seqLen
    [System.Buffer]::BlockCopy($rDer, 0, $seq, 2, $rDer.Length)
    [System.Buffer]::BlockCopy($sDer, 0, $seq, 2 + $rDer.Length, $sDer.Length)
    return ,([byte[]]$seq)
}

function Read-BatchDerTlv {
    param(
        [Parameter(Mandatory)][byte[]]$Buffer,
        [Parameter(Mandatory)][int]$Offset
    )
    if ($Offset -ge $Buffer.Length) { throw 'Unexpected end of DER buffer.' }
    $tag = $Buffer[$Offset]
    $pos = $Offset + 1
    if ($pos -ge $Buffer.Length) { throw 'Truncated DER length.' }
    $lenByte = $Buffer[$pos]
    $pos++
    $len = 0
    if (($lenByte -band 0x80) -eq 0) {
        $len = [int]$lenByte
    }
    else {
        $numOctets = $lenByte -band 0x7F
        if ($numOctets -eq 0 -or $numOctets -gt 4 -or ($pos + $numOctets) -gt $Buffer.Length) {
            throw 'Invalid DER length encoding.'
        }
        for ($i = 0; $i -lt $numOctets; $i++) {
            $len = ($len -shl 8) -bor [int]$Buffer[$pos + $i]
        }
        $pos += $numOctets
    }
    if ($len -lt 0 -or ($pos + $len) -gt $Buffer.Length) {
        throw 'DER TLV extends beyond buffer.'
    }
    return [pscustomobject]@{
        Tag          = $tag
        HeaderLength = ($pos - $Offset)
        ValueOffset  = $pos
        ValueLength  = $len
        TotalLength  = ($pos - $Offset) + $len
    }
}

function Test-BatchLeafSignedByCa {
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$LeafCert,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$CaCert
    )
    $raw = $LeafCert.RawData
    $outer = Read-BatchDerTlv -Buffer $raw -Offset 0
    if ($outer.Tag -ne 0x30) { throw 'Leaf certificate is not a DER SEQUENCE.' }

    $tbsOffset = $outer.ValueOffset
    $tbsTlv = Read-BatchDerTlv -Buffer $raw -Offset $tbsOffset
    $tbsBytes = [byte[]]::new($tbsTlv.TotalLength)
    [System.Buffer]::BlockCopy($raw, $tbsOffset, $tbsBytes, 0, $tbsTlv.TotalLength)

    $algOffset = $tbsOffset + $tbsTlv.TotalLength
    $algTlv = Read-BatchDerTlv -Buffer $raw -Offset $algOffset
    $sigOffset = $algOffset + $algTlv.TotalLength
    $sigTlv = Read-BatchDerTlv -Buffer $raw -Offset $sigOffset
    if ($sigTlv.Tag -ne 0x03 -or $sigTlv.ValueLength -lt 2) {
        throw 'Leaf certificate signatureValue is not a valid BIT STRING.'
    }
    if ($raw[$sigTlv.ValueOffset] -ne 0x00) {
        throw 'Leaf certificate signatureValue has non-zero unused bits.'
    }
    $sigDerSeq = Read-BatchDerTlv -Buffer $raw -Offset ($sigTlv.ValueOffset + 1)
    if ($sigDerSeq.Tag -ne 0x30) {
        throw 'ECDSA signatureValue is not a DER SEQUENCE.'
    }
    $rTlv = Read-BatchDerTlv -Buffer $raw -Offset $sigDerSeq.ValueOffset
    $sTlv = Read-BatchDerTlv -Buffer $raw -Offset ($sigDerSeq.ValueOffset + $rTlv.TotalLength)
    if ($rTlv.Tag -ne 0x02 -or $sTlv.Tag -ne 0x02) {
        throw 'ECDSA signature SEQUENCE must contain two INTEGERs.'
    }
    $p1363 = [byte[]]::new(64)
    $copyCoord = {
        param([int]$ValOff, [int]$ValLen, [int]$DestOff)
        $off = $ValOff
        $len = $ValLen
        while ($len -gt 0 -and $raw[$off] -eq 0x00) {
            $off++
            $len--
        }
        if ($len -gt 32) {
            throw 'ECDSA signature coordinate exceeds 32 bytes.'
        }
        if ($len -gt 0) {
            [System.Buffer]::BlockCopy($raw, $off, $p1363, $DestOff + (32 - $len), $len)
        }
    }
    & $copyCoord $rTlv.ValueOffset $rTlv.ValueLength 0
    & $copyCoord $sTlv.ValueOffset $sTlv.ValueLength 32

    $caPub = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($CaCert)
    if ($null -eq $caPub) {
        throw 'CA certificate does not contain an ECDSA public key.'
    }
    try {
        if (-not $caPub.VerifyData($tbsBytes, $p1363, [System.Security.Cryptography.HashAlgorithmName]::SHA256)) {
            throw 'Issued leaf certificate signature failed cryptographic verification against CA public key.'
        }
    }
    finally {
        $caPub.Dispose()
    }
}

function Initialize-BatchKeyVaultSignerType {
    if (-not ('AvdBm.KeyVaultEcdsaSignatureGenerator' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AvdBm {
    public delegate byte[] SignTbsHandler(byte[] tbsCertificate);

    public sealed class KeyVaultEcdsaSignatureGenerator : X509SignatureGenerator {
        private readonly X509SignatureGenerator _inner;
        private readonly SignTbsHandler _signer;

        public KeyVaultEcdsaSignatureGenerator(ECDsa caPublicKey, SignTbsHandler signer) {
            _inner = X509SignatureGenerator.CreateForECDsa(caPublicKey);
            _signer = signer;
        }

        protected override PublicKey BuildPublicKey() {
            return _inner.PublicKey;
        }

        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) {
            return _inner.GetSignatureAlgorithmIdentifier(hashAlgorithm);
        }

        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) {
            return _signer(data);
        }
    }
}
'@
    }
}

function New-BatchLeafFromKeyVaultKey {
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.CertificateRequest]$Request,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$CaCert,
        [Parameter(Mandatory)][string]$KeyId,
        [Parameter(Mandatory)][string]$ExpectedVaultUri,
        [Parameter(Mandatory)][string]$AccessToken,
        [Parameter(Mandatory)][datetimeoffset]$NotBefore,
        [Parameter(Mandatory)][datetimeoffset]$NotAfter,
        [scriptblock]$Requester = $null
    )
    $null = Test-BatchKeyVaultKeyUri -KeyUri $KeyId -ExpectedVaultUri $ExpectedVaultUri
    Initialize-BatchKeyVaultSignerType

    $hasBc = @($Request.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' }).Count -gt 0
    if (-not $hasBc) {
        $Request.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true)
        )
    }
    $hasKu = @($Request.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.15' }).Count -gt 0
    if (-not $hasKu) {
        $Request.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,
                $true
            )
        )
    }
    $hasSki = @($Request.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.14' }).Count -gt 0
    if (-not $hasSki) {
        $Request.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($Request.PublicKey, $false)
        )
    }
    $hasAki = @($Request.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.35' }).Count -gt 0
    if (-not $hasAki) {
        $caHasSki = @($CaCert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.14' }).Count -gt 0
        $Request.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($CaCert, $caHasSki, -not $caHasSki)
        )
    }

    $nb = $NotBefore
    $na = $NotAfter
    $caNotBefore = [datetimeoffset]$CaCert.NotBefore
    $caNotAfter = [datetimeoffset]$CaCert.NotAfter
    if ($caNotBefore -gt $nb -and $caNotBefore -lt $na) {
        $nb = $caNotBefore
    }
    if ($caNotAfter -lt $na -and $caNotAfter -gt $nb) {
        $na = $caNotAfter
    }

    $serial = [byte[]]::new(16)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
    $serial[0] = ($serial[0] -band 0x7F) -bor 0x01

    $signUri = ($KeyId.TrimEnd('/')) + '/sign?api-version=7.4'
    $caPub = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($CaCert)
    if ($null -eq $caPub) {
        throw 'CA certificate does not expose an ECDSA public key.'
    }
    try {
        $signCallback = [AvdBm.SignTbsHandler]{
            param([byte[]]$tbsBytes)
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $digest = $sha.ComputeHash($tbsBytes)
            }
            finally {
                $sha.Dispose()
            }
            $signBody = ([ordered]@{
                alg   = 'ES256'
                value = (ConvertTo-BatchBase64Url -Bytes $digest)
            }) | ConvertTo-Json -Depth 3
            $signResp = Invoke-BatchKeyVaultHttp -Method 'Post' -Uri $signUri -Headers @{
                Authorization  = "Bearer $AccessToken"
                'Content-Type' = 'application/json'
            } -Body $signBody -Requester $Requester
            $sigB64Url = [string](Get-BatchOptionalProp -InputObject $signResp -Name 'value')
            if ([string]::IsNullOrWhiteSpace($sigB64Url)) {
                throw 'Key Vault sign response missing signature value.'
            }
            $rawSig = ConvertFrom-BatchBase64Url -Text $sigB64Url
            return (Convert-BatchIeeeP1363ToDerEcdsaSignature -RawSignature $rawSig)
        }
        $sigGen = New-Object AvdBm.KeyVaultEcdsaSignatureGenerator($caPub, $signCallback)
        $leafCert = $Request.Create($CaCert.SubjectName, $sigGen, $nb, $na, $serial)
        try {
            Test-BatchLeafSignedByCa -LeafCert $leafCert -CaCert $CaCert
            return [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $leafCert.RawData))
        }
        finally {
            $leafCert.Dispose()
        }
    }
    finally {
        $caPub.Dispose()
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
            key_ops    = @('sign', 'verify')
        }
        secret_props = [ordered]@{
            contentType = 'application/json'
        }
        x509_props = [ordered]@{
            subject           = "CN=avdbm-batch-ca.$BatchId"
            key_usage         = @('keyCertSign', 'cRLSign', 'digitalSignature')
            basic_constraints = [ordered]@{ ca = $true; path_len_constraint = 0 }
            validity_months   = 1
        }
        issuer = [ordered]@{
            name = 'KeyBackedSelf'
        }
        attributes = [ordered]@{
            enabled    = $true
            exportable = $false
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

    $caKeyIdOut = $null
    if ($null -ne $KeyVaultSigner) {
        $resp = & $KeyVaultSigner 'CreateCA' $createRequest
        $caCertPem = if ($resp -is [System.Collections.IDictionary]) { [string]$resp['CaCertificatePem'] } else { [string]$resp.CaCertificatePem }
        $caKeyIdOut = [string](Get-BatchOptionalProp -InputObject $resp -Name 'CaKeyId')
    }
    elseif ($OfflineMock) {
        $vaultEntry = Get-OrCreateOfflineMockCa -VaultKey $BatchId
        $caCertPem = [string]$vaultEntry.CaPem
    }
    else {
        $token = Get-BatchImdsToken -VaultSuffix $kvInfo.KeyVaultSuffix -Fetcher $ImdsTokenFetcher
        $authHeaders = @{ Authorization = "Bearer $token"; 'Content-Type' = 'application/json' }
        $keyCreateUri = "$($kvInfo.KeyVaultUri)/keys/$CaCertificateName/create?api-version=7.4"
        $keyCreateBody = ([ordered]@{
            kty        = 'EC'
            crv        = 'P-256'
            key_ops    = @('sign', 'verify')
            attributes = [ordered]@{
                enabled    = $true
                exportable = $false
            }
        }) | ConvertTo-Json -Depth 6
        $keyResp = Invoke-BatchKeyVaultHttp -Method 'Post' -Uri $keyCreateUri -Headers $authHeaders -Body $keyCreateBody -Requester $HttpRequester

        $respAttrs = Get-BatchOptionalProp -InputObject $keyResp -Name 'attributes'
        $respExportable = Get-BatchOptionalProp -InputObject $respAttrs -Name 'exportable'
        if ($respExportable -eq $true) {
            throw 'Security invariant violated: Key Vault CA key attributes.exportable must not be true.'
        }

        $keyObj = Get-BatchOptionalProp -InputObject $keyResp -Name 'key'
        $kidVal = [string](Get-BatchOptionalProp -InputObject $keyObj -Name 'kid')
        $xB64Url = [string](Get-BatchOptionalProp -InputObject $keyObj -Name 'x')
        $yB64Url = [string](Get-BatchOptionalProp -InputObject $keyObj -Name 'y')
        if ([string]::IsNullOrWhiteSpace($kidVal) -or [string]::IsNullOrWhiteSpace($xB64Url) -or [string]::IsNullOrWhiteSpace($yB64Url)) {
            throw "Key Vault key '$CaCertificateName' response missing kid, x, or y."
        }
        $null = Test-BatchKeyVaultKeyUri -KeyUri $kidVal -ExpectedVaultUri $kvInfo.KeyVaultUri

        $rawX = ConvertFrom-BatchBase64Url -Text $xB64Url
        $rawY = ConvertFrom-BatchBase64Url -Text $yB64Url
        if ($rawX.Length -gt 32 -or $rawY.Length -gt 32) {
            throw 'Key Vault EC P-256 public coordinate exceeds 32 bytes.'
        }
        $coordX = [byte[]]::new(32)
        $coordY = [byte[]]::new(32)
        [System.Buffer]::BlockCopy($rawX, 0, $coordX, 32 - $rawX.Length, $rawX.Length)
        [System.Buffer]::BlockCopy($rawY, 0, $coordY, 32 - $rawY.Length, $rawY.Length)

        Initialize-BatchKeyVaultSignerType
        $ecParams = [System.Security.Cryptography.ECParameters]::new()
        $ecParams.Curve = [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256
        $qPoint = [System.Security.Cryptography.ECPoint]::new()
        $qPoint.X = $coordX
        $qPoint.Y = $coordY
        $ecParams.Q = $qPoint

        $caPub = [System.Security.Cryptography.ECDsa]::Create($ecParams)
        try {
            $spkiBytes = $caPub.ExportSubjectPublicKeyInfo()
            [int]$bytesRead = 0
            $pubKeyObj = [System.Security.Cryptography.X509Certificates.PublicKey]::CreateFromSubjectPublicKeyInfo($spkiBytes, [ref]$bytesRead)
            $dn = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new("CN=avdbm-batch-ca.$BatchId")
            $caReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                $dn,
                $pubKeyObj,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256
            )
            $caReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $true, 0, $true)
            )
            $caReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                    [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign -bor
                    [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CrlSign -bor
                    [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,
                    $true
                )
            )
            $caReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($pubKeyObj, $false)
            )

            $serial = [byte[]]::new(16)
            [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
            $serial[0] = ($serial[0] -band 0x7F) -bor 0x01
            $nowUtc = [DateTimeOffset]::UtcNow
            $caNotBefore = $nowUtc.AddMinutes(-1)
            $caNotAfter = $nowUtc.AddDays(30)

            $signUri = ($kidVal.TrimEnd('/')) + '/sign?api-version=7.4'
            $signCallback = [AvdBm.SignTbsHandler]{
                param([byte[]]$tbsBytes)
                $sha = [System.Security.Cryptography.SHA256]::Create()
                try {
                    $digest = $sha.ComputeHash($tbsBytes)
                }
                finally {
                    $sha.Dispose()
                }
                $signBody = ([ordered]@{
                    alg   = 'ES256'
                    value = (ConvertTo-BatchBase64Url -Bytes $digest)
                }) | ConvertTo-Json -Depth 3
                $signResp = Invoke-BatchKeyVaultHttp -Method 'Post' -Uri $signUri -Headers $authHeaders -Body $signBody -Requester $HttpRequester
                $sigB64Url = [string](Get-BatchOptionalProp -InputObject $signResp -Name 'value')
                if ([string]::IsNullOrWhiteSpace($sigB64Url)) {
                    throw 'Key Vault sign response missing signature value.'
                }
                $rawSig = ConvertFrom-BatchBase64Url -Text $sigB64Url
                return (Convert-BatchIeeeP1363ToDerEcdsaSignature -RawSignature $rawSig)
            }
            $sigGen = New-Object AvdBm.KeyVaultEcdsaSignatureGenerator($caPub, $signCallback)
            $caCertObj = $caReq.Create($dn, $sigGen, $caNotBefore, $caNotAfter, $serial)
            try {
                Test-BatchLeafSignedByCa -LeafCert $caCertObj -CaCert $caCertObj
                $bcExt = @($caCertObj.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })[0]
                if ($null -eq $bcExt -or -not ([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$bcExt).CertificateAuthority) {
                    throw 'Generated Key Vault root CA certificate missing BasicConstraints CA=true.'
                }
                $cerBytes = $caCertObj.RawData
                $cerB64 = [System.Convert]::ToBase64String($cerBytes)
                $caCertPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $cerBytes))
            }
            finally {
                $caCertObj.Dispose()
            }
        }
        finally {
            $caPub.Dispose()
        }

        if ($caCertPem -match 'PRIVATE KEY') {
            throw 'Security invariant violated: CA private key must never be exported from Key Vault.'
        }

        $publicBundleJson = ([ordered]@{
            cer = $cerB64
            kid = $kidVal
        }) | ConvertTo-Json -Compress
        $secretPutUri = "$($kvInfo.KeyVaultUri)/secrets/${CaCertificateName}-public?api-version=7.4"
        $secretPutBody = ([ordered]@{
            value       = $publicBundleJson
            contentType = 'application/json'
        }) | ConvertTo-Json -Depth 3
        $null = Invoke-BatchKeyVaultHttp -Method 'Put' -Uri $secretPutUri -Headers $authHeaders -Body $secretPutBody -Requester $HttpRequester
        $caKeyIdOut = $kidVal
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
        CaKeyId           = $caKeyIdOut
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
if ($csrInfo.RequestsCa) {
    throw 'CSR must not request BasicConstraints CA=true for a leaf certificate.'
}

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
    $serial[0] = ($serial[0] -band 0x7F) -bor 0x01
    if (-not $csrInfo.HasBasicConstraint) {
        $csrInfo.Request.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true)
        )
    }
    $hasKu = @($csrInfo.Request.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.15' }).Count -gt 0
    if (-not $hasKu) {
        $csrInfo.Request.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,
                $true
            )
        )
    }
    $hasAki = @($csrInfo.Request.CertificateExtensions | Where-Object { $_.Oid.Value -eq '2.5.29.35' }).Count -gt 0
    if (-not $hasAki) {
        $caHasSki = @($vaultEntry.CaCert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.14' }).Count -gt 0
        $csrInfo.Request.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($vaultEntry.CaCert, $caHasSki, -not $caHasSki)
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
    $resolvedKeyId = $CaKeyId
    $resolvedCaPem = $CaCertificatePem
    if ([string]::IsNullOrWhiteSpace($resolvedKeyId) -or [string]::IsNullOrWhiteSpace($resolvedCaPem)) {
        $cerB64 = ''
        $secretKid = ''
        $publicSecretUri = "$($kvInfo.KeyVaultUri)/secrets/${CaCertificateName}-public?api-version=7.4"
        try {
            $secResp = Invoke-BatchKeyVaultHttp -Method 'Get' -Uri $publicSecretUri -Headers @{ Authorization = "Bearer $token" } -Requester $HttpRequester
            $secVal = [string](Get-BatchOptionalProp -InputObject $secResp -Name 'value')
            if (-not [string]::IsNullOrWhiteSpace($secVal)) {
                $parsedMeta = $secVal | ConvertFrom-Json
                $candCer = [string](Get-BatchOptionalProp -InputObject $parsedMeta -Name 'cer')
                $candKid = [string](Get-BatchOptionalProp -InputObject $parsedMeta -Name 'kid')
                if (-not [string]::IsNullOrWhiteSpace($candCer) -and -not [string]::IsNullOrWhiteSpace($candKid)) {
                    $cerB64 = $candCer
                    $secretKid = $candKid
                }
            }
        }
        catch {
            # Fall back to the legacy certificate endpoint when the key-backed public CA secret is absent.
        }

        if (-not [string]::IsNullOrWhiteSpace($cerB64) -and -not [string]::IsNullOrWhiteSpace($secretKid)) {
            if ([string]::IsNullOrWhiteSpace($resolvedKeyId)) {
                $resolvedKeyId = $secretKid
            }
            if ([string]::IsNullOrWhiteSpace($resolvedCaPem)) {
                $resolvedCaPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', [System.Convert]::FromBase64String($cerB64)))
            }
        }
        else {
            $certGetUri = "$($kvInfo.KeyVaultUri)/certificates/${CaCertificateName}?api-version=7.4"
            $certResp = Invoke-BatchKeyVaultHttp -Method 'Get' -Uri $certGetUri -Headers @{ Authorization = "Bearer $token" } -Requester $HttpRequester
            if ([string]::IsNullOrWhiteSpace($resolvedKeyId)) {
                $resolvedKeyId = [string](Get-BatchOptionalProp -InputObject $certResp -Name 'kid')
            }
            if ([string]::IsNullOrWhiteSpace($resolvedCaPem)) {
                $cerB64 = [string](Get-BatchOptionalProp -InputObject $certResp -Name 'cer')
                if ([string]::IsNullOrWhiteSpace($cerB64)) {
                    throw "Key Vault CA '$CaCertificateName' response missing cer."
                }
                $resolvedCaPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', [System.Convert]::FromBase64String($cerB64)))
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($resolvedKeyId)) {
        throw "Key Vault CA '$CaCertificateName' response missing kid."
    }
    $caCertObj = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($resolvedCaPem)
    try {
        $leafPem = New-BatchLeafFromKeyVaultKey `
            -Request $csrInfo.Request `
            -CaCert $caCertObj `
            -KeyId $resolvedKeyId `
            -ExpectedVaultUri $kvInfo.KeyVaultUri `
            -AccessToken $token `
            -NotBefore $notBeforeUtc `
            -NotAfter $notAfterUtc `
            -Requester $HttpRequester
    }
    finally {
        $caCertObj.Dispose()
    }
    $caPemOut = $resolvedCaPem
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
