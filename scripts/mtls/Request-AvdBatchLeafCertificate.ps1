#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Generates a local mTLS private key and CSR and enrolls via Managed Identity over a Private Endpoint.

.DESCRIPTION
Generates an ECDSA P-256 private key locally inside a protected, reparse-point-free directory
(%ProgramData%\AvdBenchmark\Secrets on Windows with SYSTEM and Administrators FullControl only;
/etc/avdbm/secrets/ on Linux with 0700/0600 permissions). Builds a PKCS#10 CSR carrying the
role-specific enterprise EKU OID (1.3.6.1.4.1.61111.1.{1|2|3}), standard TLS EKUs, DNS SAN,
and URI SAN, then authenticates using Managed Identity (IMDS token) over the batch Key Vault
Private Endpoint without shared nonces or Run Command arguments.

.PARAMETER BatchId
Immutable batch identifier matching ^b[0-9]{8}-[0-9]{4}(?:-[a-z0-9._-]{1,24})?$.

.PARAMETER Role
Host mTLS role: driver, sut, or sidecar.

.PARAMETER HostId
Short host identifier included in the leaf certificate Common Name (CN). Defaults to 01.

.PARAMETER KeyVaultName
Name of the ephemeral batch Key Vault hosting the non-exportable root CA.

.PARAMETER CloudProfile
Target Azure cloud profile (commercial, usgov, ussec, or usnat). Defaults to commercial.

.PARAMETER AirGapKeyVaultSuffix
Optional Key Vault DNS suffix override for air-gapped ussec/usnat clouds.

.PARAMETER SecretsRoot
Directory where the local private key and issued certificates are stored. Defaults to
%ProgramData%\AvdBenchmark\Secrets on Windows or /etc/avdbm/secrets on Linux/macOS.

.PARAMETER PlannedCeilingHours
Planned ceiling duration in hours used to request the batch-scoped leaf TTL. Defaults to 2.0.

.PARAMETER EnrollmentEndpoint
Optional Private Endpoint enrollment URL override (defaults to https://<KeyVaultName>.<kvSuffix>).

.PARAMETER ImdsTokenFetcher
Optional dependency-injected scriptblock returning an Azure IMDS Managed Identity token.

.PARAMETER CaEnrollmentClient
Optional dependency-injected scriptblock submitting the CSR over PE using the MI bearer token.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('\Ab[0-9]{8}-[0-9]{4}(?:-[a-z0-9._-]{1,24})?\z')]
    [string]$BatchId,

    [Parameter(Mandatory)]
    [ValidateSet('driver', 'sut', 'sidecar')]
    [string]$Role,

    [Parameter()]
    [ValidatePattern('\A[a-zA-Z0-9-]{1,32}\z')]
    [string]$HostId = '01',

    [Parameter(Mandatory)]
    [ValidatePattern('\A[a-zA-Z0-9-]{3,24}\z')]
    [string]$KeyVaultName,

    [Parameter()]
    [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
    [string]$CloudProfile = 'commercial',

    [Parameter()]
    [string]$AirGapKeyVaultSuffix = '',

    [Parameter()]
    [string]$SecretsRoot = '',

    [Parameter()]
    [ValidateRange(0.01, 720.0)]
    [double]$PlannedCeilingHours = 2.0,

    [Parameter()]
    [string]$EnrollmentEndpoint = '',

    [Parameter()]
    [scriptblock]$ImdsTokenFetcher,

    [Parameter()]
    [scriptblock]$CaEnrollmentClient
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($IsWindows -and -not ('AvdBm.NativeReparseGuard' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace AvdBm {
    public static class NativeReparseGuard {
        private const uint FILE_READ_ATTRIBUTES = 0x0080;
        private const uint FILE_SHARE_ALL = 0x00000007;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const int FILE_ATTRIBUTE_REPARSE_POINT = 0x0400;
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern int GetFileAttributesW(string lpFileName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static void AssertNotReparsePoint(string path) {
            int attrs = GetFileAttributesW(path);
            if (attrs == -1) {
                return;
            }
            if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                throw new InvalidOperationException("Reparse point refused: " + path);
            }
            IntPtr handle = CreateFileW(
                path,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_ALL,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                IntPtr.Zero);
            if (handle == INVALID_HANDLE_VALUE) {
                int err = Marshal.GetLastWin32Error();
                throw new InvalidOperationException("Failed safe open on path (" + err + "): " + path);
            }
            CloseHandle(handle);
        }
    }
}
'@
}

function Assert-SafeSecretPath {
    param([Parameter(Mandatory)][string]$TargetPath)

    if ([string]::IsNullOrWhiteSpace($TargetPath)) {
        throw 'SecretsRoot path cannot be empty.'
    }
    foreach ($ch in $TargetPath.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 0x20 -or ($code -ge 0x7F -and $code -le 0x9F)) {
            throw 'SecretsRoot path contains disallowed control characters.'
        }
    }
    if ($TargetPath.StartsWith('\\') -or $TargetPath.StartsWith('//')) {
        throw "UNC or device paths are disallowed for SecretsRoot: $TargetPath"
    }
    $colonPart = if ($TargetPath -match '\A[A-Za-z]:(.*)$') { $Matches[1] } else { $TargetPath }
    if ($colonPart.Contains(':')) {
        throw "Alternate data streams or colons are disallowed in SecretsRoot: $TargetPath"
    }
    if ($TargetPath -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "Path traversal segment '..' is disallowed in SecretsRoot: $TargetPath"
    }

    $full = [System.IO.Path]::GetFullPath($TargetPath)
    $root = [System.IO.Path]::GetPathRoot($full)
    $rel = if (-not [string]::IsNullOrEmpty($root) -and $full.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        $full.Substring($root.Length)
    }
    else {
        $full
    }

    $cur = $root
    foreach ($seg in ($rel -split '[\\/]+')) {
        if ([string]::IsNullOrEmpty($seg)) { continue }
        $cur = if ([string]::IsNullOrEmpty($cur)) { $seg } else { Join-Path $cur $seg }
        $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
        if ($null -ne $item) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                if ($IsMacOS -and $cur -in @('/var', '/tmp')) { continue }
                throw "Refusing reparse point in secrets path: $cur"
            }
            if ($IsWindows) {
                [AvdBm.NativeReparseGuard]::AssertNotReparsePoint($cur)
            }
        }
    }
    return $full
}

function Test-IsElevatedWindowsIdentity {
    if (-not $IsWindows) { return $true }
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [System.Security.Principal.WindowsPrincipal]::new($id)
    return ($id.IsSystem -or $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator))
}

function Set-ProtectedSecretsPermissions {
    param(
        [Parameter(Mandatory)][string]$DirPath,
        [Parameter(Mandatory)][string[]]$FilePaths
    )
    if ($IsWindows) {
        $isElevated = Test-IsElevatedWindowsIdentity
        $currentUserSid = if (-not $isElevated) {
            [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        }
        else {
            $null
        }

        foreach ($fp in $FilePaths) {
            [AvdBm.NativeReparseGuard]::AssertNotReparsePoint($fp)
            $fAcl = New-Object System.Security.AccessControl.FileSecurity
            $fAcl.SetAccessRuleProtection($true, $false)
            $fAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', 'Allow')))
            $fAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', 'Allow')))
            if ($null -ne $currentUserSid) {
                $fAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($currentUserSid, 'FullControl', 'Allow')))
            }
            Set-Acl -LiteralPath $fp -AclObject $fAcl
        }

        $dirAcl = New-Object System.Security.AccessControl.DirectorySecurity
        $dirAcl.SetAccessRuleProtection($true, $false)
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $prop = [System.Security.AccessControl.PropagationFlags]::None
        $dirAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', $inherit, $prop, 'Allow')))
        $dirAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', $inherit, $prop, 'Allow')))
        if ($null -ne $currentUserSid) {
            $dirAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($currentUserSid, 'FullControl', $inherit, $prop, 'Allow')))
        }
        Set-Acl -LiteralPath $DirPath -AclObject $dirAcl
    }
    else {
        & chmod 0700 $DirPath
        if ($LASTEXITCODE -ne 0) { throw "chmod 0700 failed on $DirPath" }
        foreach ($fp in $FilePaths) {
            & chmod 0600 $fp
            if ($LASTEXITCODE -ne 0) { throw "chmod 0600 failed on $fp" }
        }
    }
}

function Resolve-PrivateKeyVaultEndpoint {
    param(
        [Parameter(Mandatory)][string]$VaultName,
        [Parameter(Mandatory)][string]$Cloud,
        [string]$OverrideSuffix
    )
    $repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
    $profilesPath = Join-Path $repoRoot 'contracts' 'cloud-profiles.json'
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
    return [pscustomobject]@{
        VaultUri    = "https://$VaultName.$suffix"
        VaultSuffix = $suffix
    }
}

$resolvedSecretsRoot = if ([string]::IsNullOrWhiteSpace($SecretsRoot)) {
    if ($IsWindows) {
        Join-Path $env:ProgramData 'AvdBenchmark\Secrets'
    }
    else {
        '/etc/avdbm/secrets'
    }
}
else {
    $SecretsRoot
}

$safeSecretsDir = Assert-SafeSecretPath -TargetPath $resolvedSecretsRoot
if (-not (Test-Path -LiteralPath $safeSecretsDir -PathType Container)) {
    [void](New-Item -ItemType Directory -Path $safeSecretsDir -Force)
}
$null = Assert-SafeSecretPath -TargetPath $safeSecretsDir

$roleOids = @{
    'driver'  = '1.3.6.1.4.1.61111.1.1'
    'sut'     = '1.3.6.1.4.1.61111.1.2'
    'sidecar' = '1.3.6.1.4.1.61111.1.3'
}
$standardEkus = switch ($Role) {
    'driver'  { @('1.3.6.1.5.5.7.3.2') }
    'sut'     { @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2') }
    'sidecar' { @('1.3.6.1.5.5.7.3.1') }
}

$roleEkuOid = $roleOids[$Role]
$dnsSan = "$Role.$BatchId.avdbm.local"
$uriSan = "urn:avdbm:role:${Role}:${BatchId}"
$leafTtlHours = [Math]::Max(1, [int][Math]::Ceiling($PlannedCeilingHours))

$ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
try {
    $privateKeyDer = $ecdsa.ExportPkcs8PrivateKey()
    $privateKeyPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('PRIVATE KEY', $privateKeyDer))

    $certReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        "CN=$Role-$HostId.$BatchId",
        $ecdsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256
    )

    $sanBuilder = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    $sanBuilder.AddDnsName($dnsSan)
    $sanBuilder.AddUri([Uri]$uriSan)
    $certReq.CertificateExtensions.Add($sanBuilder.Build())

    $ekuCollection = [System.Security.Cryptography.OidCollection]::new()
    foreach ($stdOid in $standardEkus) {
        [void]$ekuCollection.Add([System.Security.Cryptography.Oid]::new($stdOid))
    }
    [void]$ekuCollection.Add([System.Security.Cryptography.Oid]::new($roleEkuOid))
    $certReq.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($ekuCollection, $false)
    )

    $csrDer = $certReq.CreateSigningRequest()
    $csrPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE REQUEST', $csrDer))
    $localSpki = $ecdsa.ExportSubjectPublicKeyInfo()
}
finally {
    $ecdsa.Dispose()
}

$kvInfo = Resolve-PrivateKeyVaultEndpoint -VaultName $KeyVaultName -Cloud $CloudProfile -OverrideSuffix $AirGapKeyVaultSuffix
$targetUri = if ([string]::IsNullOrWhiteSpace($EnrollmentEndpoint)) {
    "$($kvInfo.VaultUri)/certificates/avdbm-batch-root-ca/sign?api-version=7.4"
}
else {
    $EnrollmentEndpoint
}

$miToken = if ($null -ne $ImdsTokenFetcher) {
    [string](& $ImdsTokenFetcher "https://$($kvInfo.VaultSuffix)")
}
else {
    $imdsUri = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=$([Uri]::EscapeDataString("https://$($kvInfo.VaultSuffix)"))"
    $imdsResp = Invoke-RestMethod -Method Get -Uri $imdsUri -Headers @{ Metadata = 'true' } -TimeoutSec 5
    [string]$imdsResp.access_token
}
if ([string]::IsNullOrWhiteSpace($miToken)) {
    throw 'Managed Identity token acquisition returned an empty access token.'
}

$enrollResp = if ($null -ne $CaEnrollmentClient) {
    & $CaEnrollmentClient $csrPem $Role $miToken $kvInfo.VaultUri
}
else {
    $bodyJson = ([ordered]@{
        role         = $Role
        batchId      = $BatchId
        hostId       = $HostId
        leafTtlHours = $leafTtlHours
        csrPem       = $csrPem
    }) | ConvertTo-Json -Depth 6
    Invoke-RestMethod -Method Post -Uri $targetUri -Headers @{ Authorization = "Bearer $miToken"; 'Content-Type' = 'application/json' } -Body $bodyJson -TimeoutSec 15
}

$leafPem = if ($enrollResp -is [System.Collections.IDictionary]) { [string]$enrollResp['LeafCertificatePem'] } else { [string]$enrollResp.LeafCertificatePem }
$caPem = if ($enrollResp -is [System.Collections.IDictionary]) { [string]$enrollResp['CaCertificatePem'] } else { [string]$enrollResp.CaCertificatePem }

if ([string]::IsNullOrWhiteSpace($leafPem) -or [string]::IsNullOrWhiteSpace($caPem)) {
    throw 'Enrollment response missing LeafCertificatePem or CaCertificatePem.'
}
if ($leafPem -match 'PRIVATE KEY' -or $caPem -match 'PRIVATE KEY') {
    throw 'Enrollment response must never contain private key material.'
}

$leafCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($leafPem)
try {
    $certPub = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($leafCert)
    if ($null -eq $certPub) {
        throw 'Issued leaf certificate does not match local ECDSA keypair.'
    }
    try {
        $certSpki = $certPub.ExportSubjectPublicKeyInfo()
        if ([System.Convert]::ToBase64String($certSpki) -cne [System.Convert]::ToBase64String($localSpki)) {
            throw 'Issued leaf certificate public key does not match locally generated private key.'
        }
    }
    finally {
        $certPub.Dispose()
    }

    $issuedEkus = [System.Collections.Generic.List[string]]::new()
    $issuedDns = [System.Collections.Generic.List[string]]::new()
    $issuedUri = [System.Collections.Generic.List[string]]::new()
    foreach ($ext in $leafCert.Extensions) {
        if ($ext.Oid.Value -eq '2.5.29.37') {
            $ekuExt = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]$ext
            foreach ($oid in $ekuExt.EnhancedKeyUsages) {
                $issuedEkus.Add($oid.Value)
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
                    $issuedDns.Add([System.Text.Encoding]::ASCII.GetString($seq.ReadOctetString($tag)))
                }
                elseif ($tag.TagClass -eq [System.Formats.Asn1.TagClass]::ContextSpecific -and $tag.TagValue -eq 6) {
                    $issuedUri.Add([System.Text.Encoding]::ASCII.GetString($seq.ReadOctetString($tag)))
                }
                else {
                    [void]$seq.ReadEncodedValue()
                }
            }
        }
    }
    if ($issuedEkus -notcontains $roleEkuOid) {
        throw "Issued leaf certificate missing expected role EKU OID '$roleEkuOid'."
    }
    if ($issuedDns -notcontains $dnsSan -or $issuedUri -notcontains $uriSan) {
        throw "Issued leaf certificate missing expected SANs ($dnsSan / $uriSan)."
    }
}
finally {
    $leafCert.Dispose()
}

$keyPath = Join-Path $safeSecretsDir "$Role.key"
$certPath = Join-Path $safeSecretsDir "$Role.crt"
$caPath = Join-Path $safeSecretsDir 'ca.crt'

foreach ($p in @($keyPath, $certPath, $caPath)) {
    if (Test-Path -LiteralPath $p) {
        $null = Assert-SafeSecretPath -TargetPath $p
    }
}

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllText($keyPath, $privateKeyPem.Replace("`r`n", "`n"), $utf8NoBom)
[System.IO.File]::WriteAllText($certPath, $leafPem.Replace("`r`n", "`n"), $utf8NoBom)
[System.IO.File]::WriteAllText($caPath, $caPem.Replace("`r`n", "`n"), $utf8NoBom)

Set-ProtectedSecretsPermissions -DirPath $safeSecretsDir -FilePaths @($keyPath, $certPath, $caPath)

return [pscustomobject]@{
    BatchId           = $BatchId
    Role              = $Role
    HostId            = $HostId
    SecretsRoot       = $safeSecretsDir
    KeyPath           = $keyPath
    PrivateKeyPath    = $keyPath
    CertificatePath   = $certPath
    CaCertificatePath = $caPath
    DnsSan            = $dnsSan
    UriSan            = $uriSan
    RoleEkuOid        = $roleEkuOid
    EkuOids           = @($issuedEkus.ToArray())
    LeafTtlHours      = $leafTtlHours
    EnrollmentUri     = $targetUri
    AuthMethod        = 'ManagedIdentity'
}
