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
Optional HTTPS controller-CA enrollment endpoint URL override. When omitted, uses Key Vault key-backed signing via GET /certificates/{CaCertificateName} and POST {kid}/sign.

.PARAMETER CaCertificateName
Key Vault certificate name for the batch root CA. Defaults to avdbm-batch-root-ca.

.PARAMETER Action
Lifecycle action: Enroll (default) generates and enrolls the key/certificate, or Purge deletes the CNG machine key and metadata.

.PARAMETER KeyStorageMode
Private key storage backend: empty string (defaults to CngMachineKey on Windows, PemFile on non-Windows), CngMachineKey, or PemFile.

.PARAMETER AllowInsecurePemForOfflineTest
Explicitly permits PemFile storage on Windows for offline Pester tests only.

.PARAMETER CngKeyOperator
Optional dependency-injected scriptblock handling CNG key operations ($Operation, $KeyName, $CreationParams, $Provider, $OpenOptions) for offline tests.

.PARAMETER ImdsTokenFetcher
Optional dependency-injected scriptblock returning an Azure IMDS Managed Identity token.

.PARAMETER CaEnrollmentClient
Optional dependency-injected scriptblock submitting the CSR over PE using the MI bearer token.

.PARAMETER HttpRequester
Optional dependency-injected scriptblock executing HTTP requests ($Method, $Uri, $Headers, $Body).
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
    [ValidatePattern('\A[a-zA-Z0-9-]{3,64}\z')]
    [string]$CaCertificateName = 'avdbm-batch-root-ca',

    [Parameter()]
    [ValidateSet('Enroll', 'Purge')]
    [string]$Action = 'Enroll',

    [Parameter()]
    [ValidateSet('', 'CngMachineKey', 'PemFile')]
    [string]$KeyStorageMode = '',

    [Parameter()]
    [switch]$AllowInsecurePemForOfflineTest,

    [Parameter()]
    [scriptblock]$CngKeyOperator = $null,

    [Parameter()]
    [scriptblock]$ImdsTokenFetcher,

    [Parameter()]
    [scriptblock]$CaEnrollmentClient,

    [Parameter()]
    [scriptblock]$HttpRequester
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($IsWindows -and -not ('AvdBm.LeafReparseGuard' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AvdBm {
    public static class LeafReparseGuard {
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_READ_ATTRIBUTES = 0x0080;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_ALL = 0x00000007;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint FILE_ATTRIBUTE_DIRECTORY = 0x0010;
        private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x0400;
        private const int ERROR_FILE_NOT_FOUND = 2;
        private const int ERROR_PATH_NOT_FOUND = 3;
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION {
            public uint dwFileAttributes;
            public FILETIME ftCreationTime;
            public FILETIME ftLastAccessTime;
            public FILETIME ftLastWriteTime;
            public uint dwVolumeSerialNumber;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint nNumberOfLinks;
            public uint nFileIndexHigh;
            public uint nFileIndexLow;
        }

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
        private static extern bool GetFileInformationByHandle(
            IntPtr hFile,
            out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static void AssertNotReparsePoint(string path) {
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
                if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
                    return;
                }
                throw new InvalidOperationException("Failed safe open on path (" + err + "): " + path);
            }
            try {
                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(handle, out info)) {
                    int err = Marshal.GetLastWin32Error();
                    throw new InvalidOperationException("Failed handle inspection on path (" + err + "): " + path);
                }
                if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    throw new InvalidOperationException("Reparse point refused: " + path);
                }
            }
            finally {
                CloseHandle(handle);
            }
        }

        public static string ReadUtf8TextSafe(string path) {
            IntPtr handle = CreateFileW(
                path,
                GENERIC_READ,
                FILE_SHARE_READ,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                IntPtr.Zero);
            if (handle == INVALID_HANDLE_VALUE) {
                int err = Marshal.GetLastWin32Error();
                throw new InvalidOperationException("Failed safe read open on path (" + err + "): " + path);
            }
            BY_HANDLE_FILE_INFORMATION info;
            try {
                if (!GetFileInformationByHandle(handle, out info)) {
                    int err = Marshal.GetLastWin32Error();
                    throw new InvalidOperationException("Failed handle inspection on file (" + err + "): " + path);
                }
                if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    throw new InvalidOperationException("Reparse point refused: " + path);
                }
                if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                    throw new InvalidOperationException("Expected file but found directory: " + path);
                }
            }
            catch {
                CloseHandle(handle);
                throw;
            }
            using (var safeHandle = new SafeFileHandle(handle, true))
            using (var fs = new FileStream(safeHandle, FileAccess.Read))
            using (var sr = new StreamReader(fs, Encoding.UTF8, true)) {
                return sr.ReadToEnd();
            }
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
        if ($IsWindows) {
            [AvdBm.LeafReparseGuard]::AssertNotReparsePoint($cur)
        }
        else {
            $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
            if ($null -ne $item) {
                if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    if ($IsMacOS -and $cur -in @('/var', '/tmp')) { continue }
                    throw "Refusing reparse point in secrets path: $cur"
                }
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
            [AvdBm.LeafReparseGuard]::AssertNotReparsePoint($fp)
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

function Get-LeafOptionalProp {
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

function Test-LeafHttpsEndpointUri {
    param(
        [Parameter(Mandatory)][string]$UriString,
        [string]$Label = 'EnrollmentEndpoint'
    )
    $parsed = $null
    if (-not [Uri]::TryCreate($UriString, [System.UriKind]::Absolute, [ref]$parsed)) {
        throw "Invalid $Label URI: $UriString"
    }
    if ($parsed.Scheme -ine 'https') {
        throw "Refusing non-HTTPS $Label URI before sending bearer token: $UriString"
    }
    if (-not [string]::IsNullOrEmpty($parsed.UserInfo)) {
        throw "Refusing $Label URI containing userinfo: $UriString"
    }
    return $parsed
}

function Test-LeafKeyVaultKeyUri {
    param(
        [Parameter(Mandatory)][string]$KeyUri,
        [Parameter(Mandatory)][string]$ExpectedVaultUri
    )
    $parsedKey = Test-LeafHttpsEndpointUri -UriString $KeyUri -Label 'Key Vault kid'
    $expected = [Uri]$ExpectedVaultUri
    if ($parsedKey.Host -ine $expected.Host) {
        throw "Refusing Key Vault kid URI with mismatched host '$($parsedKey.Host)' (expected '$($expected.Host)')."
    }
    if (-not $parsedKey.IsDefaultPort -and $parsedKey.Port -ne $expected.Port) {
        throw "Refusing Key Vault kid URI with unexpected port '$($parsedKey.Port)'."
    }
    return $parsedKey
}

function Invoke-LeafKeyVaultHttp {
    param(
        [Parameter(Mandatory)][ValidateSet('Get', 'Post')][string]$Method,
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
    return Invoke-RestMethod -Method Post -Uri $Uri -Headers $Headers -Body $Body -TimeoutSec $TimeoutSec
}

function ConvertTo-LeafBase64Url {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    return ([System.Convert]::ToBase64String($Bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function ConvertFrom-LeafBase64Url {
    param([Parameter(Mandatory)][string]$Text)
    $padded = $Text.Replace('-', '+').Replace('_', '/')
    $mod = $padded.Length % 4
    if ($mod -eq 2) { $padded += '==' }
    elseif ($mod -eq 3) { $padded += '=' }
    elseif ($mod -eq 1) { throw 'Invalid base64url length.' }
    return ,([byte[]][System.Convert]::FromBase64String($padded))
}

function Convert-LeafIeeeP1363ToDerEcdsaSignature {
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

function Read-LeafDerTlv {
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

function Test-LeafSignedByCa {
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$LeafCert,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$CaCert
    )
    $raw = $LeafCert.RawData
    $outer = Read-LeafDerTlv -Buffer $raw -Offset 0
    if ($outer.Tag -ne 0x30) { throw 'Leaf certificate is not a DER SEQUENCE.' }

    $tbsOffset = $outer.ValueOffset
    $tbsTlv = Read-LeafDerTlv -Buffer $raw -Offset $tbsOffset
    $tbsBytes = [byte[]]::new($tbsTlv.TotalLength)
    [System.Buffer]::BlockCopy($raw, $tbsOffset, $tbsBytes, 0, $tbsTlv.TotalLength)

    $algOffset = $tbsOffset + $tbsTlv.TotalLength
    $algTlv = Read-LeafDerTlv -Buffer $raw -Offset $algOffset
    $sigOffset = $algOffset + $algTlv.TotalLength
    $sigTlv = Read-LeafDerTlv -Buffer $raw -Offset $sigOffset
    if ($sigTlv.Tag -ne 0x03 -or $sigTlv.ValueLength -lt 2) {
        throw 'Leaf certificate signatureValue is not a valid BIT STRING.'
    }
    if ($raw[$sigTlv.ValueOffset] -ne 0x00) {
        throw 'Leaf certificate signatureValue has non-zero unused bits.'
    }
    $sigDerSeq = Read-LeafDerTlv -Buffer $raw -Offset ($sigTlv.ValueOffset + 1)
    if ($sigDerSeq.Tag -ne 0x30) {
        throw 'ECDSA signatureValue is not a DER SEQUENCE.'
    }
    $rTlv = Read-LeafDerTlv -Buffer $raw -Offset $sigDerSeq.ValueOffset
    $sTlv = Read-LeafDerTlv -Buffer $raw -Offset ($sigDerSeq.ValueOffset + $rTlv.TotalLength)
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

function Initialize-LeafKeyVaultSignerType {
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

$resolvedKeyStorageMode = if ([string]::IsNullOrWhiteSpace($KeyStorageMode)) {
    if ($IsWindows) { 'CngMachineKey' } else { 'PemFile' }
}
else {
    $KeyStorageMode
}

if ($IsWindows -and $resolvedKeyStorageMode -ceq 'PemFile' -and -not $AllowInsecurePemForOfflineTest) {
    throw 'KeyStorageMode PemFile is disallowed on Windows without -AllowInsecurePemForOfflineTest.'
}
if ((-not $IsWindows) -and $resolvedKeyStorageMode -ceq 'CngMachineKey') {
    throw 'KeyStorageMode CngMachineKey is supported on Windows only.'
}
if ($IsWindows -and $resolvedKeyStorageMode -ceq 'CngMachineKey' -and $null -eq $CngKeyOperator -and -not (Test-IsElevatedWindowsIdentity)) {
    throw 'CngMachineKey requires elevated SYSTEM or Administrators context.'
}

function Invoke-LeafCngExists {
    param(
        [Parameter(Mandatory)][string]$KeyName,
        [Parameter(Mandatory)][System.Security.Cryptography.CngProvider]$Provider,
        [Parameter(Mandatory)][System.Security.Cryptography.CngKeyOpenOptions]$OpenOptions,
        [scriptblock]$Operator = $null
    )
    if ($null -ne $Operator) {
        return [bool](& $Operator 'Exists' $KeyName $null $Provider $OpenOptions)
    }
    return [System.Security.Cryptography.CngKey]::Exists($KeyName, $Provider, $OpenOptions)
}

function Invoke-LeafCngCreate {
    param(
        [Parameter(Mandatory)][string]$KeyName,
        [Parameter(Mandatory)][System.Security.Cryptography.CngKeyCreationParameters]$CreationParams,
        [Parameter(Mandatory)][System.Security.Cryptography.CngProvider]$Provider,
        [Parameter(Mandatory)][System.Security.Cryptography.CngKeyOpenOptions]$OpenOptions,
        [scriptblock]$Operator = $null
    )
    if ($null -ne $Operator) {
        $res = & $Operator 'Create' $KeyName $CreationParams $Provider $OpenOptions
        if ($res -is [System.Security.Cryptography.CngKey]) {
            if ($res.Provider.Provider -cne 'Microsoft Software Key Storage Provider') {
                throw "Unexpected CNG provider '$($res.Provider.Provider)'."
            }
            return [pscustomobject]@{
                CngKey    = $res
                Ecdsa     = [System.Security.Cryptography.ECDsaCng]::new($res)
                OwnsEcdsa = $true
            }
        }
        return [pscustomobject]@{
            CngKey    = $null
            Ecdsa     = $res
            OwnsEcdsa = $false
        }
    }
    $cngKey = [System.Security.Cryptography.CngKey]::Create(
        [System.Security.Cryptography.CngAlgorithm]::ECDsaP256,
        $KeyName,
        $CreationParams
    )
    if ($cngKey.Provider.Provider -cne 'Microsoft Software Key Storage Provider') {
        try { $cngKey.Delete() } catch {}
        throw "Unexpected CNG provider '$($cngKey.Provider.Provider)'."
    }
    return [pscustomobject]@{
        CngKey    = $cngKey
        Ecdsa     = [System.Security.Cryptography.ECDsaCng]::new($cngKey)
        OwnsEcdsa = $true
    }
}

function Invoke-LeafCngDelete {
    param(
        [Parameter(Mandatory)][string]$KeyName,
        [Parameter(Mandatory)][System.Security.Cryptography.CngProvider]$Provider,
        [Parameter(Mandatory)][System.Security.Cryptography.CngKeyOpenOptions]$OpenOptions,
        [scriptblock]$Operator = $null
    )
    if ($null -ne $Operator) {
        [void](& $Operator 'Delete' $KeyName $null $Provider $OpenOptions)
        return
    }
    if ([System.Security.Cryptography.CngKey]::Exists($KeyName, $Provider, $OpenOptions)) {
        $k = [System.Security.Cryptography.CngKey]::Open($KeyName, $Provider, $OpenOptions)
        $k.Delete()
    }
}

$cngProviderName = 'Microsoft Software Key Storage Provider'
$cngProvider = [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
$cngOpenOptions = [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey
$cngKeyName = ''
if ($resolvedKeyStorageMode -ceq 'CngMachineKey') {
    if ($BatchId -cnotmatch '\A[a-z0-9-]+\z') {
        throw "BatchId '$BatchId' must match ^[a-z0-9-]+$ under CngMachineKey."
    }
    if ($Role -cnotmatch '\A[a-z0-9-]+\z') {
        throw "Role '$Role' must match ^[a-z0-9-]+$ under CngMachineKey."
    }
    if ($HostId -cnotmatch '\A[a-z0-9-]+\z') {
        throw "HostId '$HostId' must match ^[a-z0-9-]+$ under CngMachineKey."
    }
    $cngKeyName = "avdbm-$BatchId-$Role-$HostId"
    if ($cngKeyName -cnotmatch '\Aavdbm-[a-z0-9-]+\z') {
        throw "Invalid CNG keyName '$cngKeyName': must match ^avdbm-[a-z0-9-]+$."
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

if ($Action -ceq 'Purge') {
    if ($resolvedKeyStorageMode -cne 'CngMachineKey') {
        throw 'Action Purge is supported only for CngMachineKey storage mode.'
    }
    $cngMetaPath = Join-Path $safeSecretsDir "$Role.cng.json"
    $certPathPurge = Join-Path $safeSecretsDir "$Role.crt"
    $null = Assert-SafeSecretPath -TargetPath $cngMetaPath
    $null = Assert-SafeSecretPath -TargetPath $certPathPurge
    $targetKeyName = $cngKeyName
    if (Test-Path -LiteralPath $cngMetaPath) {
        $metaRaw = if ($IsWindows) {
            [AvdBm.LeafReparseGuard]::ReadUtf8TextSafe($cngMetaPath)
        }
        else {
            Get-Content -LiteralPath $cngMetaPath -Raw -Encoding utf8
        }
        $metaObj = $metaRaw | ConvertFrom-Json -AsHashtable
        if ([string]$metaObj.schema -cne 'avdbm-cng-key-ref/v1') {
            throw "Refusing purge for unsupported CNG metadata schema '$($metaObj.schema)'."
        }
        if ($metaObj.provider -cne $cngProviderName) {
            throw "Refusing purge for unexpected CNG provider '$($metaObj.provider)'."
        }
        if ([string]$metaObj.keyName -cnotmatch '\Aavdbm-[a-z0-9-]+\z') {
            throw "Refusing purge for invalid CNG keyName '$($metaObj.keyName)'."
        }
        $targetKeyName = [string]$metaObj.keyName
    }

    $deleteErrors = [System.Collections.Generic.List[string]]::new()
    if (Invoke-LeafCngExists -KeyName $targetKeyName -Provider $cngProvider -OpenOptions $cngOpenOptions -Operator $CngKeyOperator) {
        try {
            Invoke-LeafCngDelete -KeyName $targetKeyName -Provider $cngProvider -OpenOptions $cngOpenOptions -Operator $CngKeyOperator
        }
        catch {
            $deleteErrors.Add($_.Exception.Message)
        }
    }

    if (Test-Path -LiteralPath $cngMetaPath) {
        $null = Assert-SafeSecretPath -TargetPath $cngMetaPath
        Remove-Item -LiteralPath $cngMetaPath -Force
    }
    if (Test-Path -LiteralPath $certPathPurge) {
        $null = Assert-SafeSecretPath -TargetPath $certPathPurge
        Remove-Item -LiteralPath $certPathPurge -Force
    }

    if (Invoke-LeafCngExists -KeyName $targetKeyName -Provider $cngProvider -OpenOptions $cngOpenOptions -Operator $CngKeyOperator) {
        $extra = if ($deleteErrors.Count -gt 0) { ' (' + ($deleteErrors -join '; ') + ')' } else { '' }
        throw "Purge failed closed: CNG machine key '$targetKeyName' still exists after delete$extra."
    }

    return [pscustomobject]@{
        Purged         = $true
        Action         = 'Purge'
        KeyStorageMode = $resolvedKeyStorageMode
        KeyName        = $targetKeyName
        Role           = $Role
        BatchId        = $BatchId
        SecretsRoot    = $safeSecretsDir
    }
}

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

$cngCreated = $false
$cngKeyHandle = $null
$ecdsa = $null
$ownsEcdsa = $true
$privateKeyPem = $null

if ($resolvedKeyStorageMode -ceq 'CngMachineKey') {
    if (Invoke-LeafCngExists -KeyName $cngKeyName -Provider $cngProvider -OpenOptions $cngOpenOptions -Operator $CngKeyOperator) {
        throw "Refusing to overwrite existing CNG machine key '$cngKeyName'."
    }
    $rawSd = [System.Security.AccessControl.RawSecurityDescriptor]::new('D:P(A;;GA;;;SY)(A;;GA;;;BA)')
    $sdBytes = [byte[]]::new($rawSd.BinaryLength)
    $rawSd.GetBinaryForm($sdBytes, 0)
    $secProp = [System.Security.Cryptography.CngProperty]::new(
        'Security Descr',
        $sdBytes,
        ([System.Security.Cryptography.CngPropertyOptions]::Persist -bor [System.Security.Cryptography.CngPropertyOptions]4)
    )
    $creationParams = [System.Security.Cryptography.CngKeyCreationParameters]::new()
    $creationParams.Provider = $cngProvider
    $creationParams.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::None
    $creationParams.KeyCreationOptions = [System.Security.Cryptography.CngKeyCreationOptions]::MachineKey
    $creationParams.KeyUsage = [System.Security.Cryptography.CngKeyUsages]::Signing
    [void]$creationParams.Parameters.Add($secProp)

    $created = Invoke-LeafCngCreate -KeyName $cngKeyName -CreationParams $creationParams -Provider $cngProvider -OpenOptions $cngOpenOptions -Operator $CngKeyOperator
    $cngKeyHandle = $created.CngKey
    $ecdsa = $created.Ecdsa
    $ownsEcdsa = $created.OwnsEcdsa
    $cngCreated = $true
}
else {
    $ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $ownsEcdsa = $true
}

try {
    try {
        if ($resolvedKeyStorageMode -ceq 'PemFile') {
            $privateKeyDer = $ecdsa.ExportPkcs8PrivateKey()
            $privateKeyPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('PRIVATE KEY', $privateKeyDer))
        }

        $certReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            "CN=$Role-$HostId.$BatchId",
            $ecdsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256
        )

        $certReq.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true)
        )
        $certReq.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,
                $true
            )
        )
        $certReq.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($certReq.PublicKey, $false)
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
        if ($ownsEcdsa -and $null -ne $ecdsa) {
            $ecdsa.Dispose()
        }
        if ($cngKeyHandle -is [System.IDisposable]) {
            try { $cngKeyHandle.Dispose() } catch {}
            $cngKeyHandle = $null
        }
    }

$kvInfo = Resolve-PrivateKeyVaultEndpoint -VaultName $KeyVaultName -Cloud $CloudProfile -OverrideSuffix $AirGapKeyVaultSuffix
$hasCustomEndpoint = -not [string]::IsNullOrWhiteSpace($EnrollmentEndpoint)
$targetUri = if ($hasCustomEndpoint) {
    $null = Test-LeafHttpsEndpointUri -UriString $EnrollmentEndpoint -Label 'EnrollmentEndpoint'
    $EnrollmentEndpoint
}
else {
    "$($kvInfo.VaultUri)/certificates/${CaCertificateName}?api-version=7.4"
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

$leafPem = $null
$caPem = $null

if ($null -ne $CaEnrollmentClient) {
    $enrollResp = & $CaEnrollmentClient $csrPem $Role $miToken $kvInfo.VaultUri
    $leafPem = [string](Get-LeafOptionalProp -InputObject $enrollResp -Name 'LeafCertificatePem')
    if ([string]::IsNullOrWhiteSpace($leafPem)) {
        $leafPem = [string](Get-LeafOptionalProp -InputObject $enrollResp -Name 'leafCertificatePem')
    }
    $caPem = [string](Get-LeafOptionalProp -InputObject $enrollResp -Name 'CaCertificatePem')
    if ([string]::IsNullOrWhiteSpace($caPem)) {
        $caPem = [string](Get-LeafOptionalProp -InputObject $enrollResp -Name 'caCertificatePem')
    }
}
elseif ($hasCustomEndpoint) {
    $bodyJson = ([ordered]@{
        role         = $Role
        batchId      = $BatchId
        hostId       = $HostId
        leafTtlHours = $leafTtlHours
        csrPem       = $csrPem
    }) | ConvertTo-Json -Depth 6
    $enrollResp = Invoke-LeafKeyVaultHttp -Method 'Post' -Uri $targetUri -Headers @{
        Authorization  = "Bearer $miToken"
        'Content-Type' = 'application/json'
    } -Body $bodyJson -Requester $HttpRequester
    $leafPem = [string](Get-LeafOptionalProp -InputObject $enrollResp -Name 'LeafCertificatePem')
    if ([string]::IsNullOrWhiteSpace($leafPem)) {
        $leafPem = [string](Get-LeafOptionalProp -InputObject $enrollResp -Name 'leafCertificatePem')
    }
    $caPem = [string](Get-LeafOptionalProp -InputObject $enrollResp -Name 'CaCertificatePem')
    if ([string]::IsNullOrWhiteSpace($caPem)) {
        $caPem = [string](Get-LeafOptionalProp -InputObject $enrollResp -Name 'caCertificatePem')
    }
}
else {
    $caCertResp = $null
    $cerB64 = ''
    $keyId = ''
    $publicSecretUri = "$($kvInfo.VaultUri)/secrets/${CaCertificateName}-public?api-version=7.4"
    try {
        $secResp = Invoke-LeafKeyVaultHttp -Method 'Get' -Uri $publicSecretUri -Headers @{
            Authorization = "Bearer $miToken"
        } -Requester $HttpRequester
        $secVal = [string](Get-LeafOptionalProp -InputObject $secResp -Name 'value')
        if (-not [string]::IsNullOrWhiteSpace($secVal)) {
            $parsedMeta = $secVal | ConvertFrom-Json
            $candCer = [string](Get-LeafOptionalProp -InputObject $parsedMeta -Name 'cer')
            $candKid = [string](Get-LeafOptionalProp -InputObject $parsedMeta -Name 'kid')
            if (-not [string]::IsNullOrWhiteSpace($candCer) -and -not [string]::IsNullOrWhiteSpace($candKid)) {
                $cerB64 = $candCer
                $keyId = $candKid
                $targetUri = $publicSecretUri
            }
        }
    }
    catch {
        # Fall back to the legacy certificate endpoint when the key-backed public CA secret is absent.
    }

    if ([string]::IsNullOrWhiteSpace($cerB64) -or [string]::IsNullOrWhiteSpace($keyId)) {
        $certResp = Invoke-LeafKeyVaultHttp -Method 'Get' -Uri $targetUri -Headers @{
            Authorization = "Bearer $miToken"
        } -Requester $HttpRequester
        $cerB64 = [string](Get-LeafOptionalProp -InputObject $certResp -Name 'cer')
        $keyId = [string](Get-LeafOptionalProp -InputObject $certResp -Name 'kid')
    }
    if ([string]::IsNullOrWhiteSpace($cerB64) -or [string]::IsNullOrWhiteSpace($keyId)) {
        throw "Key Vault CA '$CaCertificateName' response missing cer or kid."
    }
    $null = Test-LeafKeyVaultKeyUri -KeyUri $keyId -ExpectedVaultUri $kvInfo.VaultUri
    $caDer = [System.Convert]::FromBase64String($cerB64)
    $caPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $caDer))

    Initialize-LeafKeyVaultSignerType
    $caCertObj = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($caPem)
    try {
        $caHasSki = @($caCertObj.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.14' }).Count -gt 0
        $certReq.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($caCertObj, $caHasSki, -not $caHasSki)
        )
        $notBeforeUtc = [DateTimeOffset]::UtcNow.AddMinutes(-1)
        $notAfterUtc = $notBeforeUtc.AddHours($leafTtlHours).AddMinutes(1)
        $caNotBefore = [datetimeoffset]$caCertObj.NotBefore
        $caNotAfter = [datetimeoffset]$caCertObj.NotAfter
        if ($caNotBefore -gt $notBeforeUtc -and $caNotBefore -lt $notAfterUtc) {
            $notBeforeUtc = $caNotBefore
        }
        if ($caNotAfter -lt $notAfterUtc -and $caNotAfter -gt $notBeforeUtc) {
            $notAfterUtc = $caNotAfter
        }

        $serial = [byte[]]::new(16)
        [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
        $serial[0] = ($serial[0] -band 0x7F) -bor 0x01

        $signKeyUri = ($keyId.TrimEnd('/')) + '/sign?api-version=7.4'
        $caPub = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($caCertObj)
        if ($null -eq $caPub) {
            throw 'Key Vault CA certificate does not contain an ECDSA public key.'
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
                    value = (ConvertTo-LeafBase64Url -Bytes $digest)
                }) | ConvertTo-Json -Depth 3
                $signResp = Invoke-LeafKeyVaultHttp -Method 'Post' -Uri $signKeyUri -Headers @{
                    Authorization  = "Bearer $miToken"
                    'Content-Type' = 'application/json'
                } -Body $signBody -Requester $HttpRequester
                $sigB64Url = [string](Get-LeafOptionalProp -InputObject $signResp -Name 'value')
                if ([string]::IsNullOrWhiteSpace($sigB64Url)) {
                    throw 'Key Vault sign response missing signature value.'
                }
                $rawSig = ConvertFrom-LeafBase64Url -Text $sigB64Url
                return (Convert-LeafIeeeP1363ToDerEcdsaSignature -RawSignature $rawSig)
            }
            $sigGen = New-Object AvdBm.KeyVaultEcdsaSignatureGenerator($caPub, $signCallback)
            $signedLeaf = $certReq.Create($caCertObj.SubjectName, $sigGen, $notBeforeUtc, $notAfterUtc, $serial)
            try {
                Test-LeafSignedByCa -LeafCert $signedLeaf -CaCert $caCertObj
                $leafPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $signedLeaf.RawData))
            }
            finally {
                $signedLeaf.Dispose()
            }
        }
        finally {
            $caPub.Dispose()
        }
    }
    finally {
        $caCertObj.Dispose()
    }
}

if ([string]::IsNullOrWhiteSpace($leafPem) -or [string]::IsNullOrWhiteSpace($caPem)) {
    throw 'Enrollment response missing LeafCertificatePem or CaCertificatePem.'
}
if ($leafPem -match 'PRIVATE KEY' -or $caPem -match 'PRIVATE KEY') {
    throw 'Enrollment response must never contain private key material.'
}

$leafThumbprint = ''
$leafCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($leafPem)
$caVerifyCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($caPem)
try {
    $leafThumbprint = $leafCert.Thumbprint.ToLowerInvariant()
    Test-LeafSignedByCa -LeafCert $leafCert -CaCert $caVerifyCert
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
    $caVerifyCert.Dispose()
    $leafCert.Dispose()
}

$certPath = Join-Path $safeSecretsDir "$Role.crt"
$caPath = Join-Path $safeSecretsDir 'ca.crt'
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

if ($resolvedKeyStorageMode -ceq 'CngMachineKey') {
    $cngMetaPath = Join-Path $safeSecretsDir "$Role.cng.json"
    foreach ($p in @($cngMetaPath, $certPath, $caPath)) {
        $null = Assert-SafeSecretPath -TargetPath $p
    }
    $cngMetaJson = ([ordered]@{
        schema     = 'avdbm-cng-key-ref/v1'
        keyName    = $cngKeyName
        provider   = $cngProviderName
        thumbprint = $leafThumbprint
        role       = $Role
        batchId    = $BatchId
    }) | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($cngMetaPath, $cngMetaJson.Replace("`r`n", "`n"), $utf8NoBom)
    [System.IO.File]::WriteAllText($certPath, $leafPem.Replace("`r`n", "`n"), $utf8NoBom)
    [System.IO.File]::WriteAllText($caPath, $caPem.Replace("`r`n", "`n"), $utf8NoBom)

    Set-ProtectedSecretsPermissions -DirPath $safeSecretsDir -FilePaths @($cngMetaPath, $certPath, $caPath)

    return [pscustomobject]@{
        BatchId           = $BatchId
        Role              = $Role
        HostId            = $HostId
        SecretsRoot       = $safeSecretsDir
        KeyStorageMode    = $resolvedKeyStorageMode
        KeyName           = $cngKeyName
        CngMetadataPath   = $cngMetaPath
        KeyPath           = $null
        PrivateKeyPath    = $null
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
}
else {
    $keyPath = Join-Path $safeSecretsDir "$Role.key"
    foreach ($p in @($keyPath, $certPath, $caPath)) {
        $null = Assert-SafeSecretPath -TargetPath $p
    }

    [System.IO.File]::WriteAllText($keyPath, $privateKeyPem.Replace("`r`n", "`n"), $utf8NoBom)
    [System.IO.File]::WriteAllText($certPath, $leafPem.Replace("`r`n", "`n"), $utf8NoBom)
    [System.IO.File]::WriteAllText($caPath, $caPem.Replace("`r`n", "`n"), $utf8NoBom)

    Set-ProtectedSecretsPermissions -DirPath $safeSecretsDir -FilePaths @($keyPath, $certPath, $caPath)

    return [pscustomobject]@{
        BatchId           = $BatchId
        Role              = $Role
        HostId            = $HostId
        SecretsRoot       = $safeSecretsDir
        KeyStorageMode    = $resolvedKeyStorageMode
        KeyName           = $null
        CngMetadataPath   = $null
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
}
}
catch {
    if ($cngKeyHandle -is [System.IDisposable]) {
        try { $cngKeyHandle.Dispose() } catch {}
        $cngKeyHandle = $null
    }
    if ($cngCreated) {
        try {
            Invoke-LeafCngDelete -KeyName $cngKeyName -Provider $cngProvider -OpenOptions $cngOpenOptions -Operator $CngKeyOperator
        }
        catch {
            Write-Verbose ("CNG key rollback failed: " + $_.Exception.Message)
        }
    }
    throw
}
