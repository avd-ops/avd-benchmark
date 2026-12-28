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
    Name of the ephemeral per-batch Key Vault hosting the batch CA issuer (required for Enroll).
.PARAMETER Purge
    Purges the persisted CNG machine key and local mTLS metadata from SecretsRoot without requiring KeyVaultName.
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
    Key Vault certificate/key API version. Defaults to 7.4.
.PARAMETER EnrollmentEndpoint
    Optional HTTPS controller-CA enrollment endpoint override. When omitted, uses Key Vault key-backed signing via GET /certificates/{CaCertificateName} and POST {kid}/sign.
.PARAMETER CaCertificateName
    Key Vault certificate name for the batch root CA. Defaults to avdbm-batch-root-ca.
.PARAMETER Action
    Lifecycle action for the Enroll parameter set (Enroll only). Use -Purge to delete the CNG machine key and metadata.
.PARAMETER KeyStorageMode
    Private key storage backend: empty string (defaults to CngMachineKey on Windows, PemFile on non-Windows), CngMachineKey, or PemFile.
.PARAMETER AllowInsecurePemForOfflineTest
    Explicitly permits PemFile storage on Windows for offline Pester tests only.
.PARAMETER CngKeyOperator
    Optional dependency-injected scriptblock handling CNG key operations ($Operation, $KeyName, $CreationParams, $Provider, $OpenOptions) for offline tests.
.PARAMETER ImdsTokenFetcher
    Optional dependency-injected scriptblock returning an IMDS access token for offline testing.
.PARAMETER CaEnrollmentClient
    Optional dependency-injected scriptblock accepting an enrollment request dictionary and returning signed certificate PEM/DER data for offline testing.
.PARAMETER HttpRequester
    Optional dependency-injected scriptblock executing HTTP requests ($Method, $Uri, $Headers, $Body) for offline testing.
#>
[CmdletBinding(DefaultParameterSetName = 'Enroll')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Enroll')]
    [Parameter(ParameterSetName = 'Purge')]
    [ValidatePattern('^[a-z0-9][a-z0-9._-]{2,63}$')]
    [string]$BatchId,

    [Parameter(Mandatory, ParameterSetName = 'Enroll')]
    [ValidatePattern('^[A-Za-z0-9-]{3,24}$')]
    [string]$KeyVaultName,

    [Parameter(Mandatory, ParameterSetName = 'Purge')]
    [switch]$Purge,

    [Parameter()]
    [ValidatePattern('^[A-Za-z0-9._-]{1,48}$')]
    [string]$HostId = $(
        $rawHost = if (-not [string]::IsNullOrWhiteSpace($env:COMPUTERNAME)) { $env:COMPUTERNAME.ToLowerInvariant() } else { '' }
        $normHost = ($rawHost -replace '[^a-z0-9-]+', '-').Trim('-')
        if ($normHost.Length -gt 48) { $normHost = $normHost.Substring(0, 48).Trim('-') }
        if ([string]::IsNullOrEmpty($normHost)) { 'sut-host' } else { $normHost }
    ),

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
    [string]$EnrollmentEndpoint = '',

    [Parameter()]
    [ValidatePattern('^[a-zA-Z0-9-]{3,64}$')]
    [string]$CaCertificateName = 'avdbm-batch-root-ca',

    [Parameter(ParameterSetName = 'Enroll')]
    [ValidateSet('Enroll')]
    [string]$Action = 'Enroll',

    [Parameter()]
    [ValidateSet('', 'CngMachineKey', 'PemFile')]
    [string]$KeyStorageMode = '',

    [Parameter()]
    [switch]$AllowInsecurePemForOfflineTest,

    [Parameter()]
    [scriptblock]$CngKeyOperator = $null,

    [Parameter()]
    [scriptblock]$ImdsTokenFetcher = $null,

    [Parameter()]
    [scriptblock]$CaEnrollmentClient = $null,

    [Parameter()]
    [scriptblock]$HttpRequester = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-IsWindowsPlatform {
    return ($PSVersionTable.PSEdition -eq 'Desktop') -or ($env:OS -eq 'Windows_NT')
}

if ((Test-IsWindowsPlatform) -and -not ('AvdBm.EnrollReparseGuard' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AvdBm {
    public static class EnrollReparseGuard {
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
                    throw new InvalidOperationException("Refusing reparse point in path: " + path);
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
                    throw new InvalidOperationException("Refusing reparse point in path: " + path);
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

function Test-ReparsePointEntry {
    param([Parameter(Mandatory)][string]$Path)
    if (Test-IsWindowsPlatform) {
        [AvdBm.EnrollReparseGuard]::AssertNotReparsePoint($Path)
        return $false
    }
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
        if (Test-IsWindowsPlatform) {
            [AvdBm.EnrollReparseGuard]::AssertNotReparsePoint($cur)
        }
        elseif (Test-Path -LiteralPath $cur) {
            if (Test-ReparsePointEntry -Path $cur) {
                throw "Refusing reparse point in $Label path chain: $cur"
            }
        }
    }
    return $full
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

function Test-HttpsEndpointUri {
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

function Test-KeyVaultKeyUri {
    param(
        [Parameter(Mandatory)][string]$KeyUri,
        [Parameter(Mandatory)][string]$ExpectedVaultUri
    )
    $parsedKey = Test-HttpsEndpointUri -UriString $KeyUri -Label 'Key Vault kid'
    $expected = [Uri]$ExpectedVaultUri
    if ($parsedKey.Host -ine $expected.Host) {
        throw "Refusing Key Vault kid URI with mismatched host '$($parsedKey.Host)' (expected '$($expected.Host)')."
    }
    if (-not $parsedKey.IsDefaultPort -and $parsedKey.Port -ne $expected.Port) {
        throw "Refusing Key Vault kid URI with unexpected port '$($parsedKey.Port)'."
    }
    return $parsedKey
}

function Invoke-EnrollHttp {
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
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    }
    if ($Method -eq 'Get') {
        return Invoke-RestMethod -Method Get -Uri $Uri -Headers $Headers -TimeoutSec $TimeoutSec
    }
    return Invoke-RestMethod -Method Post -Uri $Uri -Headers $Headers -Body $Body -TimeoutSec $TimeoutSec
}

function ConvertFrom-PemCertificate {
    param([Parameter(Mandatory)][string]$PemText)
    $m = [regex]::Match($PemText, '-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n]+?)\s*-----END CERTIFICATE-----')
    if (-not $m.Success) {
        throw 'Invalid PEM certificate payload.'
    }
    $b64 = $m.Groups[1].Value -replace '\s+', ''
    $der = [System.Convert]::FromBase64String($b64)
    return (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,$der))
}

function ConvertTo-EnrollBase64Url {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    return ([System.Convert]::ToBase64String($Bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function ConvertFrom-EnrollBase64Url {
    param([Parameter(Mandatory)][string]$Text)
    $padded = $Text.Replace('-', '+').Replace('_', '/')
    $mod = $padded.Length % 4
    if ($mod -eq 2) { $padded += '==' }
    elseif ($mod -eq 3) { $padded += '=' }
    elseif ($mod -eq 1) { throw 'Invalid base64url length.' }
    return ,([byte[]][System.Convert]::FromBase64String($padded))
}

function Convert-EnrollIeeeP1363ToDerEcdsaSignature {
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
        $out = New-Object byte[] (2 + $intLen)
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

    $rSlice = New-Object byte[] 32
    $sSlice = New-Object byte[] 32
    [System.Buffer]::BlockCopy($RawSignature, 0, $rSlice, 0, 32)
    [System.Buffer]::BlockCopy($RawSignature, 32, $sSlice, 0, 32)
    [byte[]]$rDer = & $encodeDerInt $rSlice
    [byte[]]$sDer = & $encodeDerInt $sSlice
    $seqLen = $rDer.Length + $sDer.Length
    $seq = New-Object byte[] (2 + $seqLen)
    $seq[0] = 0x30
    $seq[1] = [byte]$seqLen
    [System.Buffer]::BlockCopy($rDer, 0, $seq, 2, $rDer.Length)
    [System.Buffer]::BlockCopy($sDer, 0, $seq, 2 + $rDer.Length, $sDer.Length)
    return ,([byte[]]$seq)
}

function Read-EnrollDerTlv {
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

function Get-EnrollDerLengthBytes {
    param([Parameter(Mandatory)][int]$Length)
    if ($Length -lt 128) {
        return ,([byte[]]@([byte]$Length))
    }
    if ($Length -lt 256) {
        return ,([byte[]]@([byte]0x81, [byte]$Length))
    }
    return ,([byte[]]@([byte]0x82, [byte]($Length -shr 8), [byte]($Length -band 0xFF)))
}

function New-EnrollAkiExtension {
    param([Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$CaCert)

    $hasSki = @($CaCert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.14' }).Count -gt 0
    $akiType = ('System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension' -as [type])
    if ($null -ne $akiType) {
        return [System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($CaCert, $hasSki, -not $hasSki)
    }

    $innerBytes = $null
    if ($hasSki) {
        $skiExt = @($CaCert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.14' })[0]
        $skiTlv = Read-EnrollDerTlv -Buffer $skiExt.RawData -Offset 0
        if ($skiTlv.Tag -ne 0x04) {
            throw 'CA SubjectKeyIdentifier extension is not a DER OCTET STRING.'
        }
        [byte[]]$lenBytes = Get-EnrollDerLengthBytes -Length $skiTlv.ValueLength
        $innerBytes = New-Object byte[] (1 + $lenBytes.Length + $skiTlv.ValueLength)
        $innerBytes[0] = 0x80
        [System.Buffer]::BlockCopy($lenBytes, 0, $innerBytes, 1, $lenBytes.Length)
        [System.Buffer]::BlockCopy($skiExt.RawData, $skiTlv.ValueOffset, $innerBytes, 1 + $lenBytes.Length, $skiTlv.ValueLength)
    }
    else {
        $issuerDn = $CaCert.IssuerName.RawData
        [byte[]]$dnLenBytes = Get-EnrollDerLengthBytes -Length $issuerDn.Length
        $dirNameBytes = New-Object byte[] (1 + $dnLenBytes.Length + $issuerDn.Length)
        $dirNameBytes[0] = 0xA4
        [System.Buffer]::BlockCopy($dnLenBytes, 0, $dirNameBytes, 1, $dnLenBytes.Length)
        [System.Buffer]::BlockCopy($issuerDn, 0, $dirNameBytes, 1 + $dnLenBytes.Length, $issuerDn.Length)

        [byte[]]$gnLenBytes = Get-EnrollDerLengthBytes -Length $dirNameBytes.Length
        $dirBytes = New-Object byte[] (1 + $gnLenBytes.Length + $dirNameBytes.Length)
        $dirBytes[0] = 0xA1
        [System.Buffer]::BlockCopy($gnLenBytes, 0, $dirBytes, 1, $gnLenBytes.Length)
        [System.Buffer]::BlockCopy($dirNameBytes, 0, $dirBytes, 1 + $gnLenBytes.Length, $dirNameBytes.Length)

        $sn = $CaCert.GetSerialNumber()
        [Array]::Reverse($sn)
        $idx = 0
        while ($idx -lt ($sn.Length - 1) -and $sn[$idx] -eq 0) { $idx++ }
        $snTrimLen = $sn.Length - $idx
        $needPad = (($sn[$idx] -band 0x80) -ne 0)
        $snValLen = $snTrimLen + $(if ($needPad) { 1 } else { 0 })
        [byte[]]$snLenBytes = Get-EnrollDerLengthBytes -Length $snValLen
        $snField = New-Object byte[] (1 + $snLenBytes.Length + $snValLen)
        $snField[0] = 0x82
        [System.Buffer]::BlockCopy($snLenBytes, 0, $snField, 1, $snLenBytes.Length)
        $snOff = 1 + $snLenBytes.Length
        if ($needPad) {
            $snField[$snOff] = 0x00
            $snOff++
        }
        [System.Buffer]::BlockCopy($sn, $idx, $snField, $snOff, $snTrimLen)

        $innerBytes = New-Object byte[] ($dirBytes.Length + $snField.Length)
        [System.Buffer]::BlockCopy($dirBytes, 0, $innerBytes, 0, $dirBytes.Length)
        [System.Buffer]::BlockCopy($snField, 0, $innerBytes, $dirBytes.Length, $snField.Length)
    }

    [byte[]]$seqLenBytes = Get-EnrollDerLengthBytes -Length $innerBytes.Length
    $akiDer = New-Object byte[] (1 + $seqLenBytes.Length + $innerBytes.Length)
    $akiDer[0] = 0x30
    [System.Buffer]::BlockCopy($seqLenBytes, 0, $akiDer, 1, $seqLenBytes.Length)
    [System.Buffer]::BlockCopy($innerBytes, 0, $akiDer, 1 + $seqLenBytes.Length, $innerBytes.Length)
    return (New-Object System.Security.Cryptography.X509Certificates.X509Extension ('2.5.29.35', $akiDer, $false))
}

function Test-EnrollLeafCertificate {
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$LeafCert,
        [AllowNull()][System.Security.Cryptography.X509Certificates.X509Certificate2]$CaCert,
        [Parameter(Mandatory)][byte[]]$ExpectedLocalEcPoint,
        [Parameter(Mandatory)][string]$ExpectedRoleEkuOid,
        [Parameter(Mandatory)][string]$ExpectedDnsSan,
        [Parameter(Mandatory)][string]$ExpectedUriSan
    )
    $leafRawPoint = $LeafCert.PublicKey.EncodedKeyValue.RawData
    if ([System.Convert]::ToBase64String($leafRawPoint) -cne [System.Convert]::ToBase64String($ExpectedLocalEcPoint)) {
        throw 'Issued leaf certificate public key does not match locally generated ECDSA keypair.'
    }

    $issuedEkus = New-Object System.Collections.Generic.List[string]
    $issuedDns = New-Object System.Collections.Generic.List[string]
    $issuedUri = New-Object System.Collections.Generic.List[string]
    foreach ($ext in $LeafCert.Extensions) {
        if ($ext.Oid.Value -eq '2.5.29.37') {
            $ekuExt = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]$ext
            foreach ($oid in $ekuExt.EnhancedKeyUsages) {
                [void]$issuedEkus.Add($oid.Value)
            }
        }
        elseif ($ext.Oid.Value -eq '2.5.29.17') {
            $sanRaw = $ext.RawData
            $sanSeq = Read-EnrollDerTlv -Buffer $sanRaw -Offset 0
            if ($sanSeq.Tag -ne 0x30) {
                throw 'SubjectAlternativeName extension is not a DER SEQUENCE.'
            }
            $pos = $sanSeq.ValueOffset
            $end = $sanSeq.ValueOffset + $sanSeq.ValueLength
            while ($pos -lt $end) {
                $item = Read-EnrollDerTlv -Buffer $sanRaw -Offset $pos
                if ($item.Tag -eq 0x82) {
                    [void]$issuedDns.Add([System.Text.Encoding]::ASCII.GetString($sanRaw, $item.ValueOffset, $item.ValueLength))
                }
                elseif ($item.Tag -eq 0x86) {
                    [void]$issuedUri.Add([System.Text.Encoding]::ASCII.GetString($sanRaw, $item.ValueOffset, $item.ValueLength))
                }
                $pos += $item.TotalLength
            }
        }
    }

    if ($issuedEkus -notcontains $ExpectedRoleEkuOid) {
        throw "Issued leaf certificate missing expected role EKU OID '$ExpectedRoleEkuOid'."
    }
    if ($issuedDns -notcontains $ExpectedDnsSan -or $issuedUri -notcontains $ExpectedUriSan) {
        throw "Issued leaf certificate missing expected SANs ($ExpectedDnsSan / $ExpectedUriSan)."
    }

    if ($null -ne $CaCert) {
        $raw = $LeafCert.RawData
        $outer = Read-EnrollDerTlv -Buffer $raw -Offset 0
        if ($outer.Tag -ne 0x30) { throw 'Leaf certificate is not a DER SEQUENCE.' }

        $tbsOffset = $outer.ValueOffset
        $tbsTlv = Read-EnrollDerTlv -Buffer $raw -Offset $tbsOffset
        $tbsBytes = New-Object byte[] $tbsTlv.TotalLength
        [System.Buffer]::BlockCopy($raw, $tbsOffset, $tbsBytes, 0, $tbsTlv.TotalLength)

        $algOffset = $tbsOffset + $tbsTlv.TotalLength
        $algTlv = Read-EnrollDerTlv -Buffer $raw -Offset $algOffset
        $sigOffset = $algOffset + $algTlv.TotalLength
        $sigTlv = Read-EnrollDerTlv -Buffer $raw -Offset $sigOffset
        if ($sigTlv.Tag -ne 0x03 -or $sigTlv.ValueLength -lt 2) {
            throw 'Leaf certificate signatureValue is not a valid BIT STRING.'
        }
        if ($raw[$sigTlv.ValueOffset] -ne 0x00) {
            throw 'Leaf certificate signatureValue has non-zero unused bits.'
        }
        $sigDerSeq = Read-EnrollDerTlv -Buffer $raw -Offset ($sigTlv.ValueOffset + 1)
        if ($sigDerSeq.Tag -ne 0x30) {
            throw 'ECDSA signatureValue is not a DER SEQUENCE.'
        }
        $rTlv = Read-EnrollDerTlv -Buffer $raw -Offset $sigDerSeq.ValueOffset
        $sTlv = Read-EnrollDerTlv -Buffer $raw -Offset ($sigDerSeq.ValueOffset + $rTlv.TotalLength)
        if ($rTlv.Tag -ne 0x02 -or $sTlv.Tag -ne 0x02) {
            throw 'ECDSA signature SEQUENCE must contain two INTEGERs.'
        }
        $p1363 = New-Object byte[] 64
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
}

function Initialize-EnrollKeyVaultSignerType {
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

function Invoke-EnrollCngExists {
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

function Invoke-EnrollCngCreate {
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
                Ecdsa     = (New-Object System.Security.Cryptography.ECDsaCng($res))
                OwnsEcdsa = $true
            }
        }
        return [pscustomobject]@{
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
        Ecdsa     = (New-Object System.Security.Cryptography.ECDsaCng($cngKey))
        OwnsEcdsa = $true
    }
}

function Invoke-EnrollCngDelete {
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

$isWin = Test-IsWindowsPlatform
$resolvedKeyStorageMode = if ([string]::IsNullOrWhiteSpace($KeyStorageMode)) {
    if ($isWin) { 'CngMachineKey' } else { 'PemFile' }
} else {
    $KeyStorageMode
}

if ($isWin -and $resolvedKeyStorageMode -ceq 'PemFile' -and -not $AllowInsecurePemForOfflineTest) {
    throw 'KeyStorageMode PemFile is disallowed on Windows without -AllowInsecurePemForOfflineTest.'
}
if ((-not $isWin) -and $resolvedKeyStorageMode -ceq 'CngMachineKey') {
    throw 'KeyStorageMode CngMachineKey is supported on Windows only.'
}
if ($isWin -and $resolvedKeyStorageMode -ceq 'CngMachineKey' -and $null -eq $CngKeyOperator -and -not (Test-IsElevatedWindows)) {
    throw 'CngMachineKey requires elevated SYSTEM or Administrators context.'
}

$isPurge = ($PSCmdlet.ParameterSetName -ceq 'Purge') -or [bool]$Purge
$role = 'sut'
$cngProviderName = 'Microsoft Software Key Storage Provider'
$cngProvider = [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
$cngOpenOptions = [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey
$cngKeyName = ''
if ($resolvedKeyStorageMode -ceq 'CngMachineKey') {
    if (-not $isPurge -or -not [string]::IsNullOrWhiteSpace($BatchId)) {
        if ($BatchId -cnotmatch '^[a-z0-9-]+$') {
            throw "BatchId '$BatchId' must match ^[a-z0-9-]+$ under CngMachineKey."
        }
        if ($role -cnotmatch '^[a-z0-9-]+$') {
            throw "Role '$role' must match ^[a-z0-9-]+$ under CngMachineKey."
        }
        if ($HostId -cnotmatch '^[a-z0-9-]+$') {
            throw "HostId '$HostId' must match ^[a-z0-9-]+$ under CngMachineKey."
        }
        $cngKeyName = "avdbm-$BatchId-$role-$HostId"
        if ($cngKeyName -cnotmatch '^avdbm-[a-z0-9-]+$') {
            throw "Invalid CNG keyName '$cngKeyName': must match ^avdbm-[a-z0-9-]+$."
        }
    }
}

$safeSecrets = Assert-SafeSecretPath -Path $SecretsRoot -Label 'SecretsRoot'

if ($isPurge) {
    if ($resolvedKeyStorageMode -cne 'CngMachineKey') {
        throw 'Action Purge is supported only for CngMachineKey storage mode.'
    }
    $cngMetaPath = Join-Path $safeSecrets "$role.cng.json"
    $null = Assert-SafeSecretPath -Path $cngMetaPath -Label 'CngMetadataPath'
    foreach ($cleanupFile in @("$role.crt", "$role-enrollment.json")) {
        $null = Assert-SafeSecretPath -Path (Join-Path $safeSecrets $cleanupFile) -Label 'CleanupPath'
    }
    $targetKeyName = $cngKeyName
    $resolvedBatchId = $BatchId
    if (Test-Path -LiteralPath $cngMetaPath) {
        $metaRaw = if ($isWin) {
            [AvdBm.EnrollReparseGuard]::ReadUtf8TextSafe($cngMetaPath)
        } else {
            if (Test-ReparsePointEntry -Path $cngMetaPath) {
                throw "Refusing reparse point in path: $cngMetaPath"
            }
            Get-Content -LiteralPath $cngMetaPath -Raw
        }
        $metaObj = $metaRaw | ConvertFrom-Json
        if ([string]$metaObj.schema -cne 'avdbm-cng-key-ref/v1') {
            throw "Refusing purge for unsupported CNG metadata schema '$($metaObj.schema)'."
        }
        if ([string]$metaObj.provider -cne $cngProviderName) {
            throw "Refusing purge for unexpected CNG provider '$($metaObj.provider)'."
        }
        if ([string]$metaObj.keyName -cnotmatch '^avdbm-[a-z0-9-]+$') {
            throw "Refusing purge for invalid CNG keyName '$($metaObj.keyName)'."
        }
        $targetKeyName = [string]$metaObj.keyName
        if ([string]::IsNullOrWhiteSpace($resolvedBatchId) -and -not [string]::IsNullOrWhiteSpace([string]$metaObj.batchId)) {
            $resolvedBatchId = [string]$metaObj.batchId
        }
    }
    elseif ([string]::IsNullOrWhiteSpace($targetKeyName)) {
        throw "Purge requires either an existing '$role.cng.json' metadata file or -BatchId."
    }

    $deleteErrors = New-Object System.Collections.Generic.List[string]
    if (Invoke-EnrollCngExists -KeyName $targetKeyName -Provider $cngProvider -OpenOptions $cngOpenOptions -Operator $CngKeyOperator) {
        try {
            Invoke-EnrollCngDelete -KeyName $targetKeyName -Provider $cngProvider -OpenOptions $cngOpenOptions -Operator $CngKeyOperator
        } catch {
            [void]$deleteErrors.Add($_.Exception.Message)
        }
    }

    if (Test-Path -LiteralPath $cngMetaPath) {
        $null = Assert-SafeSecretPath -Path $cngMetaPath -Label 'CngMetadataPath'
        Remove-Item -LiteralPath $cngMetaPath -Force
    }
    foreach ($cleanupFile in @("$role.crt", "$role-enrollment.json")) {
        $cleanupPath = Join-Path $safeSecrets $cleanupFile
        if (Test-Path -LiteralPath $cleanupPath) {
            $null = Assert-SafeSecretPath -Path $cleanupPath -Label 'CleanupPath'
            Remove-Item -LiteralPath $cleanupPath -Force
        }
    }

    if (Invoke-EnrollCngExists -KeyName $targetKeyName -Provider $cngProvider -OpenOptions $cngOpenOptions -Operator $CngKeyOperator) {
        $extra = if ($deleteErrors.Count -gt 0) { ' (' + ($deleteErrors -join '; ') + ')' } else { '' }
        throw "Purge failed closed: CNG machine key '$targetKeyName' still exists after delete$extra."
    }

    return [pscustomobject]@{
        Purged         = $true
        Action         = 'Purge'
        KeyStorageMode = $resolvedKeyStorageMode
        KeyName        = $targetKeyName
        Role           = $role
        BatchId        = $resolvedBatchId
        SecretsRoot    = $safeSecrets
    }
}

if (-not (Test-Path -LiteralPath $safeSecrets -PathType Container)) {
    New-Item -ItemType Directory -Path $safeSecrets -Force | Out-Null
}
$null = Assert-SafeSecretPath -Path $safeSecrets -Label 'SecretsRoot'

$kvSuffix = Resolve-KeyVaultDnsSuffix -Cloud $CloudProfile -ExplicitSuffix $KeyVaultSuffix
$kvBaseUri = "https://$KeyVaultName.$kvSuffix"
$dnsSan = "$role.$BatchId.avdbm.local"
$uriSan = "urn:avdbm:role:${role}:$BatchId"
$subjectCn = "CN=$role-$HostId.$BatchId"
$ekuOids = @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.61111.1.2')

$cngCreated = $false
$ecKey = $null
$ownsEcKey = $true
$pkcs8Der = $null
$keyPem = $null

if ($resolvedKeyStorageMode -ceq 'CngMachineKey') {
    if (Invoke-EnrollCngExists -KeyName $cngKeyName -Provider $cngProvider -OpenOptions $cngOpenOptions -Operator $CngKeyOperator) {
        throw "Refusing to overwrite existing CNG machine key '$cngKeyName'."
    }
    $rawSd = New-Object System.Security.AccessControl.RawSecurityDescriptor('D:P(A;;GA;;;SY)(A;;GA;;;BA)')
    $sdBytes = New-Object byte[] $rawSd.BinaryLength
    $rawSd.GetBinaryForm($sdBytes, 0)
    $secOpts = ([System.Security.Cryptography.CngPropertyOptions]::Persist -bor [System.Security.Cryptography.CngPropertyOptions]4)
    $secProp = New-Object System.Security.Cryptography.CngProperty('Security Descr', $sdBytes, $secOpts)
    $creationParams = New-Object System.Security.Cryptography.CngKeyCreationParameters
    $creationParams.Provider = $cngProvider
    $creationParams.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::None
    $creationParams.KeyCreationOptions = [System.Security.Cryptography.CngKeyCreationOptions]::MachineKey
    $creationParams.KeyUsage = [System.Security.Cryptography.CngKeyUsages]::Signing
    [void]$creationParams.Parameters.Add($secProp)

    $created = Invoke-EnrollCngCreate -KeyName $cngKeyName -CreationParams $creationParams -Provider $cngProvider -OpenOptions $cngOpenOptions -Operator $CngKeyOperator
    $ecKey = $created.Ecdsa
    $ownsEcKey = $created.OwnsEcdsa
    $cngCreated = $true
} else {
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $ecKey = New-Object System.Security.Cryptography.ECDsaCng([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    } else {
        $ecKey = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    }
    $ownsEcKey = $true
}

$csrDer = $null
$localEcPoint = $null
$req = $null
try {
try {
    $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(
        $subjectCn,
        $ecKey,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256
    )

    $bcExt = New-Object System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension($false, $false, 0, $true)
    $req.CertificateExtensions.Add($bcExt)

    $kuExt = New-Object System.Security.Cryptography.X509Certificates.X509KeyUsageExtension(
        ([System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature),
        $true
    )
    $req.CertificateExtensions.Add($kuExt)

    $skiExt = New-Object System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension($req.PublicKey, $false)
    $req.CertificateExtensions.Add($skiExt)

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
    if ($resolvedKeyStorageMode -ceq 'PemFile') {
        if ($null -ne $ecKey.PSObject.Methods['ExportPkcs8PrivateKey']) {
            $pkcs8Der = $ecKey.ExportPkcs8PrivateKey()
        } else {
            $pkcs8Der = $ecKey.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
        }
        $keyPem = Format-PemBlock -Label 'PRIVATE KEY' -DerBytes $pkcs8Der
    }

    $ecParams = $ecKey.ExportParameters($false)
    $localEcPoint = New-Object byte[] (1 + $ecParams.Q.X.Length + $ecParams.Q.Y.Length)
    $localEcPoint[0] = 0x04
    [System.Buffer]::BlockCopy($ecParams.Q.X, 0, $localEcPoint, 1, $ecParams.Q.X.Length)
    [System.Buffer]::BlockCopy($ecParams.Q.Y, 0, $localEcPoint, 1 + $ecParams.Q.X.Length, $ecParams.Q.Y.Length)
} finally {
    if ($ownsEcKey -and $null -ne $ecKey) { $ecKey.Dispose() }
}

$csrPem = Format-PemBlock -Label 'CERTIFICATE REQUEST' -DerBytes $csrDer

$hasCustomEndpoint = -not [string]::IsNullOrWhiteSpace($EnrollmentEndpoint)
$leafTtlHours = [Math]::Max(1, $PlannedCeilingHours)
$enrollEndpoint = if ($hasCustomEndpoint) {
    $null = Test-HttpsEndpointUri -UriString $EnrollmentEndpoint -Label 'EnrollmentEndpoint'
    $EnrollmentEndpoint
} else {
    "$kvBaseUri/certificates/$CaCertificateName`?api-version=$EnrollmentApiVersion"
}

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

$signedCertPem = $null
$caCertPem = $null
$rawResp = $null

if ($null -ne $CaEnrollmentClient) {
    $rawResp = & $CaEnrollmentClient $enrollRequest
} elseif ($hasCustomEndpoint) {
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
    $rawResp = Invoke-EnrollHttp -Method 'Post' -Uri $enrollEndpoint -Headers $headers -Body $bodyJson -Requester $HttpRequester
} else {
    $cerB64 = ''
    $keyId = ''
    $publicSecretUri = "$kvBaseUri/secrets/$CaCertificateName-public`?api-version=$EnrollmentApiVersion"
    try {
        $secResp = Invoke-EnrollHttp -Method 'Get' -Uri $publicSecretUri -Headers @{
            Authorization = "Bearer $accessToken"
        } -Requester $HttpRequester
        $secVal = [string](Get-OptionalPropertyValue -InputObject $secResp -Name 'value')
        if (-not [string]::IsNullOrWhiteSpace($secVal)) {
            $parsedMeta = $secVal | ConvertFrom-Json
            $candCer = [string](Get-OptionalPropertyValue -InputObject $parsedMeta -Name 'cer')
            $candKid = [string](Get-OptionalPropertyValue -InputObject $parsedMeta -Name 'kid')
            if (-not [string]::IsNullOrWhiteSpace($candCer) -and -not [string]::IsNullOrWhiteSpace($candKid)) {
                $cerB64 = $candCer
                $keyId = $candKid
                $enrollEndpoint = $publicSecretUri
            }
        }
    } catch {
        # Fall back to the legacy certificate endpoint when the key-backed public CA secret is absent.
    }

    if ([string]::IsNullOrWhiteSpace($cerB64) -or [string]::IsNullOrWhiteSpace($keyId)) {
        $certResp = Invoke-EnrollHttp -Method 'Get' -Uri $enrollEndpoint -Headers @{
            Authorization = "Bearer $accessToken"
        } -Requester $HttpRequester
        $cerB64 = [string](Get-OptionalPropertyValue -InputObject $certResp -Name 'cer')
        $keyId = [string](Get-OptionalPropertyValue -InputObject $certResp -Name 'kid')
    }
    if ([string]::IsNullOrWhiteSpace($cerB64) -or [string]::IsNullOrWhiteSpace($keyId)) {
        throw "Key Vault CA '$CaCertificateName' response missing cer or kid."
    }
    $null = Test-KeyVaultKeyUri -KeyUri $keyId -ExpectedVaultUri $kvBaseUri
    $caDer = [System.Convert]::FromBase64String($cerB64)
    $caCertPem = Format-PemBlock -Label 'CERTIFICATE' -DerBytes $caDer

    Initialize-EnrollKeyVaultSignerType
    $caCertObj = ConvertFrom-PemCertificate -PemText $caCertPem
    try {
        $req.CertificateExtensions.Add((New-EnrollAkiExtension -CaCert $caCertObj))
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

        $serial = New-Object byte[] 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try {
            $rng.GetBytes($serial)
        } finally {
            $rng.Dispose()
        }
        $serial[0] = ($serial[0] -band 0x7F) -bor 0x01

        $signKeyUri = ($keyId.TrimEnd('/')) + "/sign?api-version=$EnrollmentApiVersion"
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
                } finally {
                    $sha.Dispose()
                }
                $signBody = ([ordered]@{
                    alg   = 'ES256'
                    value = (ConvertTo-EnrollBase64Url -Bytes $digest)
                }) | ConvertTo-Json -Depth 3
                $signResp = Invoke-EnrollHttp -Method 'Post' -Uri $signKeyUri -Headers @{
                    Authorization  = "Bearer $accessToken"
                    'Content-Type' = 'application/json'
                } -Body $signBody -Requester $HttpRequester
                $sigB64Url = [string](Get-OptionalPropertyValue -InputObject $signResp -Name 'value')
                if ([string]::IsNullOrWhiteSpace($sigB64Url)) {
                    throw 'Key Vault sign response missing signature value.'
                }
                $rawSig = ConvertFrom-EnrollBase64Url -Text $sigB64Url
                return (Convert-EnrollIeeeP1363ToDerEcdsaSignature -RawSignature $rawSig)
            }
            $sigGen = New-Object AvdBm.KeyVaultEcdsaSignatureGenerator($caPub, $signCallback)
            $signedLeaf = $req.Create($caCertObj.SubjectName, $sigGen, $notBeforeUtc, $notAfterUtc, $serial)
            try {
                $signedCertPem = Format-PemBlock -Label 'CERTIFICATE' -DerBytes $signedLeaf.RawData
            } finally {
                $signedLeaf.Dispose()
            }
        } finally {
            $caPub.Dispose()
        }
    } finally {
        $caCertObj.Dispose()
    }
}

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

$leafThumbprint = ''
$verifyLeafCert = ConvertFrom-PemCertificate -PemText $signedCertPem
$verifyCaCert = if (-not [string]::IsNullOrWhiteSpace($caCertPem)) { ConvertFrom-PemCertificate -PemText $caCertPem } else { $null }
try {
    $leafThumbprint = $verifyLeafCert.Thumbprint.ToLowerInvariant()
    Test-EnrollLeafCertificate `
        -LeafCert $verifyLeafCert `
        -CaCert $verifyCaCert `
        -ExpectedLocalEcPoint $localEcPoint `
        -ExpectedRoleEkuOid '1.3.6.1.4.1.61111.1.2' `
        -ExpectedDnsSan $dnsSan `
        -ExpectedUriSan $uriSan
} finally {
    if ($null -ne $verifyCaCert) { $verifyCaCert.Dispose() }
    $verifyLeafCert.Dispose()
}

$certPath = Join-Path $safeSecrets "$role.crt"
$caCertPath = if (-not [string]::IsNullOrWhiteSpace($caCertPem)) { Join-Path $safeSecrets 'ca.crt' } else { $null }
$metaPath = Join-Path $safeSecrets "$role-enrollment.json"
$keyOrCngPath = if ($resolvedKeyStorageMode -ceq 'CngMachineKey') {
    Join-Path $safeSecrets "$role.cng.json"
} else {
    Join-Path $safeSecrets "$role.key"
}
$targetFiles = @($keyOrCngPath, $certPath, $metaPath)
if ($null -ne $caCertPath) {
    $targetFiles += $caCertPath
}
foreach ($targetFile in $targetFiles) {
    if (Test-IsWindowsPlatform) {
        [AvdBm.EnrollReparseGuard]::AssertNotReparsePoint($targetFile)
    } else {
        $existingItem = Get-Item -LiteralPath $targetFile -Force -ErrorAction SilentlyContinue
        if ($null -ne $existingItem) {
            if (Test-ReparsePointEntry -Path $targetFile) {
                throw "Refusing to write to reparse point: $targetFile"
            }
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
    keyStorageMode    = $resolvedKeyStorageMode
    keyVaultEndpoint  = $kvBaseUri
    caCertificatePath = $caCertPath
    enrolledAtUtc     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}
$metaJson = $metaObj | ConvertTo-Json -Depth 5

$cngMetaJson = $null
if ($resolvedKeyStorageMode -ceq 'CngMachineKey') {
    $cngMetaJson = ([ordered]@{
        schema     = 'avdbm-cng-key-ref/v1'
        keyName    = $cngKeyName
        provider   = $cngProviderName
        thumbprint = $leafThumbprint
        role       = $role
        batchId    = $BatchId
    }) | ConvertTo-Json -Depth 4
}

$writeContent = {
    if ($resolvedKeyStorageMode -ceq 'CngMachineKey') {
        [System.IO.File]::WriteAllText($keyOrCngPath, $cngMetaJson, $utf8NoBom)
    } else {
        [System.IO.File]::WriteAllText($keyOrCngPath, $keyPem, $utf8NoBom)
    }
    [System.IO.File]::WriteAllText($certPath, $signedCertPem, $utf8NoBom)
    if ($null -ne $caCertPath) {
        [System.IO.File]::WriteAllText($caCertPath, $caCertPem, $utf8NoBom)
    }
    [System.IO.File]::WriteAllText($metaPath, $metaJson, $utf8NoBom)
}

try {
    & $writeContent
} catch [System.UnauthorizedAccessException] {
    if ((Test-IsWindowsPlatform) -and -not (Test-IsElevatedWindows)) {
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $prop = [System.Security.AccessControl.PropagationFlags]::None
        $ownerAcl = New-Object System.Security.AccessControl.DirectorySecurity
        $ownerAcl.SetAccessRuleProtection($true, $false)
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $ownerAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'FullControl', $inherit, $prop, 'Allow')))
        Set-DirectoryAclCompat -DirectoryPath $safeSecrets -Acl $ownerAcl
        & $writeContent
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
    KeyStorageMode    = $resolvedKeyStorageMode
    KeyName           = $(if ($resolvedKeyStorageMode -ceq 'CngMachineKey') { $cngKeyName } else { $null })
    CngMetadataPath   = $(if ($resolvedKeyStorageMode -ceq 'CngMachineKey') { $keyOrCngPath } else { $null })
    CertificatePath   = $certPath
    CaCertificatePath = $caCertPath
    PrivateKeyPath    = $(if ($resolvedKeyStorageMode -ceq 'PemFile') { $keyOrCngPath } else { $null })
    MetadataPath      = $metaPath
    KeyVaultEndpoint  = $kvBaseUri
}
} catch {
    if ($cngCreated) {
        try {
            Invoke-EnrollCngDelete -KeyName $cngKeyName -Provider $cngProvider -OpenOptions $cngOpenOptions -Operator $CngKeyOperator
        } catch {
            Write-Verbose ("CNG key rollback failed: " + $_.Exception.Message)
        }
    }
    throw
}
