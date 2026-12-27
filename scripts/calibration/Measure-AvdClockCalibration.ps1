#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Measures pre-run and post-run monotonic clock offset, drift rate, and half-RTT uncertainty.

.DESCRIPTION
Probes the primary SUT-hosted mTLS /clock endpoint (available whether requiresSidecar is
false or true) using monotonic Stopwatch counters and NTP-style minimum-RTT selection across
pre-run and post-run bursts (>= 3 samples per burst). When -RequiresSidecar is specified,
also probes the optional secondary sidecar /clock endpoint to compute cross-check bounds.
Evaluates ClockDriftValid (<= 6.0 ms/min / 100 ppm by default) and WireAttributionValid (<= 15.0 ms half-RTT).

.PARAMETER SutEndpoint
HTTPS mTLS URL of the SUT primary clock responder (for example https://10.0.0.5:8444/clock).

.PARAMETER SidecarEndpoint
Optional HTTPS mTLS URL of the sidecar secondary clock responder when -RequiresSidecar is set.

.PARAMETER RequiresSidecar
Enables optional secondary sidecar cross-check measurement and combined half-RTT bound checks.

.PARAMETER SamplesPerBurst
Number of monotonic probe samples collected per burst (>= 3). Defaults to 5.

.PARAMETER RunDurationMinutes
Elapsed duration between pre-run and post-run calibration bursts in minutes. When 0, elapsed
Stopwatch time around -PreRunAction is measured (minimum floor 0.01 minutes).

.PARAMETER MaxDriftRateMsPerMin
Maximum allowed peer monotonic clock drift rate in ms/min before invalidating calibration.
Defaults to 6.0 ms/min (100 ppm Hyper-V oscillator skew envelope).

.PARAMETER CaCertificatePath
Optional path to the batch root CA certificate PEM file for live CustomRootTrust mTLS verification.

.PARAMETER ClientCertificatePath
Optional path to the driver client certificate PEM (or PFX) file for live mTLS requests.

.PARAMETER ClientKeyPath
Optional path to the driver client private key PEM file (or .cng.json key reference) when ClientCertificatePath is a PEM file.

.PARAMETER ClientCngMetadataPath
Optional explicit path to the driver client CNG key reference JSON file (<role>.cng.json).

.PARAMETER CngKeyLoader
Optional dependency-injected scriptblock loading a CNG key ($KeyName, $Provider, $OpenOptions) for offline tests.

.PARAMETER SutToSidecarHalfRttMs
Optional measured SUT-to-sidecar half-RTT in milliseconds when collected out-of-band.

.PARAMETER PreRunAction
Optional scriptblock executed between the pre-run and post-run calibration bursts.

.PARAMETER ProbeInvoker
Optional dependency-injected scriptblock called as ($TargetRole, $Phase, $SampleIndex, $Endpoint)
for deterministic $0 offline tests.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$SutEndpoint = 'https://127.0.0.1:8444/clock',

    [Parameter()]
    [string]$SidecarEndpoint = '',

    [Parameter()]
    [switch]$RequiresSidecar,

    [Parameter()]
    [ValidateRange(3, 50)]
    [int]$SamplesPerBurst = 5,

    [Parameter()]
    [ValidateRange(0, 10080)]
    [double]$RunDurationMinutes = 0,

    [Parameter()]
    [ValidateRange(0.1, 60.0)]
    [double]$MaxDriftRateMsPerMin = 6.0,

    [Parameter()]
    [string]$CaCertificatePath = '',

    [Parameter()]
    [string]$ClientCertificatePath = '',

    [Parameter()]
    [string]$ClientKeyPath = '',

    [Parameter()]
    [string]$ClientCngMetadataPath = '',

    [Parameter()]
    [scriptblock]$CngKeyLoader = $null,

    [Parameter()]
    [double]$SutToSidecarHalfRttMs = -1,

    [Parameter()]
    [scriptblock]$PreRunAction,

    [Parameter()]
    [scriptblock]$ProbeInvoker
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($RequiresSidecar -and [string]::IsNullOrWhiteSpace($SidecarEndpoint) -and $null -eq $ProbeInvoker) {
    throw 'SidecarEndpoint is required when -RequiresSidecar is specified without -ProbeInvoker.'
}

if (-not ('AvdBm.ClockClientTls' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace AvdBm {
    public static class ClockClientTls {
        public static bool ValidateWithCustomRoot(
            X509Certificate certificate,
            X509Certificate2 customRootCa) {
            if (certificate == null || customRootCa == null) {
                return false;
            }
            using (var cert2 = new X509Certificate2(certificate))
            using (var chain = new X509Chain()) {
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(customRootCa);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                return chain.Build(cert2);
            }
        }

        public static RemoteCertificateValidationCallback CreateServerValidationCallback(X509Certificate2 customRootCa) {
            return delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
                return ValidateWithCustomRoot(cert, customRootCa);
            };
        }
    }
}
'@
}

if ($IsWindows -and -not ('AvdBm.ClockReparseGuard' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AvdBm {
    public static class ClockReparseGuard {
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

function Assert-CalibrationSafePath {
    param([Parameter(Mandatory)][string]$TargetPath)
    if ([string]::IsNullOrWhiteSpace($TargetPath)) { return $TargetPath }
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
            [AvdBm.ClockReparseGuard]::AssertNotReparsePoint($cur)
        }
        else {
            $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
            if ($null -ne $item -and (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
                if ($IsMacOS -and $cur -in @('/var', '/tmp')) { continue }
                throw "Refusing reparse point in path: $cur"
            }
        }
    }
    return $full
}

function Get-CalibrationMonotonicNs {
    $ticks = [System.Diagnostics.Stopwatch]::GetTimestamp()
    return [long][Math]::Round(($ticks * 1000000000.0) / [double][System.Diagnostics.Stopwatch]::Frequency)
}

function Get-CalibrationField {
    param(
        [Parameter(Mandatory)]$Obj,
        [Parameter(Mandatory)][string]$Name,
        $Default = $null
    )
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) { return $Obj[$Name] }
        return $Default
    }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $Default
}

function Import-CalibrationClientCert {
    param(
        [Parameter(Mandatory)][string]$CertPath,
        [string]$KeyPath,
        [string]$CngMetadataPath = '',
        [scriptblock]$KeyLoader = $null,
        [System.Collections.Generic.List[System.IDisposable]]$OwnedHandles = $null
    )
    $safeCertPath = Assert-CalibrationSafePath -TargetPath $CertPath
    if (-not (Test-Path -LiteralPath $safeCertPath -PathType Leaf)) {
        throw "Client certificate not found: $CertPath"
    }
    if ($safeCertPath.EndsWith('.pfx', [System.StringComparison]::OrdinalIgnoreCase)) {
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
            $safeCertPath,
            '',
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
        )
    }
    $certPem = if ($IsWindows) {
        [AvdBm.ClockReparseGuard]::ReadUtf8TextSafe($safeCertPath)
    }
    else {
        Get-Content -LiteralPath $safeCertPath -Raw -Encoding utf8
    }

    $resolvedCngPath = if (-not [string]::IsNullOrWhiteSpace($CngMetadataPath)) {
        $CngMetadataPath
    }
    elseif (-not [string]::IsNullOrWhiteSpace($KeyPath) -and $KeyPath.EndsWith('.cng.json', [System.StringComparison]::OrdinalIgnoreCase)) {
        $KeyPath
    }
    else {
        ''
    }

    if (-not [string]::IsNullOrWhiteSpace($resolvedCngPath)) {
        $safeCngPath = Assert-CalibrationSafePath -TargetPath $resolvedCngPath
        if (-not (Test-Path -LiteralPath $safeCngPath -PathType Leaf)) {
            throw "Client CNG key metadata not found: $resolvedCngPath"
        }
        $metaJson = if ($IsWindows) {
            [AvdBm.ClockReparseGuard]::ReadUtf8TextSafe($safeCngPath)
        }
        else {
            Get-Content -LiteralPath $safeCngPath -Raw -Encoding utf8
        }
        $meta = $metaJson | ConvertFrom-Json -AsHashtable
        if ([string]$meta.schema -cne 'avdbm-cng-key-ref/v1') {
            throw "Unsupported CNG metadata schema '$($meta.schema)'."
        }
        $cngKeyName = [string]$meta.keyName
        $cngProviderName = [string]$meta.provider
        if ($cngKeyName -cnotmatch '\Aavdbm-[a-z0-9-]+\z') {
            throw "Invalid CNG keyName '$cngKeyName' in $safeCngPath."
        }
        if ($cngProviderName -cne 'Microsoft Software Key Storage Provider') {
            throw "Unexpected CNG provider '$cngProviderName' in $safeCngPath."
        }
        $provider = [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
        $openOptions = [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey
        $ecdsaKey = $null
        if ($null -ne $KeyLoader) {
            $loaded = & $KeyLoader $cngKeyName $provider $openOptions
            if ($loaded -is [System.Security.Cryptography.CngKey]) {
                if ($loaded.Provider.Provider -cne 'Microsoft Software Key Storage Provider') {
                    throw "Unexpected loaded CNG provider '$($loaded.Provider.Provider)'."
                }
                $ecdsaKey = [System.Security.Cryptography.ECDsaCng]::new($loaded)
                if ($null -ne $OwnedHandles) {
                    $OwnedHandles.Add($ecdsaKey)
                    $OwnedHandles.Add($loaded)
                }
            }
            else {
                $ecdsaKey = $loaded
            }
        }
        else {
            if (-not $IsWindows) {
                throw 'CNG machine keys are supported on Windows only.'
            }
            $cngKey = [System.Security.Cryptography.CngKey]::Open($cngKeyName, $provider, $openOptions)
            if ($cngKey.Provider.Provider -cne 'Microsoft Software Key Storage Provider') {
                $cngKey.Dispose()
                throw "Unexpected opened CNG provider '$($cngKey.Provider.Provider)'."
            }
            $ecdsaKey = [System.Security.Cryptography.ECDsaCng]::new($cngKey)
            if ($null -ne $OwnedHandles) {
                $OwnedHandles.Add($ecdsaKey)
                $OwnedHandles.Add($cngKey)
            }
        }

        $pubCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($certPem)
        try {
            $bound = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::CopyWithPrivateKey($pubCert, $ecdsaKey)
            $exportFlags = [System.Security.Cryptography.CngExportPolicies]::AllowExport -bor [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
            $isPersistedOrNonExportableCng = (
                $ecdsaKey -is [System.Security.Cryptography.ECDsaCng] -and (
                    (-not $ecdsaKey.Key.IsEphemeral) -or
                    (($ecdsaKey.Key.ExportPolicy -band $exportFlags) -eq 0)
                )
            )
            if ($IsWindows -and -not $isPersistedOrNonExportableCng) {
                try {
                    $pfx = $bound.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12, '')
                    return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
                        $pfx,
                        '',
                        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
                    )
                }
                finally {
                    $bound.Dispose()
                }
            }
            return $bound
        }
        finally {
            $pubCert.Dispose()
        }
    }

    if ([string]::IsNullOrWhiteSpace($KeyPath)) {
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($certPem)
    }
    $safeKeyPath = Assert-CalibrationSafePath -TargetPath $KeyPath
    if (-not (Test-Path -LiteralPath $safeKeyPath -PathType Leaf)) {
        throw "Client key not found: $KeyPath"
    }
    $keyPem = if ($IsWindows) {
        [AvdBm.ClockReparseGuard]::ReadUtf8TextSafe($safeKeyPath)
    }
    else {
        Get-Content -LiteralPath $safeKeyPath -Raw -Encoding utf8
    }
    $ephemeral = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($certPem, $keyPem)
    try {
        $pfx = $ephemeral.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12, '')
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
            $pfx,
            '',
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
        )
    }
    finally {
        $ephemeral.Dispose()
    }
}

function New-CalibrationHttpClient {
    param(
        [string]$CaPath,
        [string]$CertPath,
        [string]$KeyPath,
        [string]$CngMetadataPath = '',
        [scriptblock]$KeyLoader = $null
    )
    $handler = [System.Net.Http.SocketsHttpHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseCookies = $false
    $handler.SslOptions.EnabledSslProtocols = (
        [System.Security.Authentication.SslProtocols]::Tls12 -bor
        [System.Security.Authentication.SslProtocols]::Tls13
    )

    foreach ($pathToCheck in @($CertPath, $KeyPath, $CngMetadataPath, $CaPath)) {
        if (-not [string]::IsNullOrWhiteSpace($pathToCheck)) {
            $null = Assert-CalibrationSafePath -TargetPath $pathToCheck
        }
    }

    $caCert = $null
    if (-not [string]::IsNullOrWhiteSpace($CaPath)) {
        $safeCaPath = Assert-CalibrationSafePath -TargetPath $CaPath
        if (-not (Test-Path -LiteralPath $safeCaPath -PathType Leaf)) {
            throw "CA certificate not found: $CaPath"
        }
        $caPem = if ($IsWindows) {
            [AvdBm.ClockReparseGuard]::ReadUtf8TextSafe($safeCaPath)
        }
        else {
            Get-Content -LiteralPath $safeCaPath -Raw -Encoding utf8
        }
        $caCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($caPem)
        $handler.SslOptions.RemoteCertificateValidationCallback = [AvdBm.ClockClientTls]::CreateServerValidationCallback($caCert)
    }

    $ownedHandles = [System.Collections.Generic.List[System.IDisposable]]::new()
    $clientCert = $null
    if (-not [string]::IsNullOrWhiteSpace($CertPath)) {
        $clientCert = Import-CalibrationClientCert -CertPath $CertPath -KeyPath $KeyPath -CngMetadataPath $CngMetadataPath -KeyLoader $KeyLoader -OwnedHandles $ownedHandles
        if ($null -eq $handler.SslOptions.ClientCertificates) {
            $handler.SslOptions.ClientCertificates = [System.Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
        }
        [void]$handler.SslOptions.ClientCertificates.Add($clientCert)
    }

    $httpClient = [System.Net.Http.HttpClient]::new($handler, $true)
    $httpClient.Timeout = [timespan]::FromSeconds(10)
    return [pscustomobject]@{
        Client       = $httpClient
        CaCert       = $caCert
        ClientCert   = $clientCert
        OwnedHandles = $ownedHandles
    }
}

function Invoke-CalibrationBurst {
    param(
        [Parameter(Mandatory)][string]$TargetRole,
        [Parameter(Mandatory)][string]$Phase,
        [Parameter(Mandatory)][string]$Endpoint,
        [Parameter(Mandatory)][int]$Count,
        [scriptblock]$Invoker,
        $HttpHolder
    )

    $samples = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $Count; $i++) {
        $t1Ns = Get-CalibrationMonotonicNs
        $raw = $null
        if ($null -ne $Invoker) {
            $raw = & $Invoker $TargetRole $Phase $i $Endpoint
        }
        else {
            $resp = $HttpHolder.Client.GetAsync($Endpoint).GetAwaiter().GetResult()
            if ([int]$resp.StatusCode -ne 200) {
                throw "Clock probe to '$Endpoint' returned HTTP $([int]$resp.StatusCode)."
            }
            $body = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            $raw = $body | ConvertFrom-Json -AsHashtable
        }
        $t4Ns = Get-CalibrationMonotonicNs

        if ($null -eq $raw) {
            throw "Clock probe returned null for $TargetRole ($Phase sample $i)."
        }

        $t1MsVal = Get-CalibrationField $raw 't1Ms'
        $t2MsVal = Get-CalibrationField $raw 't2Ms'
        $t3MsVal = Get-CalibrationField $raw 't3Ms'
        $t4MsVal = Get-CalibrationField $raw 't4Ms'

        if ($null -ne $t1MsVal -and $null -ne $t2MsVal -and $null -ne $t3MsVal -and $null -ne $t4MsVal) {
            $t1Ms = [double]$t1MsVal
            $t2Ms = [double]$t2MsVal
            $t3Ms = [double]$t3MsVal
            $t4Ms = [double]$t4MsVal
        }
        else {
            $hasExplicitClientTimes = ($null -ne (Get-CalibrationField $raw 'ClientSendNs')) -and ($null -ne (Get-CalibrationField $raw 'ClientRecvNs'))
            $cSendNs = if ($hasExplicitClientTimes) { [double](Get-CalibrationField $raw 'ClientSendNs') } else { [double]$t1Ns }
            $cRecvNs = if ($hasExplicitClientTimes) { [double](Get-CalibrationField $raw 'ClientRecvNs') } else { [double]$t4Ns }

            $sRecvVal = Get-CalibrationField $raw 'serverRecvNs'
            if ($null -eq $sRecvVal) { $sRecvVal = Get-CalibrationField $raw 'ServerRecvNs' }
            $sSendVal = Get-CalibrationField $raw 'serverSendNs'
            if ($null -eq $sSendVal) { $sSendVal = Get-CalibrationField $raw 'ServerSendNs' }
            if ($null -eq $sRecvVal -or $null -eq $sSendVal) {
                throw "Clock probe payload missing serverRecvNs/serverSendNs for $TargetRole ($Phase sample $i)."
            }

            $t1Ms = $cSendNs / 1000000.0
            $t2Ms = ([double]$sRecvVal) / 1000000.0
            $t3Ms = ([double]$sSendVal) / 1000000.0
            $t4Ms = $cRecvNs / 1000000.0
        }

        $rttMs = [Math]::Max(0.0, ($t4Ms - $t1Ms) - ($t3Ms - $t2Ms))
        $halfRttMs = $rttMs / 2.0
        $offsetMs = (($t2Ms - $t1Ms) + ($t3Ms - $t4Ms)) / 2.0

        $samples.Add([pscustomobject]@{
            SampleIndex         = $i
            RttMs               = $rttMs
            HalfRttMs           = $halfRttMs
            OffsetMs            = $offsetMs
            SutToSidecarHalfRtt = Get-CalibrationField $raw 'SutToSidecarHalfRttMs'
        })
    }

    $best = $samples | Sort-Object -Property RttMs | Select-Object -First 1
    return [pscustomobject]@{
        BestSample = $best
        AllSamples = @($samples.ToArray())
    }
}

$httpHolder = $null
if ($null -eq $ProbeInvoker) {
    $httpHolder = New-CalibrationHttpClient -CaPath $CaCertificatePath -CertPath $ClientCertificatePath -KeyPath $ClientKeyPath -CngMetadataPath $ClientCngMetadataPath -KeyLoader $CngKeyLoader
}

try {
    $preBurst = Invoke-CalibrationBurst -TargetRole 'sut' -Phase 'pre' -Endpoint $SutEndpoint -Count $SamplesPerBurst -Invoker $ProbeInvoker -HttpHolder $httpHolder

    $sidecarPre = $null
    if ($RequiresSidecar -and -not [string]::IsNullOrWhiteSpace($SidecarEndpoint)) {
        $sidecarPre = Invoke-CalibrationBurst -TargetRole 'sidecar' -Phase 'pre' -Endpoint $SidecarEndpoint -Count $SamplesPerBurst -Invoker $ProbeInvoker -HttpHolder $httpHolder
    }
    elseif ($RequiresSidecar -and $null -ne $ProbeInvoker) {
        $sidecarPre = Invoke-CalibrationBurst -TargetRole 'sidecar' -Phase 'pre' -Endpoint 'https://sidecar.local:8443/clock' -Count $SamplesPerBurst -Invoker $ProbeInvoker -HttpHolder $null
    }

    $runSw = [System.Diagnostics.Stopwatch]::StartNew()
    if ($null -ne $PreRunAction) {
        & $PreRunAction
    }
    $runSw.Stop()

    $postBurst = Invoke-CalibrationBurst -TargetRole 'sut' -Phase 'post' -Endpoint $SutEndpoint -Count $SamplesPerBurst -Invoker $ProbeInvoker -HttpHolder $httpHolder

    $sidecarPost = $null
    if ($RequiresSidecar -and -not [string]::IsNullOrWhiteSpace($SidecarEndpoint)) {
        $sidecarPost = Invoke-CalibrationBurst -TargetRole 'sidecar' -Phase 'post' -Endpoint $SidecarEndpoint -Count $SamplesPerBurst -Invoker $ProbeInvoker -HttpHolder $httpHolder
    }
    elseif ($RequiresSidecar -and $null -ne $ProbeInvoker) {
        $sidecarPost = Invoke-CalibrationBurst -TargetRole 'sidecar' -Phase 'post' -Endpoint 'https://sidecar.local:8443/clock' -Count $SamplesPerBurst -Invoker $ProbeInvoker -HttpHolder $null
    }

    $effectiveDurationMin = if ($RunDurationMinutes -gt 0.0) {
        $RunDurationMinutes
    }
    else {
        [Math]::Max(0.01, $runSw.Elapsed.TotalMinutes)
    }

    $preOffset = [Math]::Round([double]$preBurst.BestSample.OffsetMs, 4)
    $postOffset = [Math]::Round([double]$postBurst.BestSample.OffsetMs, 4)
    $halfRttUncertainty = [Math]::Round([Math]::Max([double]$preBurst.BestSample.HalfRttMs, [double]$postBurst.BestSample.HalfRttMs), 4)
    $driftRate = [Math]::Round([Math]::Abs($postOffset - $preOffset) / [Math]::Max(0.01, $effectiveDurationMin), 4)

    $clockDriftValid = ($driftRate -le $MaxDriftRateMsPerMin)
    $wireAttributionValid = ($clockDriftValid -and $halfRttUncertainty -le 15.0)

    $sidecarCrossCheck = $null
    if ($RequiresSidecar -and $null -ne $sidecarPre -and $null -ne $sidecarPost) {
        $drvToScHalf = [Math]::Round([Math]::Max([double]$sidecarPre.BestSample.HalfRttMs, [double]$sidecarPost.BestSample.HalfRttMs), 4)
        $sutToScVal = if ($SutToSidecarHalfRttMs -ge 0.0) {
            $SutToSidecarHalfRttMs
        }
        elseif ($null -ne $sidecarPost.BestSample.SutToSidecarHalfRtt) {
            [double]$sidecarPost.BestSample.SutToSidecarHalfRtt
        }
        else {
            $drvToScHalf
        }
        $sutToScHalf = [Math]::Round($sutToScVal, 4)
        $combinedBound = [Math]::Round($drvToScHalf + $sutToScHalf, 4)
        $sidecarDriftRate = [Math]::Round([Math]::Abs($sidecarPost.BestSample.OffsetMs - $sidecarPre.BestSample.OffsetMs) / [Math]::Max(0.01, $effectiveDurationMin), 4)
        $consistent = ($combinedBound -le 15.0 -and $sidecarDriftRate -le $MaxDriftRateMsPerMin)

        $sidecarCrossCheck = [pscustomobject]@{
            PreCalibrationOffsetMs   = [Math]::Round([double]$sidecarPre.BestSample.OffsetMs, 4)
            PostCalibrationOffsetMs  = [Math]::Round([double]$sidecarPost.BestSample.OffsetMs, 4)
            DriverToSidecarHalfRttMs = $drvToScHalf
            SutToSidecarHalfRttMs    = $sutToScHalf
            CombinedHalfRttBoundMs   = $combinedBound
            SidecarDriftRateMsPerMin = $sidecarDriftRate
            CrossCheckConsistent     = $consistent
        }
    }

    return [pscustomobject]@{
        Schema                  = 'avdbm-clock-calibration/v1'
        PrimaryTarget           = 'sut'
        SidecarCrossCheckUsed   = [bool]$RequiresSidecar
        PreCalibrationOffsetMs  = $preOffset
        PostCalibrationOffsetMs = $postOffset
        RunDurationMinutes      = [Math]::Round($effectiveDurationMin, 4)
        DriftRateMsPerMin       = $driftRate
        HalfRttUncertaintyMs    = $halfRttUncertainty
        ClockDriftValid         = $clockDriftValid
        WireAttributionValid    = $wireAttributionValid
        SidecarCrossCheck       = $sidecarCrossCheck
    }
}
finally {
    if ($null -ne $httpHolder) {
        if ($null -ne $httpHolder.Client) { $httpHolder.Client.Dispose() }
        if ($null -ne $httpHolder.ClientCert) { $httpHolder.ClientCert.Dispose() }
        if ($null -ne $httpHolder.OwnedHandles) {
            foreach ($h in $httpHolder.OwnedHandles) {
                try { $h.Dispose() } catch {}
            }
        }
        if ($null -ne $httpHolder.CaCert) { $httpHolder.CaCert.Dispose() }
    }
}
