#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Starts the SUT-hosted primary mTLS clock-calibration responder using monotonic timestamps.

.DESCRIPTION
Runs an mTLS TCP/TLS listener on the SUT (or loopback during $0 offline tests) so clock
drift rate and half-RTT uncertainty remain measurable even when requiresSidecar is false.
Validates client certificates using X509Chain with CustomRootTrust and RevocationMode=NoCheck
so offline tests and defaultOutboundAccess=false VNets never touch OS root stores or CRL/OCSP
endpoints. Enforces id-kp-clientAuth, role-distinct EKU (1.3.6.1.4.1.61111.1.*), and SAN
matching AllowedClientRoles (driver only by default; sidecar is never permitted as a client).

.PARAMETER ListenAddress
IP address to bind the mTLS listener on. Defaults to 127.0.0.1.

.PARAMETER Port
TCP port to bind the mTLS listener on (0 selects an ephemeral loopback port). Defaults to 8444.

.PARAMETER CaCertificatePath
Path to the batch root CA certificate PEM file used for CustomRootTrust verification.

.PARAMETER ServerCertificatePath
Path to the SUT server certificate PEM (or PFX) file.

.PARAMETER ServerKeyPath
Path to the SUT server private key PEM file when ServerCertificatePath is a PEM certificate.

.PARAMETER CaCertificate
Optional pre-loaded X509Certificate2 root CA certificate for in-memory loopback verification.

.PARAMETER ServerCertificate
Optional pre-loaded X509Certificate2 server certificate (with private key) for in-memory loopback use.

.PARAMETER TestClientCertificate
Optional pre-loaded X509Certificate2 client certificate to execute a single loopback mTLS probe.

.PARAMETER AllowedClientRoles
Client roles permitted to query /clock and /healthz. Defaults to @('driver').

.PARAMETER MaxRequests
Optional maximum number of accepted requests before stopping (0 runs until cancelled or timed out).

.PARAMETER Once
Convenience switch equivalent to -MaxRequests 1.

.PARAMETER TimeoutSeconds
Optional listener idle/run timeout in seconds (0 disables timeout).

.PARAMETER ReadyCallback
Optional scriptblock invoked with endpoint metadata once the listener socket is bound.

.PARAMETER EvaluateRequestHandler
Optional scriptblock for $0 in-process verification without binding a TCP socket.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$ListenAddress = '127.0.0.1',

    [Parameter()]
    [ValidateRange(0, 65535)]
    [int]$Port = 8444,

    [Parameter()]
    [string]$CaCertificatePath = '',

    [Parameter()]
    [string]$ServerCertificatePath = '',

    [Parameter()]
    [string]$ServerKeyPath = '',

    [Parameter()]
    [System.Security.Cryptography.X509Certificates.X509Certificate2]$CaCertificate,

    [Parameter()]
    [System.Security.Cryptography.X509Certificates.X509Certificate2]$ServerCertificate,

    [Parameter()]
    [System.Security.Cryptography.X509Certificates.X509Certificate2]$TestClientCertificate,

    [Parameter()]
    [string[]]$AllowedClientRoles = @('driver'),

    [Parameter()]
    [ValidateRange(0, 1000000)]
    [int]$MaxRequests = 0,

    [Parameter()]
    [switch]$Once,

    [Parameter()]
    [ValidateRange(0, 86400)]
    [int]$TimeoutSeconds = 0,

    [Parameter()]
    [scriptblock]$ReadyCallback,

    [Parameter()]
    [scriptblock]$EvaluateRequestHandler
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not ('AvdBm.SutClockTlsHelper' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

namespace AvdBm {
    public sealed class SutLoopbackResult {
        public int StatusCode { get; set; }
        public string Body { get; set; }
    }

    public static class SutClockTlsHelper {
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

        public static RemoteCertificateValidationCallback CreateServerClientCertCallback(X509Certificate2 customRootCa) {
            return delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
                return ValidateWithCustomRoot(cert, customRootCa);
            };
        }

        public static Task<SutLoopbackResult> InvokeLoopbackGetAsync(
            int port,
            X509Certificate2 customRootCa,
            X509Certificate2 clientCert,
            string path) {
            return Task.Run(delegate() {
                using (var tcp = new TcpClient()) {
                    tcp.ReceiveTimeout = 5000;
                    tcp.SendTimeout = 5000;
                    tcp.Connect(IPAddress.Loopback, port);
                    using (var net = tcp.GetStream())
                    using (var ssl = new SslStream(
                        net,
                        false,
                        delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
                            return ValidateWithCustomRoot(cert, customRootCa);
                        },
                        delegate(object sender, string targetHost, X509CertificateCollection localCerts, X509Certificate remoteCert, string[] issuers) {
                            return clientCert;
                        })) {
                        var certs = new X509Certificate2Collection();
                        if (clientCert != null) {
                            certs.Add(clientCert);
                        }
                        ssl.AuthenticateAsClient(
                            "localhost",
                            certs,
                            SslProtocols.Tls12 | SslProtocols.Tls13,
                            false);
                        byte[] reqBytes = Encoding.ASCII.GetBytes("GET " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                        ssl.Write(reqBytes, 0, reqBytes.Length);
                        ssl.Flush();
                        using (var sr = new StreamReader(ssl, Encoding.UTF8)) {
                            string raw = sr.ReadToEnd();
                            int splitIdx = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                            string head = splitIdx >= 0 ? raw.Substring(0, splitIdx) : raw;
                            string body = splitIdx >= 0 ? raw.Substring(splitIdx + 4) : string.Empty;
                            string firstLine = head.Split(new[] { "\r\n" }, StringSplitOptions.None)[0];
                            int code = 0;
                            string[] parts = firstLine.Split(' ');
                            if (parts.Length >= 2) {
                                int.TryParse(parts[1], out code);
                            }
                            return new SutLoopbackResult { StatusCode = code, Body = body };
                        }
                    }
                }
            });
        }
    }
}
'@
}

function Get-SutMonotonicNs {
    $ticks = [System.Diagnostics.Stopwatch]::GetTimestamp()
    return [long][Math]::Round(($ticks * 1000000000.0) / [double][System.Diagnostics.Stopwatch]::Frequency)
}

function ConvertTo-SutExportableX509 {
    param([Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    if (-not $Cert.HasPrivateKey) {
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Cert.RawData)
    }
    $pfxBytes = $Cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12, '')
    return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
        $pfxBytes,
        '',
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
    )
}

function Import-SutX509WithKey {
    param(
        [Parameter(Mandatory)][string]$CertPath,
        [string]$KeyPath
    )
    if (-not (Test-Path -LiteralPath $CertPath -PathType Leaf)) {
        throw "Certificate file not found: $CertPath"
    }
    if ($CertPath.EndsWith('.pfx', [System.StringComparison]::OrdinalIgnoreCase)) {
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
            $CertPath,
            '',
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
        )
    }
    $certPem = Get-Content -LiteralPath $CertPath -Raw -Encoding utf8
    if ([string]::IsNullOrWhiteSpace($KeyPath)) {
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($certPem)
    }
    if (-not (Test-Path -LiteralPath $KeyPath -PathType Leaf)) {
        throw "Private key file not found: $KeyPath"
    }
    $keyPem = Get-Content -LiteralPath $KeyPath -Raw -Encoding utf8
    $ephemeral = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($certPem, $keyPem)
    try {
        return ConvertTo-SutExportableX509 -Cert $ephemeral
    }
    finally {
        $ephemeral.Dispose()
    }
}

function Get-SutClientCertificateIdentity {
    param(
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCert,
        [Parameter(Mandatory)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$CaCert,
        [Parameter(Mandatory)]
        [string[]]$PermittedRoles
    )

    $chainOk = [AvdBm.SutClockTlsHelper]::ValidateWithCustomRoot($ClientCert, $CaCert)
    if (-not $chainOk) {
        return [pscustomobject]@{
            Authorized = $false
            Role       = $null
            Reason     = 'Client certificate failed CustomRootTrust chain verification.'
        }
    }

    $roleOidMap = @{
        '1.3.6.1.4.1.61111.1.1' = 'driver'
        '1.3.6.1.4.1.61111.1.2' = 'sut'
        '1.3.6.1.4.1.61111.1.3' = 'sidecar'
    }

    $ekuOids = [System.Collections.Generic.List[string]]::new()
    $dnsSans = [System.Collections.Generic.List[string]]::new()
    $uriSans = [System.Collections.Generic.List[string]]::new()

    foreach ($ext in $ClientCert.Extensions) {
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
                    $bytes = $seq.ReadOctetString($tag)
                    $dnsSans.Add([System.Text.Encoding]::ASCII.GetString($bytes))
                }
                elseif ($tag.TagClass -eq [System.Formats.Asn1.TagClass]::ContextSpecific -and $tag.TagValue -eq 6) {
                    $bytes = $seq.ReadOctetString($tag)
                    $uriSans.Add([System.Text.Encoding]::ASCII.GetString($bytes))
                }
                else {
                    [void]$seq.ReadEncodedValue()
                }
            }
        }
    }

    if ($ekuOids -notcontains '1.3.6.1.5.5.7.3.2') {
        return [pscustomobject]@{
            Authorized = $false
            Role       = $null
            Reason     = 'Client certificate lacks id-kp-clientAuth (1.3.6.1.5.5.7.3.2).'
        }
    }

    $matchedRoles = @($ekuOids | Where-Object { $roleOidMap.ContainsKey($_) } | ForEach-Object { $roleOidMap[$_] })
    if ($matchedRoles.Count -ne 1) {
        return [pscustomobject]@{
            Authorized = $false
            Role       = $null
            Reason     = 'Client certificate must declare exactly one role EKU OID.'
        }
    }

    $role = $matchedRoles[0]
    if ($role -eq 'sidecar' -or ($PermittedRoles -notcontains $role)) {
        return [pscustomobject]@{
            Authorized = $false
            Role       = $role
            Reason     = "Client role '$role' is not permitted."
        }
    }

    $dnsPattern = "^$([regex]::Escape($role))\.([a-z0-9][a-z0-9._-]{2,63})\.avdbm\.local$"
    $uriPattern = "^urn:avdbm:role:$([regex]::Escape($role)):([a-z0-9][a-z0-9._-]{2,63})$"
    $dnsBatches = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($dName in $dnsSans) {
        if ($dName -match $dnsPattern) {
            [void]$dnsBatches.Add($Matches[1].ToLowerInvariant())
        }
    }
    $uriBatches = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($uName in $uriSans) {
        if ($uName -match $uriPattern) {
            [void]$uriBatches.Add($Matches[1].ToLowerInvariant())
        }
    }
    $matchedBatch = $false
    foreach ($b in $dnsBatches) {
        if ($uriBatches.Contains($b)) {
            $matchedBatch = $true
            break
        }
    }
    if (-not $matchedBatch) {
        return [pscustomobject]@{
            Authorized = $false
            Role       = $role
            Reason     = "Client certificate SANs do not match role '$role' batchId contract."
        }
    }

    foreach ($other in @('driver', 'sut', 'sidecar')) {
        if ($other -eq $role) { continue }
        if (@($dnsSans | Where-Object { $_.ToLowerInvariant().StartsWith("$other.") }).Count -gt 0 -or
            @($uriSans | Where-Object { $_.ToLowerInvariant().StartsWith("urn:avdbm:role:${other}:") }).Count -gt 0) {
            return [pscustomobject]@{
                Authorized = $false
                Role       = $role
                Reason     = "Conflicting SAN detected for role '$other'."
            }
        }
    }

    return [pscustomobject]@{
        Authorized = $true
        Role       = $role
        Reason     = 'ok'
    }
}

function Write-SutHttpJsonResponse {
    param(
        [Parameter(Mandatory)][System.IO.Stream]$Stream,
        [Parameter(Mandatory)][int]$StatusCode,
        [Parameter(Mandatory)][string]$ReasonPhrase,
        [Parameter(Mandatory)]$Payload,
        [bool]$CloseConnection = $false
    )
    $json = $Payload | ConvertTo-Json -Compress -Depth 6
    $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    $connHdr = if ($CloseConnection) { 'close' } else { 'keep-alive' }
    $headerText = "HTTP/1.1 $StatusCode $ReasonPhrase`r`nContent-Type: application/json; charset=utf-8`r`nContent-Length: $($bodyBytes.Length)`r`nCache-Control: no-store`r`nConnection: $connHdr`r`n`r`n"
    $headerBytes = [System.Text.Encoding]::ASCII.GetBytes($headerText)
    $Stream.Write($headerBytes, 0, $headerBytes.Length)
    $Stream.Write($bodyBytes, 0, $bodyBytes.Length)
    $Stream.Flush()
}

$caCert = $null
if ($null -ne $CaCertificate) {
    $caCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($CaCertificate.RawData)
}
elseif (-not [string]::IsNullOrWhiteSpace($CaCertificatePath)) {
    if (-not (Test-Path -LiteralPath $CaCertificatePath -PathType Leaf)) {
        throw "CA certificate not found: $CaCertificatePath"
    }
    $caPem = Get-Content -LiteralPath $CaCertificatePath -Raw -Encoding utf8
    $caCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($caPem)
}
else {
    throw 'CaCertificate or CaCertificatePath is required.'
}

$serverCert = $null
if ($null -ne $ServerCertificate) {
    $serverCert = ConvertTo-SutExportableX509 -Cert $ServerCertificate
}
elseif (-not [string]::IsNullOrWhiteSpace($ServerCertificatePath)) {
    $serverCert = Import-SutX509WithKey -CertPath $ServerCertificatePath -KeyPath $ServerKeyPath
}
else {
    $caCert.Dispose()
    throw 'ServerCertificate or ServerCertificatePath is required.'
}

if ($Once) {
    $MaxRequests = 1
}

if ($null -ne $EvaluateRequestHandler) {
    try {
        $evalResult = & $EvaluateRequestHandler $caCert $serverCert $AllowedClientRoles
        return $evalResult
    }
    finally {
        $serverCert.Dispose()
        $caCert.Dispose()
    }
}

$bindIp = [System.Net.IPAddress]::Parse($ListenAddress)
$effectivePort = if ($null -ne $TestClientCertificate -and $Port -eq 8444) { 0 } else { $Port }
$effectiveTimeout = if ($null -ne $TestClientCertificate -and $TimeoutSeconds -eq 0) { 15 } else { $TimeoutSeconds }

$listener = [System.Net.Sockets.TcpListener]::new($bindIp, $effectivePort)
$listener.Start()
$boundPort = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
$endpointUrl = "https://${ListenAddress}:${boundPort}/clock"

$clientTask = $null
$exportableTestClient = $null
if ($null -ne $TestClientCertificate) {
    $exportableTestClient = ConvertTo-SutExportableX509 -Cert $TestClientCertificate
    $clientTask = [AvdBm.SutClockTlsHelper]::InvokeLoopbackGetAsync($boundPort, $caCert, $exportableTestClient, '/clock')
}

if ($null -ne $ReadyCallback) {
    & $ReadyCallback ([pscustomobject]@{
        ListenAddress = $ListenAddress
        Port          = $boundPort
        Endpoint      = $endpointUrl
    })
}

$seq = 0
$handled = 0
$deadlineSw = [System.Diagnostics.Stopwatch]::StartNew()
$serverCertCb = [AvdBm.SutClockTlsHelper]::CreateServerClientCertCallback($caCert)
$acceptTask = $null

try {
    while ($true) {
        if ($MaxRequests -gt 0 -and $handled -ge $MaxRequests) {
            break
        }
        if ($effectiveTimeout -gt 0 -and $deadlineSw.Elapsed.TotalSeconds -ge $effectiveTimeout) {
            break
        }
        if ($null -eq $acceptTask) {
            $acceptTask = $listener.AcceptTcpClientAsync()
        }
        if (-not $acceptTask.Wait(50)) {
            continue
        }

        $client = $acceptTask.GetAwaiter().GetResult()
        $acceptTask = $null
        try {
            $client.ReceiveTimeout = 5000
            $client.SendTimeout = 5000
            $netStream = $client.GetStream()

            $sslStream = [System.Net.Security.SslStream]::new($netStream, $false, $serverCertCb)
            try {
                $sslStream.AuthenticateAsServer(
                    $serverCert,
                    $true,
                    ([System.Security.Authentication.SslProtocols]::Tls12 -bor [System.Security.Authentication.SslProtocols]::Tls13),
                    $false
                )

                $remoteCert = $sslStream.RemoteCertificate
                if ($null -eq $remoteCert) {
                    $handled++
                    Write-SutHttpJsonResponse -Stream $sslStream -StatusCode 403 -ReasonPhrase 'Forbidden' -Payload @{ error = 'Missing client certificate.' } -CloseConnection $true
                    continue
                }

                $remoteCert2 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($remoteCert)
                try {
                    $auth = Get-SutClientCertificateIdentity -ClientCert $remoteCert2 -CaCert $caCert -PermittedRoles $AllowedClientRoles
                }
                finally {
                    $remoteCert2.Dispose()
                }

                $reader = [System.IO.StreamReader]::new($sslStream, [System.Text.Encoding]::ASCII, $false, 4096, $true)
                while ($true) {
                    if ($MaxRequests -gt 0 -and $handled -ge $MaxRequests) {
                        break
                    }
                    $requestLine = $reader.ReadLine()
                    $recvNs = Get-SutMonotonicNs
                    if ([string]::IsNullOrWhiteSpace($requestLine)) {
                        break
                    }
                    $clientRequestedClose = $false
                    for ($hdrCount = 0; $hdrCount -lt 64; $hdrCount++) {
                        $hdr = $reader.ReadLine()
                        if ([string]::IsNullOrEmpty($hdr)) { break }
                        if ($hdr -match '^Connection:\s*close\s*$') {
                            $clientRequestedClose = $true
                        }
                    }

                    $handled++
                    $shouldClose = $clientRequestedClose -or ($MaxRequests -gt 0 -and $handled -ge $MaxRequests)

                    if (-not $auth.Authorized) {
                        Write-SutHttpJsonResponse -Stream $sslStream -StatusCode 403 -ReasonPhrase 'Forbidden' -Payload @{ error = $auth.Reason } -CloseConnection $true
                        break
                    }

                    $parts = $requestLine -split ' '
                    $method = if ($parts.Length -ge 1) { $parts[0] } else { '' }
                    $rawTarget = if ($parts.Length -ge 2) { ($parts[1] -split '\?')[0] } else { '' }

                    if ($method -cne 'GET') {
                        Write-SutHttpJsonResponse -Stream $sslStream -StatusCode 405 -ReasonPhrase 'Method Not Allowed' -Payload @{ error = 'Only GET is supported.' } -CloseConnection $true
                        break
                    }

                    if ($rawTarget -ceq '/healthz') {
                        Write-SutHttpJsonResponse -Stream $sslStream -StatusCode 200 -ReasonPhrase 'OK' -Payload ([ordered]@{
                            status       = 'ok'
                            serverRole   = 'sut'
                            clientRole   = $auth.Role
                            mtlsVerified = $true
                        }) -CloseConnection $shouldClose
                    }
                    elseif ($rawTarget -ceq '/clock') {
                        $seq++
                        $sendNs = Get-SutMonotonicNs
                        $payload = [ordered]@{
                            schema       = 'avdbm-clock-sample/v1'
                            serverRole   = 'sut'
                            clientRole   = $auth.Role
                            seq          = $seq
                            monotonicNs  = $sendNs
                            monotonicMs  = [Math]::Round($sendNs / 1000000.0, 6)
                            serverRecvNs = $recvNs
                            serverSendNs = $sendNs
                        }
                        Write-SutHttpJsonResponse -Stream $sslStream -StatusCode 200 -ReasonPhrase 'OK' -Payload $payload -CloseConnection $shouldClose
                    }
                    else {
                        Write-SutHttpJsonResponse -Stream $sslStream -StatusCode 404 -ReasonPhrase 'Not Found' -Payload @{ error = 'Not found.' } -CloseConnection $shouldClose
                    }

                    if ($shouldClose) {
                        break
                    }
                }
            }
            finally {
                $sslStream.Dispose()
            }
        }
        catch {
            Write-Verbose ("Clock responder rejected client connection: " + $_.Exception.Message)
        }
        finally {
            $client.Dispose()
        }
    }

    if ($null -ne $clientTask) {
        $loopRes = $clientTask.GetAwaiter().GetResult()
        $parsedPayload = if (-not [string]::IsNullOrWhiteSpace($loopRes.Body)) {
            $loopRes.Body | ConvertFrom-Json
        }
        else {
            $null
        }
        return [pscustomobject]@{
            StatusCode = [int]$loopRes.StatusCode
            Payload    = $parsedPayload
        }
    }
}
finally {
    $listener.Stop()
    if ($null -ne $exportableTestClient) { $exportableTestClient.Dispose() }
    $serverCert.Dispose()
    $caCert.Dispose()
}
