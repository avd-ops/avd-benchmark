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
Evaluates ClockDriftValid (<= 0.5 ms/min) and WireAttributionValid (<= 15.0 ms half-RTT).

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

.PARAMETER CaCertificatePath
Optional path to the batch root CA certificate PEM file for live CustomRootTrust mTLS verification.

.PARAMETER ClientCertificatePath
Optional path to the driver client certificate PEM (or PFX) file for live mTLS requests.

.PARAMETER ClientKeyPath
Optional path to the driver client private key PEM file when ClientCertificatePath is a PEM file.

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
    [string]$CaCertificatePath = '',

    [Parameter()]
    [string]$ClientCertificatePath = '',

    [Parameter()]
    [string]$ClientKeyPath = '',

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
        [string]$KeyPath
    )
    if (-not (Test-Path -LiteralPath $CertPath -PathType Leaf)) {
        throw "Client certificate not found: $CertPath"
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
        throw "Client key not found: $KeyPath"
    }
    $keyPem = Get-Content -LiteralPath $KeyPath -Raw -Encoding utf8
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
        [string]$KeyPath
    )
    $handler = [System.Net.Http.SocketsHttpHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseCookies = $false
    $handler.SslOptions.EnabledSslProtocols = (
        [System.Security.Authentication.SslProtocols]::Tls12 -bor
        [System.Security.Authentication.SslProtocols]::Tls13
    )

    $caCert = $null
    if (-not [string]::IsNullOrWhiteSpace($CaPath)) {
        if (-not (Test-Path -LiteralPath $CaPath -PathType Leaf)) {
            throw "CA certificate not found: $CaPath"
        }
        $caPem = Get-Content -LiteralPath $CaPath -Raw -Encoding utf8
        $caCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($caPem)
        $handler.SslOptions.RemoteCertificateValidationCallback = [AvdBm.ClockClientTls]::CreateServerValidationCallback($caCert)
    }

    $clientCert = $null
    if (-not [string]::IsNullOrWhiteSpace($CertPath)) {
        $clientCert = Import-CalibrationClientCert -CertPath $CertPath -KeyPath $KeyPath
        if ($null -eq $handler.SslOptions.ClientCertificates) {
            $handler.SslOptions.ClientCertificates = [System.Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
        }
        [void]$handler.SslOptions.ClientCertificates.Add($clientCert)
    }

    $httpClient = [System.Net.Http.HttpClient]::new($handler, $true)
    $httpClient.Timeout = [timespan]::FromSeconds(10)
    return [pscustomobject]@{
        Client     = $httpClient
        CaCert     = $caCert
        ClientCert = $clientCert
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
    $httpHolder = New-CalibrationHttpClient -CaPath $CaCertificatePath -CertPath $ClientCertificatePath -KeyPath $ClientKeyPath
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

    $clockDriftValid = ($driftRate -le 0.5)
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
        $consistent = ($combinedBound -le 15.0 -and $sidecarDriftRate -le 0.5)

        $sidecarCrossCheck = [pscustomobject]@{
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
        if ($null -ne $httpHolder.CaCert) { $httpHolder.CaCert.Dispose() }
    }
}
