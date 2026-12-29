#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:SelfTestPath = $PSCommandPath
    $script:SaveWebDriverScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Save-AvdEdgeWebDriver.ps1'
    $script:IsolationScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Set-AvdUserTwinPhase2bIsolation.ps1'
    $script:GuestInstallScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Install-AvdBenchmarkGuest.ps1'
    $script:OfflineBundleScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'New-AvdBenchmarkOfflineBundle.ps1'

    Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.Numerics -ErrorAction SilentlyContinue

    function script:New-DerLengthBytes {
        param([Parameter(Mandatory)][int]$Length)
        if ($Length -lt 128) {
            return ,([byte[]]@([byte]$Length))
        }
        if ($Length -le 255) {
            return ,([byte[]]@(0x81, [byte]$Length))
        }
        return ,([byte[]]@(0x82, [byte](($Length -shr 8) -band 0xFF), [byte]($Length -band 0xFF)))
    }

    function script:Wrap-DerTlv {
        param(
            [Parameter(Mandatory)][byte]$Tag,
            [Parameter(Mandatory)][byte[]]$Content
        )
        [byte[]]$lenBytes = New-DerLengthBytes -Length $Content.Length
        $out = [byte[]]::new(1 + $lenBytes.Length + $Content.Length)
        $out[0] = $Tag
        [System.Buffer]::BlockCopy($lenBytes, 0, $out, 1, $lenBytes.Length)
        if ($Content.Length -gt 0) {
            [System.Buffer]::BlockCopy($Content, 0, $out, 1 + $lenBytes.Length, $Content.Length)
        }
        return ,([byte[]]$out)
    }

    function script:New-NameConstraintsDer {
        param(
            [string[]]$PermittedDns = @('internal.example.com', '.internal.example.com'),
            [string[]]$ExcludedDns = @(),
            [string[]]$PermittedIpCidrs = @()
        )
        $outerParts = [System.Collections.Generic.List[byte]]::new()

        if ($PermittedDns.Count -gt 0 -or $PermittedIpCidrs.Count -gt 0) {
            $permBody = [System.Collections.Generic.List[byte]]::new()
            foreach ($dns in $PermittedDns) {
                $dnsBytes = [System.Text.Encoding]::ASCII.GetBytes($dns)
                [byte[]]$gn = Wrap-DerTlv -Tag 0x82 -Content $dnsBytes
                [byte[]]$gs = Wrap-DerTlv -Tag 0x30 -Content $gn
                $permBody.AddRange($gs)
            }
            foreach ($ip in $PermittedIpCidrs) {
                $ipBytes = [byte[]]@(10, 0, 0, 0, 255, 0, 0, 0)
                [byte[]]$gn = Wrap-DerTlv -Tag 0x87 -Content $ipBytes
                [byte[]]$gs = Wrap-DerTlv -Tag 0x30 -Content $gn
                $permBody.AddRange($gs)
            }
            [byte[]]$permWrap = Wrap-DerTlv -Tag 0xA0 -Content ($permBody.ToArray())
            $outerParts.AddRange($permWrap)
        }

        if ($ExcludedDns.Count -gt 0) {
            $exclBody = [System.Collections.Generic.List[byte]]::new()
            foreach ($dns in $ExcludedDns) {
                $dnsBytes = [System.Text.Encoding]::ASCII.GetBytes($dns)
                [byte[]]$gn = Wrap-DerTlv -Tag 0x82 -Content $dnsBytes
                [byte[]]$gs = Wrap-DerTlv -Tag 0x30 -Content $gn
                $exclBody.AddRange($gs)
            }
            [byte[]]$exclWrap = Wrap-DerTlv -Tag 0xA1 -Content ($exclBody.ToArray())
            $outerParts.AddRange($exclWrap)
        }

        return ,(Wrap-DerTlv -Tag 0x30 -Content ($outerParts.ToArray()))
    }

    function script:New-TestPhase2bRootCaFile {
        param(
            [Parameter(Mandatory)][string]$OutputPath,
            [string]$SubjectCn = 'AvdBenchmark-Batch-b2b-test-CA',
            [string]$IssuerCn = '',
            [double]$ValidityHours = 12.0,
            [double]$NotBeforeOffsetHours = -0.1,
            [bool]$IsCa = $true,
            [bool]$HasPathLen = $true,
            [int]$PathLen = 0,
            [bool]$IncludeNameConstraints = $true,
            [bool]$NameConstraintsCritical = $true,
            [string[]]$PermittedDns = @('internal.example.com', '.internal.example.com'),
            [string[]]$ExcludedDns = @(),
            [string[]]$PermittedIpCidrs = @(),
            [switch]$AppendSecondCert,
            [switch]$IncludePrivateKey
        )

        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        try {
            $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                "CN=$SubjectCn",
                $rsa,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
            )
            $req.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($IsCa, $HasPathLen, $PathLen, $true)
            )
            $req.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                    [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign -bor
                    [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CrlSign,
                    $true
                )
            )
            if ($IncludeNameConstraints) {
                $ncDer = New-NameConstraintsDer -PermittedDns $PermittedDns -ExcludedDns $ExcludedDns -PermittedIpCidrs $PermittedIpCidrs
                $req.CertificateExtensions.Add(
                    [System.Security.Cryptography.X509Certificates.X509Extension]::new('2.5.29.30', $ncDer, $NameConstraintsCritical)
                )
            }

            $now = [DateTimeOffset]::UtcNow
            $nb = $now.AddHours($NotBeforeOffsetHours)
            $na = $nb.AddHours($ValidityHours)

            if ([string]::IsNullOrWhiteSpace($IssuerCn) -or $IssuerCn -eq $SubjectCn) {
                $cert = $req.CreateSelfSigned($nb, $na)
            } else {
                $issRsa = [System.Security.Cryptography.RSA]::Create(2048)
                $issReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                    "CN=$IssuerCn",
                    $issRsa,
                    [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
                )
                $issReq.CertificateExtensions.Add(
                    [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true)
                )
                $issCert = $issReq.CreateSelfSigned($nb.AddMinutes(-5), $na.AddHours(1))
                $serial = [byte[]]::new(8)
                [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
                $cert = $req.Create($issCert, $nb, $na, $serial)
                $issCert.Dispose()
                $issRsa.Dispose()
            }

            $pem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $cert.RawData))
            if ($AppendSecondCert) {
                $pem = $pem + "`n" + $pem
            }
            if ($IncludePrivateKey) {
                $keyPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('PRIVATE KEY', $rsa.ExportPkcs8PrivateKey()))
                $pem = $pem + "`n" + $keyPem
            }
            $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
            [System.IO.File]::WriteAllText($OutputPath, $pem, $utf8NoBom)
            $tp = $cert.Thumbprint.ToUpperInvariant()
            $cert.Dispose()
            return $tp
        } finally {
            $rsa.Dispose()
        }
    }

    function script:New-TestPeExe {
        param(
            [Parameter(Mandatory)][string]$OutputExePath,
            [Parameter(Mandatory)][string]$ProductVersion,
            [Parameter(Mandatory)][string]$FileVersion
        )
        $cscPath = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
        if (-not (Test-Path -LiteralPath $cscPath -PathType Leaf)) {
            throw "csc.exe not found at $cscPath"
        }
        $csPath = [System.IO.Path]::ChangeExtension($OutputExePath, '.cs')
        $src = @"
using System.Reflection;
[assembly: AssemblyVersion("$FileVersion")]
[assembly: AssemblyFileVersion("$FileVersion")]
[assembly: AssemblyInformationalVersion("$ProductVersion")]
class DummyDriver {
    static int Main(string[] args) { return 0; }
}
"@
        [System.IO.File]::WriteAllText($csPath, $src, [System.Text.UTF8Encoding]::new($false))
        $null = & $cscPath /nologo /target:exe /out:$OutputExePath $csPath
        if ($LASTEXITCODE -ne 0) {
            throw "csc.exe failed compiling test PE ($LASTEXITCODE)"
        }
    }

    function script:New-ZipFromEntries {
        param(
            [Parameter(Mandatory)][string]$ZipPath,
            [Parameter(Mandatory)][hashtable[]]$Entries
        )
        if (Test-Path -LiteralPath $ZipPath) {
            Remove-Item -LiteralPath $ZipPath -Force
        }
        $fs = [System.IO.File]::Open($ZipPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $za = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create, $false)
            try {
                foreach ($e in $Entries) {
                    $ze = $za.CreateEntry($e.Name, [System.IO.Compression.CompressionLevel]::Optimal)
                    if ($e.ContainsKey('ExternalAttributes')) {
                        $ze.ExternalAttributes = [int]$e.ExternalAttributes
                    }
                    $es = $ze.Open()
                    try {
                        $bytes = [byte[]]$e.Bytes
                        if ($bytes.Length -gt 0) {
                            $es.Write($bytes, 0, $bytes.Length)
                        }
                    } finally {
                        $es.Dispose()
                    }
                }
            } finally {
                $za.Dispose()
            }
        } finally {
            $fs.Dispose()
        }
    }

    if (-not ('AvdTrack2Test.MockHttpHandler' -as [type])) {
        Add-Type -ReferencedAssemblies 'System.Net.Http' -TypeDefinition @'
using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace AvdTrack2Test {
    public sealed class MockHttpHandler : HttpMessageHandler {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;
        public MockHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) {
            _responder = responder;
        }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            return Task.FromResult(_responder(request));
        }
    }
}
'@
    }
}

Describe '1. Save-AvdEdgeWebDriver.ps1' {
    It 'Enforces MetadataEndpoint guard, resolves LATEST_RELEASE, verifies PE version & signature, and writes msedgedriver.meta.json' {
        $outDir = Join-Path $TestDrive 'wd-happy'
        $edgeExe = Join-Path $TestDrive 'fake-msedge.exe'
        $driverSrcExe = Join-Path $TestDrive 'src-msedgedriver.exe'
        $zipSrc = Join-Path $TestDrive 'edgedriver_win64.zip'

        New-TestPeExe -OutputExePath $edgeExe -ProductVersion '134.0.3124.51' -FileVersion '134.0.3124.51'
        New-TestPeExe -OutputExePath $driverSrcExe -ProductVersion '134.0.3124.51' -FileVersion '134.0.3124.51'
        $driverBytes = [System.IO.File]::ReadAllBytes($driverSrcExe)

        New-ZipFromEntries -ZipPath $zipSrc -Entries @(
            @{ Name = 'Driver_Notes/LICENSE'; Bytes = [System.Text.Encoding]::ASCII.GetBytes('MIT') },
            @{ Name = 'msedgedriver.exe'; Bytes = $driverBytes }
        )
        $zipBytes = [System.IO.File]::ReadAllBytes($zipSrc)

        # Default MetadataEndpoint must point to https://msedgedriver.microsoft.com
        $seenDefaultUris = [System.Collections.Generic.List[string]]::new()
        $defaultDl = {
            param($kind, $uri, $dest)
            $seenDefaultUris.Add($uri)
            if ($kind -eq 'Metadata') { return "134.0.3124.51`r`n" }
            [System.IO.File]::Copy($zipSrc, $dest, $true)
        }.GetNewClosure()
        $defaultOutDir = Join-Path $TestDrive 'wd-default-endpoint'
        $defRes = & $script:SaveWebDriverScript `
            -EdgeExecutablePath $edgeExe `
            -OutputDirectory $defaultOutDir `
            -Downloader $defaultDl `
            -SignatureVerifier { param($p) return $true }
        $seenDefaultUris[0] | Should -Be 'https://msedgedriver.microsoft.com/LATEST_RELEASE_134_WINDOWS'
        $seenDefaultUris[1] | Should -Be 'https://msedgedriver.microsoft.com/134.0.3124.51/edgedriver_win64.zip'
        $defRes.SourceUrl | Should -Be 'https://msedgedriver.microsoft.com/134.0.3124.51/edgedriver_win64.zip'

        # Custom endpoint rejected without -AllowCustomEndpointForTest
        {
            & $script:SaveWebDriverScript -EdgeMajorVersion 134 -OutputDirectory $outDir -MetadataEndpoint 'https://mock.internal.example.com/wd'
        } | Should -Throw '*AllowCustomEndpointForTest*'

        # HTTP endpoint rejected even with -AllowCustomEndpointForTest
        {
            & $script:SaveWebDriverScript -EdgeMajorVersion 134 -OutputDirectory $outDir -MetadataEndpoint 'http://mock.internal.example.com/wd' -AllowCustomEndpointForTest
        } | Should -Throw '*HTTPS*'

        $handler = [AvdTrack2Test.MockHttpHandler]::new([Func[System.Net.Http.HttpRequestMessage, System.Net.Http.HttpResponseMessage]]{
            param($req)
            $u = $req.RequestUri.AbsoluteUri
            $msg = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
            if ($u -eq 'https://mock.internal.example.com/wd/LATEST_RELEASE_134_WINDOWS') {
                $msg.Content = [System.Net.Http.StringContent]::new("134.0.3124.51`r`n")
            } elseif ($u -eq 'https://mock.internal.example.com/wd/134.0.3124.51/edgedriver_win64.zip') {
                $msg.Content = [System.Net.Http.ByteArrayContent]::new($zipBytes)
            } else {
                $msg.StatusCode = [System.Net.HttpStatusCode]::NotFound
            }
            return $msg
        }.GetNewClosure())
        $client = [System.Net.Http.HttpClient]::new($handler)
        try {
            $res = & $script:SaveWebDriverScript `
                -EdgeExecutablePath $edgeExe `
                -OutputDirectory $outDir `
                -MetadataEndpoint 'https://mock.internal.example.com/wd' `
                -AllowCustomEndpointForTest `
                -HttpClient $client `
                -SignatureVerifier { param($p) return $true }

            $res.MajorVersion | Should -Be 134
            $res.DriverVersion | Should -Be '134.0.3124.51'
            Test-Path -LiteralPath (Join-Path $outDir 'msedgedriver.exe') -PathType Leaf | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $outDir 'Driver_Notes') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $outDir 'msedgedriver.meta.json') -PathType Leaf | Should -BeTrue

            $meta = Get-Content -LiteralPath (Join-Path $outDir 'msedgedriver.meta.json') -Raw | ConvertFrom-Json
            $meta.driverVersion | Should -Be '134.0.3124.51'
            $meta.majorVersion | Should -Be 134
            $meta.fileName | Should -Be 'msedgedriver.exe'
            $meta.sourceUrl | Should -Be 'https://mock.internal.example.com/wd/134.0.3124.51/edgedriver_win64.zip'
            $actualHash = (Get-FileHash -LiteralPath (Join-Path $outDir 'msedgedriver.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
            $meta.sha256 | Should -Be $actualHash

            # Unsigned PE binary must fail closed when native Authenticode runs (no -SignatureVerifier)
            {
                & $script:SaveWebDriverScript `
                    -EdgeExecutablePath $edgeExe `
                    -OutputDirectory (Join-Path $TestDrive 'wd-unsigned-fail') `
                    -MetadataEndpoint 'https://mock.internal.example.com/wd' `
                    -AllowCustomEndpointForTest `
                    -HttpClient $client
            } | Should -Throw '*Authenticode*'
        } finally {
            $client.Dispose()
            $handler.Dispose()
        }
    }

    It 'Rejects invalid LATEST_RELEASE body, HTTP-downgrade and cross-host redirects, and PE major mismatch' {
        $badBodyDownloader = {
            param($kind, $uri, $dest)
            if ($kind -eq 'Metadata') { return '134.0.3124.51-malicious' }
        }
        {
            & $script:SaveWebDriverScript -EdgeMajorVersion 134 -OutputDirectory (Join-Path $TestDrive 'wd-bad-body') -Downloader $badBodyDownloader
        } | Should -Throw '*LATEST_RELEASE*'

        $mismatchBodyDownloader = {
            param($kind, $uri, $dest)
            if ($kind -eq 'Metadata') { return '135.0.1000.1' }
        }
        {
            & $script:SaveWebDriverScript -EdgeMajorVersion 134 -OutputDirectory (Join-Path $TestDrive 'wd-bad-major') -Downloader $mismatchBodyDownloader
        } | Should -Throw '*expected 134*'

        # HTTP downgrade redirect
        $downgradeHandler = [AvdTrack2Test.MockHttpHandler]::new([Func[System.Net.Http.HttpRequestMessage, System.Net.Http.HttpResponseMessage]]{
            param($req)
            $msg = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::Found)
            $msg.Headers.Location = [Uri]'http://mock.internal.example.com/wd/LATEST_RELEASE_134_WINDOWS'
            return $msg
        })
        $downgradeClient = [System.Net.Http.HttpClient]::new($downgradeHandler)
        try {
            {
                & $script:SaveWebDriverScript -EdgeMajorVersion 134 -OutputDirectory (Join-Path $TestDrive 'wd-http-redir') `
                    -MetadataEndpoint 'https://mock.internal.example.com/wd' -AllowCustomEndpointForTest -HttpClient $downgradeClient
            } | Should -Throw '*downgrade*'
        } finally {
            $downgradeClient.Dispose()
            $downgradeHandler.Dispose()
        }

        # Cross-host redirect
        $crossHostHandler = [AvdTrack2Test.MockHttpHandler]::new([Func[System.Net.Http.HttpRequestMessage, System.Net.Http.HttpResponseMessage]]{
            param($req)
            $msg = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::Found)
            $msg.Headers.Location = [Uri]'https://other.example.com/LATEST_RELEASE_134_WINDOWS'
            return $msg
        })
        $crossHostClient = [System.Net.Http.HttpClient]::new($crossHostHandler)
        try {
            {
                & $script:SaveWebDriverScript -EdgeMajorVersion 134 -OutputDirectory (Join-Path $TestDrive 'wd-xhost-redir') `
                    -MetadataEndpoint 'https://mock.internal.example.com/wd' -AllowCustomEndpointForTest -HttpClient $crossHostClient
            } | Should -Throw '*cross-host*'
        } finally {
            $crossHostClient.Dispose()
            $crossHostHandler.Dispose()
        }

        # PE version mismatch (driver PE is 133 while EdgeMajorVersion is 134)
        $wrongPeExe = Join-Path $TestDrive 'pe133.exe'
        $wrongPeZip = Join-Path $TestDrive 'pe133.zip'
        New-TestPeExe -OutputExePath $wrongPeExe -ProductVersion '133.0.3000.1' -FileVersion '133.0.3000.1'
        New-ZipFromEntries -ZipPath $wrongPeZip -Entries @(
            @{ Name = 'msedgedriver.exe'; Bytes = [System.IO.File]::ReadAllBytes($wrongPeExe) }
        )
        $wrongPeDl = {
            param($kind, $uri, $dest)
            if ($kind -eq 'Metadata') { return '134.0.3124.51' }
            [System.IO.File]::Copy($wrongPeZip, $dest, $true)
        }.GetNewClosure()
        {
            & $script:SaveWebDriverScript -EdgeMajorVersion 134 -OutputDirectory (Join-Path $TestDrive 'wd-pe-mismatch') `
                -Downloader $wrongPeDl -SignatureVerifier { param($p) return $true }
        } | Should -Throw '*PE major version*'
    }

    It 'Rejects Zip Slip, symlink entries, duplicate entries, and >100 MiB decompressed streams' {
        # Zip Slip
        $slipZip = Join-Path $TestDrive 'slip.zip'
        New-ZipFromEntries -ZipPath $slipZip -Entries @(
            @{ Name = '../evil.exe'; Bytes = [byte[]]@(1, 2, 3) },
            @{ Name = 'msedgedriver.exe'; Bytes = [byte[]]@(1, 2, 3) }
        )
        $slipDl = { param($k, $u, $d) if ($k -eq 'Zip') { [System.IO.File]::Copy($slipZip, $d, $true) } }.GetNewClosure()
        {
            & $script:SaveWebDriverScript -DriverVersion '134.0.3124.51' -OutputDirectory (Join-Path $TestDrive 'wd-slip') `
                -Downloader $slipDl -SignatureVerifier { param($p) return $true }
        } | Should -Throw '*Zip Slip*'

        # Symlink entry
        $symZip = Join-Path $TestDrive 'sym.zip'
        New-ZipFromEntries -ZipPath $symZip -Entries @(
            @{ Name = 'msedgedriver.exe'; Bytes = [byte[]]@(1, 2, 3); ExternalAttributes = (0xA000 -shl 16) }
        )
        $symDl = { param($k, $u, $d) if ($k -eq 'Zip') { [System.IO.File]::Copy($symZip, $d, $true) } }.GetNewClosure()
        {
            & $script:SaveWebDriverScript -DriverVersion '134.0.3124.51' -OutputDirectory (Join-Path $TestDrive 'wd-sym') `
                -Downloader $symDl -SignatureVerifier { param($p) return $true }
        } | Should -Throw '*Symlink*'

        # Duplicate msedgedriver.exe entry
        $dupZip = Join-Path $TestDrive 'dup.zip'
        New-ZipFromEntries -ZipPath $dupZip -Entries @(
            @{ Name = 'msedgedriver.exe'; Bytes = [byte[]]@(1, 2, 3) },
            @{ Name = 'sub/msedgedriver.exe'; Bytes = [byte[]]@(4, 5, 6) }
        )
        $dupDl = { param($k, $u, $d) if ($k -eq 'Zip') { [System.IO.File]::Copy($dupZip, $d, $true) } }.GetNewClosure()
        {
            & $script:SaveWebDriverScript -DriverVersion '134.0.3124.51' -OutputDirectory (Join-Path $TestDrive 'wd-dup') `
                -Downloader $dupDl -SignatureVerifier { param($p) return $true }
        } | Should -Throw '*Duplicate*'

        # Zip bomb >100 MiB (104857600 bytes)
        $bombZip = Join-Path $TestDrive 'bomb.zip'
        $fs = [System.IO.File]::Open($bombZip, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $za = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create, $false)
            try {
                $ze = $za.CreateEntry('msedgedriver.exe', [System.IO.Compression.CompressionLevel]::Fastest)
                $es = $ze.Open()
                try {
                    $chunk = New-Object byte[] (1024 * 1024)
                    for ($i = 0; $i -lt 101; $i++) {
                        $es.Write($chunk, 0, $chunk.Length)
                    }
                } finally {
                    $es.Dispose()
                }
            } finally {
                $za.Dispose()
            }
        } finally {
            $fs.Dispose()
        }
        $bombDl = { param($k, $u, $d) if ($k -eq 'Zip') { [System.IO.File]::Copy($bombZip, $d, $true) } }.GetNewClosure()
        {
            & $script:SaveWebDriverScript -DriverVersion '134.0.3124.51' -OutputDirectory (Join-Path $TestDrive 'wd-bomb') `
                -Downloader $bombDl -SignatureVerifier { param($p) return $true }
        } | Should -Throw '*100 MiB*'

        # FileMajorPart fallback via EdgeVersionProber and reparse-point OutputDirectory refusal
        $pe135 = Join-Path $TestDrive 'pe135.exe'
        $zip135 = Join-Path $TestDrive 'pe135.zip'
        New-TestPeExe -OutputExePath $pe135 -ProductVersion '135.0.10.1' -FileVersion '135.0.10.1'
        New-ZipFromEntries -ZipPath $zip135 -Entries @(
            @{ Name = 'msedgedriver.exe'; Bytes = [System.IO.File]::ReadAllBytes($pe135) }
        )
        $dl135 = {
            param($k, $u, $d)
            if ($k -eq 'Metadata') { return '135.0.10.1' }
            [System.IO.File]::Copy($zip135, $d, $true)
        }.GetNewClosure()
        $out135 = Join-Path $TestDrive 'wd-135'
        $res135 = & $script:SaveWebDriverScript `
            -EdgeVersionProber { param($p) [pscustomobject]@{ ProductMajorPart = 0; FileMajorPart = 135 } } `
            -OutputDirectory $out135 -Downloader $dl135 -SignatureVerifier { param($p) return $true }
        $res135.MajorVersion | Should -Be 135

        if ($IsWindows) {
            $jTarget = Join-Path $TestDrive 'wd-junc-target'
            $jPath = Join-Path $TestDrive 'wd-junc-link'
            New-Item -ItemType Directory -Path $jTarget -Force | Out-Null
            $null = & cmd /c mklink /J "`"$jPath`"" "`"$jTarget`""
            {
                & $script:SaveWebDriverScript -DriverVersion '135.0.10.1' -OutputDirectory $jPath `
                    -Downloader $dl135 -SignatureVerifier { param($p) return $true }
            } | Should -Throw '*reparse*'
        }
    }
}

Describe '2. Set-AvdUserTwinPhase2bIsolation.ps1' {
    It 'Validates Root CA <=24h, Subject==Issuer, pathlen:0, critical NameConstraints, and rejects violations' {
        $batch = 'b2b-ca-01'
        $sec = Join-Path $TestDrive 'ca-sec'
        $inst = Join-Path $TestDrive 'ca-inst'
        $hosts = Join-Path $TestDrive 'ca-hosts'
        [System.IO.File]::WriteAllText($hosts, "127.0.0.1 localhost`n", [System.Text.UTF8Encoding]::new($false))

        $mockFw = { param($op, $p) if ($op -eq 'GetRulesByPrefix') { return @() } return $true }
        $mockCert = { param($op, $p) if ($op -eq 'FindByThumbprint') { return $false } return $true }
        $mockReg = {
            param($op, $p)
            if ($op -eq 'ReadAll') {
                $vals = @{}
                foreach ($vn in $p.ValueNames) { $vals[$vn] = @{ Existed = $false; Kind = 'DWord'; Value = $null } }
                return [pscustomobject]@{ KeyExists = $false; Values = $vals }
            }
            return $true
        }

        $badCerts = @(
            @{ Name = 'over24h'; Params = @{ SubjectCn = "AvdBenchmark-Batch-$batch-CA"; ValidityHours = 25.0 }; Pattern = '*24 hours*' },
            @{ Name = 'expired'; Params = @{ SubjectCn = "AvdBenchmark-Batch-$batch-CA"; NotBeforeOffsetHours = -5.0; ValidityHours = 1.0 }; Pattern = '*expired*' },
            @{ Name = 'non-self-issued'; Params = @{ SubjectCn = "AvdBenchmark-Batch-$batch-CA"; IssuerCn = 'Other-CA' }; Pattern = '*self-issued*' },
            @{ Name = 'wrong-cn'; Params = @{ SubjectCn = 'AvdBenchmark-Batch-other-CA' }; Pattern = '*Subject*' },
            @{ Name = 'not-ca'; Params = @{ SubjectCn = "AvdBenchmark-Batch-$batch-CA"; IsCa = $false; HasPathLen = $false }; Pattern = '*BasicConstraints*' },
            @{ Name = 'non-critical-nc'; Params = @{ SubjectCn = "AvdBenchmark-Batch-$batch-CA"; NameConstraintsCritical = $false }; Pattern = '*Critical*' },
            @{ Name = 'missing-nc'; Params = @{ SubjectCn = "AvdBenchmark-Batch-$batch-CA"; IncludeNameConstraints = $false }; Pattern = '*missing NameConstraints*' },
            @{ Name = 'extra-dns'; Params = @{ SubjectCn = "AvdBenchmark-Batch-$batch-CA"; PermittedDns = @('internal.example.com', '.internal.example.com', 'evil.example.com') }; Pattern = '*exactly 2 DNS*' },
            @{ Name = 'excluded-dns'; Params = @{ SubjectCn = "AvdBenchmark-Batch-$batch-CA"; ExcludedDns = @('bad.internal.example.com') }; Pattern = '*excludedSubtrees*' },
            @{ Name = 'ip-subtree'; Params = @{ SubjectCn = "AvdBenchmark-Batch-$batch-CA"; PermittedDns = @('internal.example.com'); PermittedIpCidrs = @('10.0.0.0/8') }; Pattern = '*DNS names only*' },
            @{ Name = 'multi-cert'; Params = @{ SubjectCn = "AvdBenchmark-Batch-$batch-CA"; AppendSecondCert = $true }; Pattern = '*exactly one CERTIFICATE*' },
            @{ Name = 'has-privkey'; Params = @{ SubjectCn = "AvdBenchmark-Batch-$batch-CA"; IncludePrivateKey = $true }; Pattern = '*private key*' }
        )

        foreach ($bc in $badCerts) {
            $certPath = Join-Path $TestDrive "$($bc.Name).crt"
            $pArgs = $bc.Params.Clone()
            $pArgs['OutputPath'] = $certPath
            $null = New-TestPhase2bRootCaFile @pArgs
            {
                & $script:IsolationScript -Action Apply -BatchId $batch -InstallRoot $inst -SecretsRoot $sec `
                    -SessionUserSid 'S-1-5-21-100-200-300-1001' -SidecarPrivateIp '10.20.0.5' -CaCertPath $certPath -HostsPath $hosts `
                    -FirewallOperator $mockFw -CertStoreOperator $mockCert -RegistryOperator $mockReg
            } | Should -Throw $bc.Pattern -Because "CA test '$($bc.Name)' must fail closed"
        }
    }

    It 'Computes non-overlapping sorted complementary IPv4/IPv6 CIDRs with zero gaps and scopes SID + 7 Program rules' {
        $batch = 'b2b-cidr-01'
        $sec = Join-Path $TestDrive 'cidr-sec'
        $inst = Join-Path $TestDrive 'cidr-inst'
        $hosts = Join-Path $TestDrive 'cidr-hosts'
        [System.IO.File]::WriteAllText($hosts, "127.0.0.1 localhost`n", [System.Text.UTF8Encoding]::new($false))
        $caPath = Join-Path $TestDrive 'cidr-ca.crt'
        $null = New-TestPhase2bRootCaFile -OutputPath $caPath -SubjectCn "AvdBenchmark-Batch-$batch-CA"

        $capturedRules = [System.Collections.Generic.List[object]]::new()
        $fwOp = {
            param($op, $p)
            if ($op -eq 'AddRule') { $capturedRules.Add($p); return $true }
            if ($op -eq 'RemoveRulesByPrefix') { $capturedRules.Clear(); return 0 }
            if ($op -eq 'GetRulesByPrefix') { return @($capturedRules.ToArray()) }
            return $true
        }.GetNewClosure()
        $certOp = { param($op, $p) if ($op -eq 'FindByThumbprint') { return $false } return $true }
        $regOp = {
            param($op, $p)
            if ($op -eq 'ReadAll') {
                $vals = @{}
                foreach ($vn in $p.ValueNames) { $vals[$vn] = @{ Existed = $false; Kind = 'DWord'; Value = $null } }
                return [pscustomobject]@{ KeyExists = $false; Values = $vals }
            }
            return $true
        }

        $edgeBins = @(
            'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
            'C:\Program Files (x86)\Microsoft\EdgeWebView\Application\134.0.0.0\msedgewebview2.exe',
            'C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe',
            'C:\Program Files (x86)\Microsoft\Edge\Application\134.0.0.0\elevation_service.exe',
            'C:\Program Files (x86)\Microsoft\Edge\Application\134.0.0.0\identity_helper.exe'
        )
        $sid = 'S-1-5-21-100-200-300-1001'
        $sidecarIp = '10.20.0.5'

        $applyRes = & $script:IsolationScript -Action Apply -BatchId $batch -InstallRoot $inst -SecretsRoot $sec `
            -SessionUserSid $sid -SidecarPrivateIp $sidecarIp -CaCertPath $caPath -HostsPath $hosts `
            -EdgeProgramPaths $edgeBins `
            -FirewallOperator $fwOp -CertStoreOperator $certOp -RegistryOperator $regOp

        $applyRes.DnsIsolationMode | Should -Be 'StaticHostsDnsBlocked'
        $applyRes.HostsUpdated | Should -BeTrue

        # Mathematical zero-gap, zero-overlap proof over full 2^32 IPv4 space
        $v4Intervals = [System.Collections.Generic.List[object]]::new()
        [uint64]$v4Total = 0
        foreach ($cidr in $applyRes.Ipv4Complements) {
            $parts = $cidr.Split('/')
            $prefix = [int]$parts[1]
            $bytes = ([System.Net.IPAddress]::Parse($parts[0])).GetAddressBytes()
            [uint64]$start = ([uint64]$bytes[0] -shl 24) -bor ([uint64]$bytes[1] -shl 16) -bor ([uint64]$bytes[2] -shl 8) -bor [uint64]$bytes[3]
            [uint64]$size = [uint64]1 -shl (32 - $prefix)
            ($start % $size) | Should -Be 0 -Because "Unaligned IPv4 CIDR: $cidr"
            $v4Intervals.Add([pscustomobject]@{ Start = $start; End = ($start + $size - [uint64]1) })
            $v4Total += $size
        }
        for ($i = 1; $i -lt $v4Intervals.Count; $i++) {
            $v4Intervals[$i].Start | Should -BeGreaterThan $v4Intervals[$i - 1].End -Because 'IPv4 complement CIDRs must be strictly sorted and disjoint'
        }
        # Excluded = 127.0.0.0/8 (16777216) + 10.20.0.5/32 (1) + 168.63.129.16/32 (1)
        [uint64]$expectedV4Excluded = 16777218
        ($v4Total + $expectedV4Excluded) | Should -Be ([uint64]4294967296)

        $testIpCovered = {
            param([string]$IpStr)
            $b = ([System.Net.IPAddress]::Parse($IpStr)).GetAddressBytes()
            [uint64]$val = ([uint64]$b[0] -shl 24) -bor ([uint64]$b[1] -shl 16) -bor ([uint64]$b[2] -shl 8) -bor [uint64]$b[3]
            $hits = @($v4Intervals | Where-Object { $val -ge $_.Start -and $val -le $_.End })
            return $hits.Count
        }
        (& $testIpCovered '127.0.0.1') | Should -Be 0
        (& $testIpCovered '10.20.0.5') | Should -Be 0
        (& $testIpCovered '168.63.129.16') | Should -Be 0
        (& $testIpCovered '126.255.255.255') | Should -Be 1
        (& $testIpCovered '128.0.0.0') | Should -Be 1
        (& $testIpCovered '10.20.0.4') | Should -Be 1
        (& $testIpCovered '10.20.0.6') | Should -Be 1
        (& $testIpCovered '168.63.129.15') | Should -Be 1
        (& $testIpCovered '168.63.129.17') | Should -Be 1
        (& $testIpCovered '169.254.169.254') | Should -Be 1

        # Mathematical zero-gap, zero-overlap proof over full 2^128 IPv6 space
        $one = [System.Numerics.BigInteger]::One
        $v6Total = [System.Numerics.BigInteger]::Zero
        $prevV6End = [System.Numerics.BigInteger]::new(-1)
        foreach ($cidr6 in $applyRes.Ipv6Complements) {
            $p6 = $cidr6.Split('/')
            $pref6 = [int]$p6[1]
            $be6 = ([System.Net.IPAddress]::Parse($p6[0])).GetAddressBytes()
            $le6 = New-Object byte[] 17
            for ($k = 0; $k -lt 16; $k++) { $le6[$k] = $be6[15 - $k] }
            $le6[16] = 0
            $start6 = [System.Numerics.BigInteger]::new($le6)
            $size6 = $one -shl (128 - $pref6)
            ($start6 % $size6) | Should -Be ([System.Numerics.BigInteger]::Zero)
            ($start6 -gt $prevV6End) | Should -BeTrue
            $prevV6End = $start6 + $size6 - $one
            $v6Total += $size6
        }
        $expectedSpace6 = $one -shl 128
        (($v6Total + $one) -eq $expectedSpace6) | Should -BeTrue

        # Firewall rule checks: SDDL, 7 binaries, explicit TCP/UDP splits (no RemotePort with Protocol=Any)
        $sidRules = @($capturedRules | Where-Object { $_.LocalUser -eq "O:LSD:(A;;CC;;;$sid)" })
        $sidRules.Count | Should -BeGreaterOrEqual 7
        foreach ($r in $capturedRules) {
            if ($r.Protocol -eq 'Any') {
                $null -eq $r.RemotePort | Should -BeTrue
            }
        }
        $progPaths = @($capturedRules | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Program) } | ForEach-Object { $_.Program } | Select-Object -Unique)
        $progPaths | Should -Contain (Join-Path $inst 'twin\ghosts.exe')
        $progPaths | Should -Contain (Join-Path $inst 'twin\msedgedriver.exe')
        foreach ($eb in $edgeBins) {
            $progPaths | Should -Contain $eb
        }

        # AllowDnsPort53 mode qualifies DnsIsolationMode, opens TCP/UDP 53 to 168.63.129.16/32, and leaves hosts untouched
        $capturedRules.Clear()
        $dnsSec = Join-Path $TestDrive 'dns53-sec'
        $dnsHosts = Join-Path $TestDrive 'dns53-hosts'
        [System.IO.File]::WriteAllText($dnsHosts, "127.0.0.1 localhost`n", [System.Text.UTF8Encoding]::new($false))
        $dnsRes = & $script:IsolationScript -Action Apply -BatchId 'b2b-dns53' -InstallRoot $inst -SecretsRoot $dnsSec `
            -SessionUserSid $sid -SidecarPrivateIp $sidecarIp -CaCertPath (New-TestPhase2bRootCaFile -OutputPath (Join-Path $TestDrive 'dns53-ca.crt') -SubjectCn 'AvdBenchmark-Batch-b2b-dns53-CA' | ForEach-Object { Join-Path $TestDrive 'dns53-ca.crt' }) `
            -HostsPath $dnsHosts -AllowDnsPort53 -EdgeProgramPaths $edgeBins `
            -FirewallOperator $fwOp -CertStoreOperator $certOp -RegistryOperator $regOp
        $dnsRes.DnsIsolationMode | Should -Be 'Port53ToAzureDns'
        $dnsRes.HostsUpdated | Should -BeFalse
        @($capturedRules | Where-Object { $_.Name -like '*Allow-AzureDns-Tcp53' -or $_.Name -like '*Allow-AzureDns-Udp53' }).Count | Should -Be 2
        [System.IO.File]::ReadAllText($dnsHosts, [System.Text.UTF8Encoding]::new($false)) | Should -Be "127.0.0.1 localhost`n"
    }

    It 'Writes ahead, rolls back strictly on partial Apply failure, keeps Verify strictly read-only, and cleans up on Remove' {
        $batch = 'b2b-rb-01'
        $sec = Join-Path $TestDrive 'rb-sec'
        $inst = Join-Path $TestDrive 'rb-inst'
        $hosts = Join-Path $TestDrive 'rb-hosts'
        $origHostsText = "127.0.0.1 localhost`r`n"
        [System.IO.File]::WriteAllText($hosts, $origHostsText, [System.Text.UTF8Encoding]::new($false))
        $caPath = Join-Path $TestDrive 'rb-ca.crt'
        $tp = New-TestPhase2bRootCaFile -OutputPath $caPath -SubjectCn "AvdBenchmark-Batch-$batch-CA"

        $store = @{
            Rules        = [System.Collections.Generic.List[object]]::new()
            Certs        = [System.Collections.Generic.HashSet[string]]::new()
            RegWritten   = $false
            MutatedCalls = [System.Collections.Generic.List[string]]::new()
            FailAtRuleN  = 4
            RuleAddCount = 0
        }

        $fwOp = {
            param($op, $p)
            if ($op -eq 'AddRule') {
                $store.MutatedCalls.Add("FW:$op")
                $store.RuleAddCount++
                if ($store.FailAtRuleN -gt 0 -and $store.RuleAddCount -eq $store.FailAtRuleN) {
                    throw 'Simulated mid-Apply firewall failure'
                }
                $store.Rules.Add($p)
                return $true
            }
            if ($op -eq 'RemoveRulesByPrefix') {
                $store.MutatedCalls.Add("FW:$op")
                $store.Rules.Clear()
                return 0
            }
            if ($op -eq 'GetRulesByPrefix') {
                return @($store.Rules | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = $true } })
            }
            if ($op -eq 'GetProfiles') {
                return @(
                    [pscustomobject]@{ Name = 'Domain'; Enabled = $true },
                    [pscustomobject]@{ Name = 'Private'; Enabled = $true },
                    [pscustomobject]@{ Name = 'Public'; Enabled = $true }
                )
            }
        }.GetNewClosure()

        $certOp = {
            param($op, $p)
            if ($op -eq 'Add') {
                $store.MutatedCalls.Add("Cert:$op")
                $null = $store.Certs.Add($p.Thumbprint)
                return $true
            }
            if ($op -eq 'RemoveByThumbprint') {
                $store.MutatedCalls.Add("Cert:$op")
                $null = $store.Certs.Remove($p.Thumbprint)
                return 1
            }
            if ($op -eq 'FindByThumbprint') {
                return $store.Certs.Contains($p.Thumbprint)
            }
        }.GetNewClosure()

        $regOp = {
            param($op, $p)
            if ($op -eq 'ReadAll') {
                $vals = @{}
                foreach ($vn in $p.ValueNames) { $vals[$vn] = @{ Existed = $false; Kind = 'DWord'; Value = $null } }
                return [pscustomobject]@{ KeyExists = $false; Values = $vals }
            }
            if ($op -eq 'WritePolicy') {
                $store.MutatedCalls.Add("Reg:$op")
                $store.RegWritten = $true
                return $true
            }
            if ($op -eq 'RestoreBackup') {
                $store.MutatedCalls.Add("Reg:$op")
                $store.RegWritten = $false
                return $true
            }
        }.GetNewClosure()

        # Partial Apply failure triggers automatic rollback
        {
            & $script:IsolationScript -Action Apply -BatchId $batch -InstallRoot $inst -SecretsRoot $sec `
                -SessionUserSid 'S-1-5-21-100-200-300-1001' -SidecarPrivateIp '10.20.0.5' -CaCertPath $caPath -HostsPath $hosts `
                -FirewallOperator $fwOp -CertStoreOperator $certOp -RegistryOperator $regOp
        } | Should -Throw '*Simulated mid-Apply*'

        $store.Rules.Count | Should -Be 0
        $store.Certs.Contains($tp) | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $sec 'phase2b-isolation.json') | Should -BeFalse
        [System.IO.File]::ReadAllText($hosts, [System.Text.UTF8Encoding]::new($false)) | Should -Be $origHostsText

        # Happy Apply
        $store.FailAtRuleN = 0
        $store.RuleAddCount = 0
        $null = & $script:IsolationScript -Action Apply -BatchId $batch -InstallRoot $inst -SecretsRoot $sec `
            -SessionUserSid 'S-1-5-21-100-200-300-1001' -SidecarPrivateIp '10.20.0.5' -CaCertPath $caPath -HostsPath $hosts `
            -FirewallOperator $fwOp -CertStoreOperator $certOp -RegistryOperator $regOp

        Test-Path -LiteralPath (Join-Path $sec 'phase2b-isolation.json') -PathType Leaf | Should -BeTrue
        $hostsAfterApply = [System.IO.File]::ReadAllText($hosts, [System.Text.UTF8Encoding]::new($false))
        $hostsAfterApply | Should -Match '10\.20\.0\.5 mock\.internal\.example\.com'

        # Verify happy path: strictly read-only
        $store.MutatedCalls.Clear()
        $goodProbe = {
            param($spec)
            if ($spec.Phase -eq 'Control') { return @{ Reachable = $true; StatusCode = 0 } }
            if ($spec.Kind -eq 'Https') { return @{ Reachable = $true; StatusCode = 200 } }
            if ($spec.Kind -eq 'Loopback') { return @{ Reachable = $true; StatusCode = 0 } }
            return @{ Reachable = $false; StatusCode = 0 }
        }
        $vRes = & $script:IsolationScript -Action Verify -BatchId $batch -InstallRoot $inst -SecretsRoot $sec `
            -FirewallOperator $fwOp -CertStoreOperator $certOp -RegistryOperator $regOp -ProbeRunner $goodProbe
        $vRes.Verified | Should -BeTrue
        $vRes.ReadOnly | Should -BeTrue
        $store.MutatedCalls.Count | Should -Be 0

        # Verify failure path: MUST fail closed WITHOUT mutating or removing isolation state
        $badProbe = {
            param($spec)
            if ($spec.Phase -eq 'Control') { return @{ Reachable = $true; StatusCode = 0 } }
            if ($spec.Target -eq '169.254.169.254:80') { return @{ Reachable = $true; StatusCode = 0 } }
            if ($spec.Kind -eq 'Https') { return @{ Reachable = $true; StatusCode = 200 } }
            if ($spec.Kind -eq 'Loopback') { return @{ Reachable = $true; StatusCode = 0 } }
            return @{ Reachable = $false; StatusCode = 0 }
        }
        {
            & $script:IsolationScript -Action Verify -BatchId $batch -InstallRoot $inst -SecretsRoot $sec `
                -FirewallOperator $fwOp -CertStoreOperator $certOp -RegistryOperator $regOp -ProbeRunner $badProbe
        } | Should -Throw '*Verify probe failed*'
        $store.MutatedCalls.Count | Should -Be 0
        $store.Rules.Count | Should -BeGreaterThan 0
        $store.Certs.Contains($tp) | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $sec 'phase2b-isolation.json') -PathType Leaf | Should -BeTrue

        # Scoped Remove restores hosts, Edge policy, removes CA and rules, and removes state file
        $remRes = & $script:IsolationScript -Action Remove -BatchId $batch -InstallRoot $inst -SecretsRoot $sec `
            -FirewallOperator $fwOp -CertStoreOperator $certOp -RegistryOperator $regOp
        $remRes.Removed | Should -BeTrue
        $store.Rules.Count | Should -Be 0
        $store.Certs.Contains($tp) | Should -BeFalse
        $store.RegWritten | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $sec 'phase2b-isolation.json') | Should -BeFalse
        [System.IO.File]::ReadAllText($hosts, [System.Text.UTF8Encoding]::new($false)) | Should -Be $origHostsText

        # Zero-byte existing hosts file must truncate cleanly back to 0 bytes on Remove
        $zeroHosts = Join-Path $TestDrive 'rb-zero-hosts'
        [System.IO.File]::WriteAllBytes($zeroHosts, [byte[]]@())
        $null = & $script:IsolationScript -Action Apply -BatchId $batch -InstallRoot $inst -SecretsRoot $sec `
            -SessionUserSid 'S-1-5-21-100-200-300-1001' -SidecarPrivateIp '10.20.0.5' -CaCertPath $caPath -HostsPath $zeroHosts `
            -FirewallOperator $fwOp -CertStoreOperator $certOp -RegistryOperator $regOp
        (Get-Item -LiteralPath $zeroHosts).Length | Should -BeGreaterThan 0
        $null = & $script:IsolationScript -Action Remove -BatchId $batch -InstallRoot $inst -SecretsRoot $sec `
            -FirewallOperator $fwOp -CertStoreOperator $certOp -RegistryOperator $regOp
        Test-Path -LiteralPath $zeroHosts -PathType Leaf | Should -BeTrue
        (Get-Item -LiteralPath $zeroHosts).Length | Should -Be 0
    }

    It 'Fails closed in Verify when a firewall profile returns Enabled as string False (GpoBoolean::False semantics)' {
        $batch = 'b2b-gpo-01'
        $sec = Join-Path $TestDrive 'gpo-sec'
        $inst = Join-Path $TestDrive 'gpo-inst'
        $hosts = Join-Path $TestDrive 'gpo-hosts'
        [System.IO.File]::WriteAllText($hosts, "127.0.0.1 localhost`n", [System.Text.UTF8Encoding]::new($false))
        $caPath = Join-Path $TestDrive 'gpo-ca.crt'
        $tp = New-TestPhase2bRootCaFile -OutputPath $caPath -SubjectCn "AvdBenchmark-Batch-$batch-CA"

        $rules = [System.Collections.Generic.List[object]]::new()
        $fwOp = {
            param($op, $p)
            if ($op -eq 'AddRule') { $rules.Add($p); return $true }
            if ($op -eq 'RemoveRulesByPrefix') { $rules.Clear(); return 0 }
            if ($op -eq 'GetRulesByPrefix') {
                return @($rules | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = 'True' } })
            }
            if ($op -eq 'GetProfiles') {
                return @(
                    [pscustomobject]@{ Name = 'Domain'; Enabled = 'True' },
                    [pscustomobject]@{ Name = 'Private'; Enabled = 'False' },
                    [pscustomobject]@{ Name = 'Public'; Enabled = 'True' }
                )
            }
        }.GetNewClosure()
        $certOp = {
            param($op, $p)
            if ($op -eq 'FindByThumbprint') { return ($p.Thumbprint -eq $tp) }
            return $true
        }.GetNewClosure()
        $regOp = {
            param($op, $p)
            if ($op -eq 'ReadAll') {
                $vals = @{}
                foreach ($vn in $p.ValueNames) { $vals[$vn] = @{ Existed = $false; Kind = 'DWord'; Value = $null } }
                return [pscustomobject]@{ KeyExists = $false; Values = $vals }
            }
            return $true
        }

        $null = & $script:IsolationScript -Action Apply -BatchId $batch -InstallRoot $inst -SecretsRoot $sec `
            -SessionUserSid 'S-1-5-21-100-200-300-1001' -SidecarPrivateIp '10.20.0.5' -CaCertPath $caPath -HostsPath $hosts `
            -FirewallOperator $fwOp -CertStoreOperator $certOp -RegistryOperator $regOp

        $okProbe = {
            param($spec)
            if ($spec.Phase -eq 'Control') { return @{ Reachable = $true; StatusCode = 0 } }
            if ($spec.Kind -eq 'Https') { return @{ Reachable = $true; StatusCode = 200 } }
            if ($spec.Kind -eq 'Loopback') { return @{ Reachable = $true; StatusCode = 0 } }
            return @{ Reachable = $false; StatusCode = 0 }
        }

        {
            & $script:IsolationScript -Action Verify -BatchId $batch -InstallRoot $inst -SecretsRoot $sec `
                -FirewallOperator $fwOp -CertStoreOperator $certOp -RegistryOperator $regOp -ProbeRunner $okProbe
        } | Should -Throw "*Windows Firewall profile 'Private' must be enabled.*"
    }
}

Describe '3. Install-AvdBenchmarkGuest.ps1 -Action Uninstall & New-AvdBenchmarkOfflineBundle.ps1 Parity' {
    It 'Restores hosts from phase2b-isolation.json on Uninstall, fails closed on Edge policy restore failure, and runs non-admin sweeps cleanly' {
        $bundleDir = Join-Path $TestDrive 'u-bundle'
        $null = & $script:OfflineBundleScript -OutputPath $bundleDir -IncludeUserTwinTemplates

        # Set-AvdUserTwinPhase2bIsolation.ps1, Invoke-AvdUserTwinSession1.ps1, and timeline.phase2b.json must be staged in manifest.sha256.json
        Test-Path -LiteralPath (Join-Path $bundleDir 'Set-AvdUserTwinPhase2bIsolation.ps1') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $bundleDir 'scripts\twin\Invoke-AvdUserTwinSession1.ps1') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $bundleDir 'templates\user-twin\timeline.phase2b.json') -PathType Leaf | Should -BeTrue
        $manifest = Get-Content -LiteralPath (Join-Path $bundleDir 'manifest.sha256.json') -Raw | ConvertFrom-Json
        @($manifest.files | Where-Object { $_.path -eq 'Set-AvdUserTwinPhase2bIsolation.ps1' }).Count | Should -Be 1
        @($manifest.files | Where-Object { $_.path -eq 'scripts/twin/Invoke-AvdUserTwinSession1.ps1' }).Count | Should -Be 1
        @($manifest.files | Where-Object { $_.path -eq 'templates/user-twin/timeline.phase2b.json' }).Count | Should -Be 1
        Import-Module (Join-Path $script:RepoRoot 'scripts' 'AvdBenchmarkV2.psm1') -Force
        (Test-AvdV2ManifestProvenance -RootPath $bundleDir -ManifestPath (Join-Path $bundleDir 'manifest.sha256.json')).IsValid | Should -BeTrue

        # Verify 'msedge' is in process-stop list
        $guestRaw = Get-Content -LiteralPath $script:GuestInstallScript -Raw
        $guestRaw | Should -Match "ghosts',\s*'msedgedriver',\s*'chromedriver',\s*'msedge'"

        # 1) Hosts restoration + 0-match firewall/cert sweeps succeed cleanly when non-elevated
        $inst1 = Join-Path $TestDrive 'u1-inst'
        $scr1 = Join-Path $TestDrive 'u1-scr'
        $sec1 = Join-Path $TestDrive 'u1-sec'
        $hosts1 = Join-Path $TestDrive 'u1-hosts'
        $origHosts = "127.0.0.1 localhost`n"
        [System.IO.File]::WriteAllText($hosts1, "$origHosts`n10.20.0.5 mock.internal.example.com # AvdBenchmark-Phase2b:b2b-un1`n", [System.Text.UTF8Encoding]::new($false))
        $null = & $script:GuestInstallScript -Action Install -SourcePath $bundleDir -InstallRoot $inst1 -ScratchRoot $scr1 -SecretsRoot $sec1 -UserProfilesRoot (Join-Path $TestDrive 'no-u1')

        $isoState1 = [ordered]@{
            schema           = 'avdbm-phase2b-isolation/v1'
            batchId          = 'b2b-un1'
            hostsBackup      = @{
                applied               = $true
                hostsPath             = $hosts1
                existedBefore         = $true
                originalContentBase64 = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($origHosts))
            }
            edgePolicyBackup = @{
                registryPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
                keyExistedBefore = $false
                values           = @()
            }
        }
        [System.IO.File]::WriteAllText((Join-Path $sec1 'phase2b-isolation.json'), ($isoState1 | ConvertTo-Json -Depth 6), [System.Text.UTF8Encoding]::new($false))
        $un1 = & $script:GuestInstallScript -Action Uninstall -SourcePath $bundleDir -InstallRoot $inst1 -ScratchRoot $scr1 -SecretsRoot $sec1 -UserProfilesRoot (Join-Path $TestDrive 'no-u1')
        $un1 | Should -Contain 'UNINSTALLED'
        [System.IO.File]::ReadAllText($hosts1, [System.Text.UTF8Encoding]::new($false)) | Should -Be $origHosts
        Test-Path -LiteralPath $sec1 | Should -BeFalse

        # 1b) Originally 0-byte hosts file truncates cleanly back to 0 bytes on Uninstall
        $inst1b = Join-Path $TestDrive 'u1b-inst'
        $scr1b = Join-Path $TestDrive 'u1b-scr'
        $sec1b = Join-Path $TestDrive 'u1b-sec'
        $hosts1b = Join-Path $TestDrive 'u1b-hosts'
        [System.IO.File]::WriteAllText($hosts1b, "10.20.0.5 mock.internal.example.com # AvdBenchmark-Phase2b:b2b-un1b`n", [System.Text.UTF8Encoding]::new($false))
        $null = & $script:GuestInstallScript -Action Install -SourcePath $bundleDir -InstallRoot $inst1b -ScratchRoot $scr1b -SecretsRoot $sec1b -UserProfilesRoot (Join-Path $TestDrive 'no-u1b')
        $isoState1b = [ordered]@{
            schema           = 'avdbm-phase2b-isolation/v1'
            batchId          = 'b2b-un1b'
            hostsBackup      = @{
                applied               = $true
                hostsPath             = $hosts1b
                existedBefore         = $true
                originalContentBase64 = ''
            }
            edgePolicyBackup = @{
                registryPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
                keyExistedBefore = $false
                values           = @()
            }
        }
        [System.IO.File]::WriteAllText((Join-Path $sec1b 'phase2b-isolation.json'), ($isoState1b | ConvertTo-Json -Depth 6), [System.Text.UTF8Encoding]::new($false))
        $un1b = & $script:GuestInstallScript -Action Uninstall -SourcePath $bundleDir -InstallRoot $inst1b -ScratchRoot $scr1b -SecretsRoot $sec1b -UserProfilesRoot (Join-Path $TestDrive 'no-u1b')
        $un1b | Should -Contain 'UNINSTALLED'
        Test-Path -LiteralPath $hosts1b -PathType Leaf | Should -BeTrue
        (Get-Item -LiteralPath $hosts1b).Length | Should -Be 0
        Test-Path -LiteralPath $sec1b | Should -BeFalse

        # 2) Malformed phase2b-isolation.json fails closed BEFORE deleting SecretsRoot
        $inst2 = Join-Path $TestDrive 'u2-inst'
        $scr2 = Join-Path $TestDrive 'u2-scr'
        $sec2 = Join-Path $TestDrive 'u2-sec'
        $null = & $script:GuestInstallScript -Action Install -SourcePath $bundleDir -InstallRoot $inst2 -ScratchRoot $scr2 -SecretsRoot $sec2 -UserProfilesRoot (Join-Path $TestDrive 'no-u2')
        $keepFile = Join-Path $sec2 'sentinel.txt'
        [System.IO.File]::WriteAllText($keepFile, 'keep', [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::WriteAllText((Join-Path $sec2 'phase2b-isolation.json'), '{bad-json', [System.Text.UTF8Encoding]::new($false))
        try {
            { & $script:GuestInstallScript -Action Uninstall -SourcePath $bundleDir -InstallRoot $inst2 -ScratchRoot $scr2 -SecretsRoot $sec2 -UserProfilesRoot (Join-Path $TestDrive 'no-u2') } | Should -Throw
            Test-Path -LiteralPath $keepFile -PathType Leaf | Should -BeTrue
        } finally {
            Remove-Item -LiteralPath (Join-Path $sec2 'phase2b-isolation.json') -Force -ErrorAction SilentlyContinue
            $null = & $script:GuestInstallScript -Action Uninstall -SourcePath $bundleDir -InstallRoot $inst2 -ScratchRoot $scr2 -SecretsRoot $sec2 -UserProfilesRoot (Join-Path $TestDrive 'no-u2')
        }

        # 3) Edge policy backup that cannot be restored (non-elevated HKLM write) fails closed BEFORE deleting SecretsRoot
        $isAdmin = ([System.Security.Principal.WindowsPrincipal]([System.Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) {
            $inst3 = Join-Path $TestDrive 'u3-inst'
            $scr3 = Join-Path $TestDrive 'u3-scr'
            $sec3 = Join-Path $TestDrive 'u3-sec'
            $null = & $script:GuestInstallScript -Action Install -SourcePath $bundleDir -InstallRoot $inst3 -ScratchRoot $scr3 -SecretsRoot $sec3 -UserProfilesRoot (Join-Path $TestDrive 'no-u3')
            $keepFile3 = Join-Path $sec3 'sentinel3.txt'
            [System.IO.File]::WriteAllText($keepFile3, 'keep3', [System.Text.UTF8Encoding]::new($false))
            $isoFailReg = [ordered]@{
                schema           = 'avdbm-phase2b-isolation/v1'
                batchId          = 'b2b-un3'
                edgePolicyBackup = @{
                    registryPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
                    keyExistedBefore = $true
                    values           = @(
                        @{ name = 'HideFirstRunExperience'; existed = $true; kind = 'DWord'; value = 0 }
                    )
                }
            }
            [System.IO.File]::WriteAllText((Join-Path $sec3 'phase2b-isolation.json'), ($isoFailReg | ConvertTo-Json -Depth 6), [System.Text.UTF8Encoding]::new($false))
            try {
                { & $script:GuestInstallScript -Action Uninstall -SourcePath $bundleDir -InstallRoot $inst3 -ScratchRoot $scr3 -SecretsRoot $sec3 -UserProfilesRoot (Join-Path $TestDrive 'no-u3') } | Should -Throw
                Test-Path -LiteralPath $keepFile3 -PathType Leaf | Should -BeTrue
            } finally {
                Remove-Item -LiteralPath (Join-Path $sec3 'phase2b-isolation.json') -Force -ErrorAction SilentlyContinue
                $null = & $script:GuestInstallScript -Action Uninstall -SourcePath $bundleDir -InstallRoot $inst3 -ScratchRoot $scr3 -SecretsRoot $sec3 -UserProfilesRoot (Join-Path $TestDrive 'no-u3')
            }
        }
    }
}

Describe '4. Track 2 Hygiene, Encoding, Help Parity & PS 5.1 Compatibility' {
    It 'Enforces strict ASCII, UTF-8 no BOM, AST validity, help parity, zero dynamic evaluation, and leak safety' {
        $track2Files = @(
            $script:SaveWebDriverScript,
            $script:IsolationScript,
            $script:GuestInstallScript,
            $script:OfflineBundleScript,
            $script:SelfTestPath
        )
        $winUserPrefix = ('C:' + [char]92 + 'Users' + [char]92)
        $guidRe = '\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'
        $pubDnsIpRe = '\b(' + ('1\.1\.' + '1\.1') + '|' + ('8\.8\.' + '8\.8') + '|' + ('8\.8\.' + '4\.4') + '|' + ('9\.9\.' + '9\.9') + ')\b'
        $bannedRe = '\b(' + ('ai-' + 'brain') + '|' + ('me' + '2') + ')\b'

        foreach ($f in $track2Files) {
            $bytes = [System.IO.File]::ReadAllBytes($f)
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $hasBom | Should -BeFalse -Because "UTF-8 BOM prohibited in $f"
            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            ($text -match '[^\x00-\x7F]') | Should -BeFalse -Because "Non-ASCII prohibited in $f"
            ($text -match ('\bInvoke-' + 'Expression\b')) | Should -BeFalse -Because "Dynamic script evaluation prohibited in $f"
            ($text -match [regex]::Escape($winUserPrefix)) | Should -BeFalse -Because "Local user path prohibited in $f"
            ($text -match $guidRe) | Should -BeFalse -Because "GUID literal prohibited in $f"
            ($text -match $pubDnsIpRe) | Should -BeFalse -Because "Third-party public IP prohibited in $f"
            ($text -match $bannedRe) | Should -BeFalse -Because "Banned term prohibited in $f"

            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tokens, [ref]$errors)
            @($errors).Count | Should -Be 0 -Because "AST error in $f"

            $headerEnd = if ($ast.ParamBlock) { $ast.ParamBlock.Extent.StartOffset } else { $ast.Extent.Text.Length }
            $headerText = $ast.Extent.Text.Substring(0, $headerEnd)
            ($headerText -match '(?m)^[ \t]*#[^\r\n]*\r?\n[ \t]*<#') | Should -BeFalse -Because "Blank line required before <# in $f"

            if ($f -ne $script:SelfTestPath) {
                $help = Get-Help -Name $f -Full
                $synopsis = if ($help.PSObject.Properties['Synopsis'] -and $help.Synopsis) { "$($help.Synopsis)".Trim() } else { '' }
                $synopsis | Should -Not -BeNullOrEmpty -Because "Missing .SYNOPSIS in $f"
                $synopsis | Should -Not -Match '\.ps1(\s|$)' -Because "Unparsed .SYNOPSIS in $f"

                $declared = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
                $rawDocParams = @([regex]::Matches($headerText, '(?im)^\s*\.PARAMETER\s+([A-Za-z0-9_]+)') | ForEach-Object { $_.Groups[1].Value })
                foreach ($name in $declared) {
                    ($rawDocParams -contains $name) | Should -BeTrue -Because "Missing .PARAMETER $name in $f"
                }
                foreach ($docParam in $rawDocParams) {
                    ($declared -contains $docParam) | Should -BeTrue -Because "Orphaned .PARAMETER $docParam in $f"
                }
            }
        }
    }
}
