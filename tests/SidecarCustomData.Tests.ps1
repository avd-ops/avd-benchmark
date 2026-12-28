#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:SelfTestPath = $PSCommandPath
    $script:PackagerScript = Join-Path $script:RepoRoot 'infra' 'sidecar-vm' 'New-AvdSidecarCustomData.ps1'

    function script:New-SidecarTestPemBundle {
        param(
            [Parameter(Mandatory)][string]$OutDir,
            [switch]$UseCrLf
        )

        if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $OutDir -Force
        }

        $now = [DateTimeOffset]::UtcNow
        $caKey = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $sidecarKey = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $browserKey = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        try {
            $caReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=avdbm-ca-b20261227-0000',
                $caKey,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256
            )
            $caReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true)
            )
            $caReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                    [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign,
                    $true
                )
            )
            $caCert = $caReq.CreateSelfSigned($now.AddMinutes(-5), $now.AddHours(24))

            $leafReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=sidecar-01.b20261227-0000',
                $sidecarKey,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256
            )
            $leafReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true)
            )
            $leafReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                    [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,
                    $true
                )
            )
            $serial = [byte[]]::new(8)
            [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
            $serial[0] = ($serial[0] -band 0x7F) -bor 0x01
            $sidecarCert = $leafReq.Create($caCert, $now.AddMinutes(-2), $now.AddHours(4), $serial)

            $browserReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=mock.internal.example.com',
                $browserKey,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256
            )
            $browserReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true)
            )
            $browserReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                    [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,
                    $true
                )
            )
            $browserSerial = [byte[]]::new(8)
            [System.Security.Cryptography.RandomNumberGenerator]::Fill($browserSerial)
            $browserSerial[0] = ($browserSerial[0] -band 0x7F) -bor 0x02
            $browserCert = $browserReq.Create($caCert, $now.AddMinutes(-2), $now.AddHours(4), $browserSerial)

            $reusedSpkiReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=reused.internal.example.com',
                $sidecarKey,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256
            )
            $reusedSpkiReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true)
            )
            $reusedSerial = [byte[]]::new(8)
            [System.Security.Cryptography.RandomNumberGenerator]::Fill($reusedSerial)
            $reusedSerial[0] = ($reusedSerial[0] -band 0x7F) -bor 0x03
            $reusedSpkiCert = $reusedSpkiReq.Create($caCert, $now.AddMinutes(-2), $now.AddHours(4), $reusedSerial)

            $newline = if ($UseCrLf) { "`r`n" } else { "`n" }
            $caPem = ([string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $caCert.RawData))).Replace("`r`n", "`n").TrimEnd("`n").Replace("`n", $newline) + $newline
            $sidecarCertPem = ([string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $sidecarCert.RawData))).Replace("`r`n", "`n").TrimEnd("`n").Replace("`n", $newline) + $newline
            $sidecarKeyPem = ([string]::new([System.Security.Cryptography.PemEncoding]::Write('PRIVATE KEY', $sidecarKey.ExportPkcs8PrivateKey()))).Replace("`r`n", "`n").TrimEnd("`n").Replace("`n", $newline) + $newline
            $browserCertPem = ([string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $browserCert.RawData))).Replace("`r`n", "`n").TrimEnd("`n").Replace("`n", $newline) + $newline
            $browserKeyPem = ([string]::new([System.Security.Cryptography.PemEncoding]::Write('PRIVATE KEY', $browserKey.ExportPkcs8PrivateKey()))).Replace("`r`n", "`n").TrimEnd("`n").Replace("`n", $newline) + $newline
            $reusedSpkiPem = ([string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $reusedSpkiCert.RawData))).Replace("`r`n", "`n").TrimEnd("`n").Replace("`n", $newline) + $newline

            $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
            $caPath = Join-Path $OutDir 'ca.crt'
            $certPath = Join-Path $OutDir 'sidecar.crt'
            $keyPath = Join-Path $OutDir 'sidecar.key'
            $browserCertPath = Join-Path $OutDir 'browser.crt'
            $browserKeyPath = Join-Path $OutDir 'browser.key'
            $reusedSpkiPath = Join-Path $OutDir 'reused-spki.crt'
            [System.IO.File]::WriteAllText($caPath, $caPem, $utf8NoBom)
            [System.IO.File]::WriteAllText($certPath, $sidecarCertPem, $utf8NoBom)
            [System.IO.File]::WriteAllText($keyPath, $sidecarKeyPem, $utf8NoBom)
            [System.IO.File]::WriteAllText($browserCertPath, $browserCertPem, $utf8NoBom)
            [System.IO.File]::WriteAllText($browserKeyPath, $browserKeyPem, $utf8NoBom)
            [System.IO.File]::WriteAllText($reusedSpkiPath, $reusedSpkiPem, $utf8NoBom)

            $caCert.Dispose()
            $sidecarCert.Dispose()
            $browserCert.Dispose()
            $reusedSpkiCert.Dispose()

            return [pscustomobject]@{
                CaCertPath           = $caPath
                SidecarCertPath      = $certPath
                SidecarKeyPath       = $keyPath
                BrowserCertPath      = $browserCertPath
                BrowserKeyPath       = $browserKeyPath
                ReusedSpkiCertPath   = $reusedSpkiPath
                CaPemLf              = $caPem.Replace("`r`n", "`n")
                SidecarCertLf        = $sidecarCertPem.Replace("`r`n", "`n")
                SidecarKeyLf         = $sidecarKeyPem.Replace("`r`n", "`n")
                BrowserCertLf        = $browserCertPem.Replace("`r`n", "`n")
                BrowserKeyLf         = $browserKeyPem.Replace("`r`n", "`n")
            }
        }
        finally {
            $caKey.Dispose()
            $sidecarKey.Dispose()
            $browserKey.Dispose()
        }
    }

    function script:Get-WriteFileEntryFromCloudInit {
        param(
            [Parameter(Mandatory)][string]$YamlText,
            [Parameter(Mandatory)][string]$TargetPath
        )

        $lines = $YamlText.Replace("`r`n", "`n").Split([char]"`n")
        $entryIdx = -1
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match ('^[ ]*-[ ]+path:[ ]+' + [regex]::Escape($TargetPath) + '[ ]*$')) {
                $entryIdx = $i
                break
            }
        }
        if ($entryIdx -lt 0) {
            throw "Entry not found in rendered cloud-init: $TargetPath"
        }

        $owner = ''
        $permissions = ''
        $contentIdx = -1
        $contentKeyIndent = -1
        $entryIndent = ($lines[$entryIdx] -replace '^([ ]*).*', '$1').Length

        for ($i = $entryIdx + 1; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            if ($line -match '^[ ]*$') { continue }
            $indent = ($line -replace '^([ ]*).*', '$1').Length
            if ($indent -le $entryIndent -and $line -match '^[ ]*-|^[A-Za-z_]') { break }
            if ($line -match '^[ ]*owner:[ ]*(.+?)[ ]*$') { $owner = $Matches[1] }
            if ($line -match "^[ ]*permissions:[ ]*'?([0-9]{4})'?[ ]*$") { $permissions = $Matches[1] }
            if ($line -match '^([ ]*)content:[ ]*\|[ ]*$') {
                $contentKeyIndent = $Matches[1].Length
                $contentIdx = $i
                break
            }
        }
        if ($contentIdx -lt 0) {
            throw "Missing content: | block for $TargetPath"
        }

        $rawBlock = [System.Collections.Generic.List[string]]::new()
        $blockIndent = -1
        for ($i = $contentIdx + 1; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            if ($line -match '^[ ]*$') {
                $rawBlock.Add($line)
                continue
            }
            $indent = ($line -replace '^([ ]*).*', '$1').Length
            if ($indent -le $contentKeyIndent) { break }
            if ($blockIndent -lt 0) { $blockIndent = $indent }
            $rawBlock.Add($line)
        }

        $unindented = [System.Collections.Generic.List[string]]::new()
        foreach ($bl in $rawBlock) {
            if ($bl -match '^[ ]*$') {
                $unindented.Add('')
            }
            else {
                $unindented.Add($bl.Substring($blockIndent))
            }
        }
        while ($unindented.Count -gt 0 -and $unindented[$unindented.Count - 1] -eq '') {
            $unindented.RemoveAt($unindented.Count - 1)
        }

        return [pscustomobject]@{
            Owner       = $owner
            Permissions = $permissions
            Content     = (($unindented -join "`n") + "`n")
        }
    }

    function script:Get-Utf8Sha256HexLocal {
        param([Parameter(Mandatory)][string]$Text)
        $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($Text)
        $digest = [System.Security.Cryptography.SHA256]::HashData($bytes)
        return ([System.BitConverter]::ToString($digest).Replace('-', '').ToLowerInvariant())
    }
}

Describe 'Sidecar VM customDataBase64 packager & Standard_B2s retail snapshot' {
    It 'Generates deterministic < 64 KiB customDataBase64 with exact manifest.sha256 parity and 0600 secrets' {
        $pemDir = Join-Path $TestDrive 'pems-crlf'
        $pems = New-SidecarTestPemBundle -OutDir $pemDir -UseCrLf
        $outFile = Join-Path $TestDrive 'out' 'customdata.b64'

        $res1 = & $script:PackagerScript `
            -CaCertificatePath $pems.CaCertPath `
            -SidecarCertificatePath $pems.SidecarCertPath `
            -SidecarKeyPath $pems.SidecarKeyPath `
            -OutputPath $outFile

        $res2 = & $script:PackagerScript `
            -CaCertificatePath $pems.CaCertPath `
            -SidecarCertificatePath $pems.SidecarCertPath `
            -SidecarKeyPath $pems.SidecarKeyPath

        $res1.CustomDataBase64 | Should -Be $res2.CustomDataBase64
        $res1.ManifestSha256 | Should -Be $res2.ManifestSha256
        $res1.RenderedCloudInitSha256 | Should -Be $res2.RenderedCloudInitSha256
        $res1.Base64ByteLength | Should -BeLessThan 65536
        $res1.BrowserMockEnabled | Should -BeFalse
        $res1.BrowserPort | Should -Be 0
        ($res1.PayloadFiles -join ',') | Should -Be '/etc/systemd/system/avdbm-browser-mock.service,/etc/systemd/system/avdbm-mock-responder.service,mock_responder.py,verify_offline_boot.sh'

        Test-Path -LiteralPath $outFile -PathType Leaf | Should -BeTrue
        $outBytes = [System.IO.File]::ReadAllBytes($outFile)
        $outHasBom = ($outBytes.Length -ge 3 -and $outBytes[0] -eq 0xEF -and $outBytes[1] -eq 0xBB -and $outBytes[2] -eq 0xBF)
        $outHasBom | Should -BeFalse
        [System.Text.Encoding]::UTF8.GetString($outBytes) | Should -Be $res1.CustomDataBase64

        $decodedBytes = [System.Convert]::FromBase64String($res1.CustomDataBase64)
        $decodedBytes.Length | Should -Be $res1.RawByteLength
        $decodedYaml = [System.Text.Encoding]::UTF8.GetString($decodedBytes)

        $decodedYaml.Contains("`r") | Should -BeFalse
        $decodedYaml | Should -Match '^#cloud-config\n'
        $decodedYaml | Should -Not -Match '\b(apt-get|apt\s+install|yum\s+install|dnf\s+install|pip\s+install)\b'
        $decodedYaml | Should -Not -Match '(?m)^[ ]*-[ ]+path:[ ]+/etc/avdbm/browser-secrets/browser\.crt'
        $decodedYaml | Should -Not -Match '(?m)^[ ]*-[ ]+path:[ ]+/etc/avdbm/browser-secrets/browser\.key'
        $decodedYaml | Should -Not -Match 'systemctl, enable, --now, avdbm-browser-mock\.service'

        $verifyEntry = Get-WriteFileEntryFromCloudInit -YamlText $decodedYaml -TargetPath '/opt/avdbm/verify_offline_boot.sh'
        $mtlsSvcEntry = Get-WriteFileEntryFromCloudInit -YamlText $decodedYaml -TargetPath '/etc/systemd/system/avdbm-mock-responder.service'
        $browserSvcEntry = Get-WriteFileEntryFromCloudInit -YamlText $decodedYaml -TargetPath '/etc/systemd/system/avdbm-browser-mock.service'
        $mockEntry = Get-WriteFileEntryFromCloudInit -YamlText $decodedYaml -TargetPath '/opt/avdbm/mock_responder.py'
        $manifestEntry = Get-WriteFileEntryFromCloudInit -YamlText $decodedYaml -TargetPath '/opt/avdbm/manifest.sha256'
        $caEntry = Get-WriteFileEntryFromCloudInit -YamlText $decodedYaml -TargetPath '/etc/avdbm/secrets/ca.crt'
        $certEntry = Get-WriteFileEntryFromCloudInit -YamlText $decodedYaml -TargetPath '/etc/avdbm/secrets/sidecar.crt'
        $keyEntry = Get-WriteFileEntryFromCloudInit -YamlText $decodedYaml -TargetPath '/etc/avdbm/secrets/sidecar.key'

        $verifyEntry.Permissions | Should -Be '0700'
        $mtlsSvcEntry.Permissions | Should -Be '0644'
        $browserSvcEntry.Permissions | Should -Be '0644'
        $mockEntry.Permissions | Should -Be '0644'
        $manifestEntry.Permissions | Should -Be '0644'
        $caEntry.Owner | Should -Be 'root:root'
        $caEntry.Permissions | Should -Be '0600'
        $certEntry.Owner | Should -Be 'root:root'
        $certEntry.Permissions | Should -Be '0600'
        $keyEntry.Owner | Should -Be 'root:root'
        $keyEntry.Permissions | Should -Be '0600'

        $expectedMockLf = ([System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'infra' 'sidecar-vm' 'mock_responder.py'), [System.Text.UTF8Encoding]::new($false))).Replace("`r`n", "`n").TrimEnd("`n") + "`n"
        $mockEntry.Content | Should -Be $expectedMockLf
        $caEntry.Content | Should -Be $pems.CaPemLf
        $certEntry.Content | Should -Be $pems.SidecarCertLf
        $keyEntry.Content | Should -Be $pems.SidecarKeyLf

        $manifestEntry.Content.EndsWith("`n") | Should -BeTrue
        $manifestEntry.Content.EndsWith("`n`n") | Should -BeFalse
        (Get-Utf8Sha256HexLocal -Text $manifestEntry.Content) | Should -Be $res1.ManifestSha256

        $manifestLines = $manifestEntry.Content.TrimEnd("`n").Split([char]"`n")
        $manifestLines.Count | Should -Be 4
        $manifestLines[0] | Should -Match '^[0-9a-f]{64}  /etc/systemd/system/avdbm-browser-mock\.service$'
        $manifestLines[1] | Should -Match '^[0-9a-f]{64}  /etc/systemd/system/avdbm-mock-responder\.service$'
        $manifestLines[2] | Should -Match '^[0-9a-f]{64}  mock_responder\.py$'
        $manifestLines[3] | Should -Match '^[0-9a-f]{64}  verify_offline_boot\.sh$'

        $actualHashes = @{
            '/etc/systemd/system/avdbm-browser-mock.service'  = (Get-Utf8Sha256HexLocal -Text $browserSvcEntry.Content)
            '/etc/systemd/system/avdbm-mock-responder.service' = (Get-Utf8Sha256HexLocal -Text $mtlsSvcEntry.Content)
            'mock_responder.py'                               = (Get-Utf8Sha256HexLocal -Text $mockEntry.Content)
            'verify_offline_boot.sh'                          = (Get-Utf8Sha256HexLocal -Text $verifyEntry.Content)
        }
        foreach ($line in $manifestLines) {
            $parts = $line -split '  ', 2
            $parts[0] | Should -Be $actualHashes[$parts[1]]
        }
    }

    It 'Packages opt-in -EnableBrowserMock with distinct cert/SPKI checks, 0600 browser secrets, and custom port manifest parity' {
        $pemDir = Join-Path $TestDrive 'pems-browser'
        $pems = New-SidecarTestPemBundle -OutDir $pemDir -UseCrLf

        $browserOut = & $script:PackagerScript `
            -CaCertificatePath $pems.CaCertPath `
            -SidecarCertificatePath $pems.SidecarCertPath `
            -SidecarKeyPath $pems.SidecarKeyPath `
            -EnableBrowserMock `
            -BrowserPort 8445 `
            -BrowserCertificatePath $pems.BrowserCertPath `
            -BrowserKeyPath $pems.BrowserKeyPath

        $browserOut.Base64ByteLength | Should -BeLessThan 65536
        $browserOut.BrowserMockEnabled | Should -BeTrue
        $browserOut.BrowserPort | Should -Be 8445

        $decodedYaml = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($browserOut.CustomDataBase64))
        $decodedYaml | Should -Match '\[systemctl, enable, --now, avdbm-browser-mock\.service\]'

        $bCertEntry = Get-WriteFileEntryFromCloudInit -YamlText $decodedYaml -TargetPath '/etc/avdbm/browser-secrets/browser.crt'
        $bKeyEntry = Get-WriteFileEntryFromCloudInit -YamlText $decodedYaml -TargetPath '/etc/avdbm/browser-secrets/browser.key'
        $bSvcEntry = Get-WriteFileEntryFromCloudInit -YamlText $decodedYaml -TargetPath '/etc/systemd/system/avdbm-browser-mock.service'
        $manifestEntry = Get-WriteFileEntryFromCloudInit -YamlText $decodedYaml -TargetPath '/opt/avdbm/manifest.sha256'

        $bCertEntry.Owner | Should -Be 'root:root'
        $bCertEntry.Permissions | Should -Be '0600'
        $bCertEntry.Content | Should -Be $pems.BrowserCertLf
        $bKeyEntry.Owner | Should -Be 'root:root'
        $bKeyEntry.Permissions | Should -Be '0600'
        $bKeyEntry.Content | Should -Be $pems.BrowserKeyLf
        $bSvcEntry.Content | Should -Match '--browser-port 8445\b'
        $bSvcEntry.Content | Should -Not -Match '--browser-port 443\b'

        $expectedSvcHash = Get-Utf8Sha256HexLocal -Text $bSvcEntry.Content
        $manifestLines = $manifestEntry.Content.TrimEnd("`n").Split([char]"`n")
        $manifestLines[0] | Should -Be "$expectedSvcHash  /etc/systemd/system/avdbm-browser-mock.service"

        # Fail closed on missing browser cert/key, port collision, identical thumbprint, and identical SPKI
        {
            & $script:PackagerScript -CaCertificatePath $pems.CaCertPath -SidecarCertificatePath $pems.SidecarCertPath -SidecarKeyPath $pems.SidecarKeyPath -EnableBrowserMock
        } | Should -Throw '*BrowserCertificatePath*'

        foreach ($badPort in @(8443, 8444)) {
            {
                & $script:PackagerScript -CaCertificatePath $pems.CaCertPath -SidecarCertificatePath $pems.SidecarCertPath -SidecarKeyPath $pems.SidecarKeyPath `
                    -EnableBrowserMock -BrowserPort $badPort -BrowserCertificatePath $pems.BrowserCertPath -BrowserKeyPath $pems.BrowserKeyPath
            } | Should -Throw '*collide*'
        }

        $dupCert = Join-Path $pemDir 'dup-sidecar.crt'
        Copy-Item -LiteralPath $pems.SidecarCertPath -Destination $dupCert
        {
            & $script:PackagerScript -CaCertificatePath $pems.CaCertPath -SidecarCertificatePath $pems.SidecarCertPath -SidecarKeyPath $pems.SidecarKeyPath `
                -EnableBrowserMock -BrowserCertificatePath $dupCert -BrowserKeyPath $pems.BrowserKeyPath
        } | Should -Throw '*thumbprint*'

        {
            & $script:PackagerScript -CaCertificatePath $pems.CaCertPath -SidecarCertificatePath $pems.SidecarCertPath -SidecarKeyPath $pems.SidecarKeyPath `
                -EnableBrowserMock -BrowserCertificatePath $pems.ReusedSpkiCertPath -BrowserKeyPath $pems.BrowserKeyPath
        } | Should -Throw '*SPKI*'
    }

    It 'Fails closed on PRIVATE KEY in cert, missing PRIVATE KEY in key, >= 64 KiB budget, and reparse points' {
        $pemDir = Join-Path $TestDrive 'pems-neg'
        $pems = New-SidecarTestPemBundle -OutDir $pemDir
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)

        # Private key placed inside ca.crt / sidecar.crt must fail closed
        $badCa = Join-Path $pemDir 'bad-ca.crt'
        [System.IO.File]::WriteAllText($badCa, $pems.SidecarKeyLf, $utf8NoBom)
        {
            & $script:PackagerScript -CaCertificatePath $badCa -SidecarCertificatePath $pems.SidecarCertPath -SidecarKeyPath $pems.SidecarKeyPath
        } | Should -Throw '*PRIVATE KEY*'

        $badCert = Join-Path $pemDir 'bad-sidecar.crt'
        [System.IO.File]::WriteAllText($badCert, ($pems.SidecarCertLf + $pems.SidecarKeyLf), $utf8NoBom)
        {
            & $script:PackagerScript -CaCertificatePath $pems.CaCertPath -SidecarCertificatePath $badCert -SidecarKeyPath $pems.SidecarKeyPath
        } | Should -Throw '*PRIVATE KEY*'

        # Public cert / non-key placed inside sidecar.key must fail closed
        $badKey = Join-Path $pemDir 'bad-sidecar.key'
        [System.IO.File]::WriteAllText($badKey, $pems.SidecarCertLf, $utf8NoBom)
        {
            & $script:PackagerScript -CaCertificatePath $pems.CaCertPath -SidecarCertificatePath $pems.SidecarCertPath -SidecarKeyPath $badKey
        } | Should -Throw '*private key*'

        # Oversized mock_responder.py pushing customDataBase64 >= 65536 bytes must fail closed
        $hugeMock = Join-Path $pemDir 'huge_mock_responder.py'
        $padding = ('# ' + ('A' * 120) + "`n") * 420
        [System.IO.File]::WriteAllText($hugeMock, ("# oversized test payload`n" + $padding), $utf8NoBom)
        {
            & $script:PackagerScript -CaCertificatePath $pems.CaCertPath -SidecarCertificatePath $pems.SidecarCertPath -SidecarKeyPath $pems.SidecarKeyPath -MockResponderPath $hugeMock
        } | Should -Throw '*64 KiB*'

        if ($IsWindows) {
            $juncTarget = Join-Path $TestDrive 'sc-junc-target'
            $juncDir = Join-Path $TestDrive 'sc-junc-dir'
            $null = New-Item -ItemType Directory -Path $juncTarget -Force
            Copy-Item -LiteralPath $pems.CaCertPath -Destination (Join-Path $juncTarget 'ca.crt')
            $null = & cmd /c mklink /J "`"$juncDir`"" "`"$juncTarget`""
            {
                & $script:PackagerScript -CaCertificatePath (Join-Path $juncDir 'ca.crt') -SidecarCertificatePath $pems.SidecarCertPath -SidecarKeyPath $pems.SidecarKeyPath
            } | Should -Throw '*reparse*'

            {
                & $script:PackagerScript -CaCertificatePath $pems.CaCertPath -SidecarCertificatePath $pems.SidecarCertPath -SidecarKeyPath $pems.SidecarKeyPath -OutputPath (Join-Path $juncDir 'out.b64')
            } | Should -Throw '*reparse*'
        }
    }

    It 'Refreshes commercial centralus Standard_B2s retail price to 0.0499 in runner-retail-prices.snapshot.json' {
        $snapPath = Join-Path $script:RepoRoot 'contracts' 'runner-retail-prices.snapshot.json'
        $snap = Get-Content -LiteralPath $snapPath -Raw | ConvertFrom-Json -DateKind String
        $snap.pricedAtUtc | Should -Be '2026-12-27T00:00:00Z'
        $row = @($snap.items | Where-Object { $_.cloud -eq 'commercial' -and $_.region -eq 'centralus' -and $_.meterKey -eq 'vm:Standard_B2s' })
        $row.Count | Should -Be 1
        [double]$row[0].retailPrice | Should -Be 0.0499
    }

    It 'Enforces strict ASCII, UTF-8 no BOM, AST validity, and .PARAMETER help parity on packager and tests' {
        foreach ($filePath in @($script:PackagerScript, $script:SelfTestPath)) {
            Test-Path -LiteralPath $filePath -PathType Leaf | Should -BeTrue
            $bytes = [System.IO.File]::ReadAllBytes($filePath)
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $hasBom | Should -BeFalse -Because "UTF-8 BOM prohibited in $filePath"

            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            ($text -match '[^\x00-\x7F]') | Should -BeFalse -Because "Non-ASCII char prohibited in $filePath"
            ($text -match ('\bInvoke-' + 'Expression\b')) | Should -BeFalse -Because "Dynamic evaluation prohibited in $filePath"

            $winUserPrefix = ('C:' + [char]92 + 'Users' + [char]92)
            ($text -match [regex]::Escape($winUserPrefix)) | Should -BeFalse -Because "Local user path prohibited in $filePath"

            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($filePath, [ref]$tokens, [ref]$errors)
            @($errors).Count | Should -Be 0 -Because "AST error in $filePath"

            $headerEnd = if ($ast.ParamBlock) { $ast.ParamBlock.Extent.StartOffset } else { $ast.Extent.Text.Length }
            $headerText = $ast.Extent.Text.Substring(0, $headerEnd)
            ($headerText -match '(?m)^[ \t]*#[^\r\n]*\r?\n[ \t]*<#') | Should -BeFalse -Because "Blank line required before <# in $filePath"

            if ($filePath -ne $script:SelfTestPath) {
                $help = Get-Help -Name $filePath -Full
                $synopsis = if ($help.PSObject.Properties['Synopsis'] -and $help.Synopsis) { "$($help.Synopsis)".Trim() } else { '' }
                $synopsis | Should -Not -BeNullOrEmpty -Because "Missing .SYNOPSIS in $filePath"
                $synopsis | Should -Not -Match '\.ps1(\s|$)' -Because "Unparsed .SYNOPSIS in $filePath"

                $declared = @()
                if ($ast.ParamBlock -and $ast.ParamBlock.Parameters) {
                    $declared = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
                }
                $rawDocParams = @([regex]::Matches($headerText, '(?im)^\s*\.PARAMETER\s+([A-Za-z0-9_]+)') | ForEach-Object { $_.Groups[1].Value })
                foreach ($name in $declared) {
                    ($rawDocParams -contains $name) | Should -BeTrue -Because "Missing .PARAMETER $name in $filePath"
                }
                foreach ($docParam in $rawDocParams) {
                    ($declared -contains $docParam) | Should -BeTrue -Because "Orphaned .PARAMETER $docParam in $filePath"
                }
            }
        }
    }
}
