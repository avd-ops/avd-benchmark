#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:CaScript = Join-Path $script:RepoRoot 'scripts' 'mtls' 'New-AvdBatchCertificateAuthority.ps1'
    $script:LeafScript = Join-Path $script:RepoRoot 'scripts' 'mtls' 'Request-AvdBatchLeafCertificate.ps1'
    $script:HostEnrollScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Enroll-AvdAutomatedHostMtls.ps1'
    $script:SelfTestPath = $PSCommandPath

    function script:New-MockKeyVaultState {
        param(
            [string]$VaultUri = 'https://kv-bm-test.vault.azure.net',
            [string]$CertName = 'avdbm-batch-root-ca',
            [bool]$IncludeCaSki = $true,
            [bool]$ForceHighBitSignature = $false,
            [bool]$CorruptSignature = $false,
            [int]$OverrideSignatureLength = 0,
            [string]$OverrideKid = ''
        )
        $caKey = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $caReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=avdbm-batch-ca.b20261227-0100',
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
        if ($IncludeCaSki) {
            $caReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($caReq.PublicKey, $false)
            )
        }
        $now = [DateTimeOffset]::UtcNow
        $caCert = $caReq.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays(35))
        $caCerB64 = [System.Convert]::ToBase64String($caCert.RawData)
        $caPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $caCert.RawData))
        $kid = if (-not [string]::IsNullOrWhiteSpace($OverrideKid)) { $OverrideKid } else { "$VaultUri/keys/$CertName/v1" }

        $state = [pscustomobject]@{
            VaultUri                  = $VaultUri
            CertName                  = $CertName
            Kid                       = $kid
            CaKey                     = $caKey
            CaCert                    = $caCert
            CaCerBase64               = $caCerB64
            CaPem                     = $caPem
            CreateCalls               = 0
            KeyCreateCalls            = 0
            SecretPutCalls            = 0
            SecretGetCalls            = 0
            PendingCalls              = 0
            CertGetCalls              = 0
            SignCalls                 = 0
            StoredPublicSecret        = $null
            LastCreateBody            = $null
            LastKeyCreateBody         = $null
            LastSecretPutBody         = $null
            LastSignBody              = $null
            SeenUris                  = [System.Collections.Generic.List[string]]::new()
            ForceHighBitSignature     = $ForceHighBitSignature
            CorruptSignature          = $CorruptSignature
            OverrideSignatureLength   = $OverrideSignatureLength
        }

        $requester = {
            param($Method, $Uri, $Headers, $Body)
            $state.SeenUris.Add("$Method $Uri")
            if ($Headers['Authorization'] -notlike 'Bearer *') {
                throw "Missing bearer token on request to $Uri"
            }

            if ($Method -eq 'Post' -and $Uri -match '/keys/[^/]+/create\?api-version=7\.4$') {
                $state.KeyCreateCalls++
                $parsed = $Body | ConvertFrom-Json -AsHashtable
                $state.LastKeyCreateBody = $parsed
                if ($parsed.kty -ne 'EC' -or $parsed.crv -ne 'P-256') {
                    throw "Expected EC P-256 key creation, got $($parsed.kty)/$($parsed.crv)"
                }
                if ($parsed.attributes.exportable -ne $false) {
                    throw 'CA key attributes.exportable must be false'
                }
                if ($parsed.key_ops -notcontains 'sign') {
                    throw 'CA key key_ops must contain sign'
                }
                $ecParams = $state.CaKey.ExportParameters($false)
                $xB64 = ([System.Convert]::ToBase64String($ecParams.Q.X)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
                $yB64 = ([System.Convert]::ToBase64String($ecParams.Q.Y)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
                return [pscustomobject]@{
                    key = [pscustomobject]@{
                        kid     = $state.Kid
                        kty     = 'EC'
                        crv     = 'P-256'
                        key_ops = @('sign', 'verify')
                        x       = $xB64
                        y       = $yB64
                    }
                    attributes = [pscustomobject]@{
                        enabled    = $true
                        exportable = $false
                    }
                }
            }
            if ($Method -eq 'Put' -and $Uri -match '/secrets/[^/]+-public\?api-version=7\.4$') {
                $state.SecretPutCalls++
                $parsed = $Body | ConvertFrom-Json -AsHashtable
                $state.LastSecretPutBody = $parsed
                if ([string]$parsed.value -match 'PRIVATE KEY') {
                    throw 'Public CA secret must never contain private key material'
                }
                $meta = [string]$parsed.value | ConvertFrom-Json -AsHashtable
                if ([string]::IsNullOrWhiteSpace([string]$meta.cer) -or [string]::IsNullOrWhiteSpace([string]$meta.kid)) {
                    throw 'Public CA secret value JSON must contain cer and kid'
                }
                $state.StoredPublicSecret = [string]$parsed.value
                return [pscustomobject]@{
                    id    = $Uri
                    value = $state.StoredPublicSecret
                }
            }
            if ($Method -eq 'Get' -and $Uri -match '/secrets/[^/]+-public\?api-version=7\.4$') {
                $state.SecretGetCalls++
                if (-not [string]::IsNullOrWhiteSpace($state.StoredPublicSecret)) {
                    return [pscustomobject]@{
                        value = $state.StoredPublicSecret
                    }
                }
                throw "404 Not Found: $Uri"
            }
            if ($Method -eq 'Post' -and $Uri -match '/certificates/[^/]+/create\?api-version=7\.4$') {
                $state.CreateCalls++
                $state.LastCreateBody = $Body | ConvertFrom-Json -AsHashtable
                if ($state.LastCreateBody.policy.key_props.exportable -ne $false) {
                    throw 'CA key_props.exportable must be false'
                }
                return [pscustomobject]@{
                    status = 'inProgress'
                    id     = "$VaultUri/certificates/$CertName/pending"
                }
            }
            if ($Method -eq 'Get' -and $Uri -match '/certificates/[^/]+/pending\?api-version=7\.4$') {
                $state.PendingCalls++
                if ($state.PendingCalls -eq 1) {
                    return [pscustomobject]@{ status = 'inProgress' }
                }
                return [pscustomobject]@{ status = 'completed' }
            }
            if ($Method -eq 'Get' -and $Uri -match '/certificates/[^/?]+\?api-version=7\.4$') {
                $state.CertGetCalls++
                return [pscustomobject]@{
                    cer = $state.CaCerBase64
                    kid = $state.Kid
                }
            }
            if ($Method -eq 'Post' -and $Uri -match '/keys/[^/]+/[^/]+/sign\?api-version=7\.4$') {
                $state.SignCalls++
                $parsedBody = $Body | ConvertFrom-Json -AsHashtable
                $state.LastSignBody = $parsedBody
                if ($parsedBody.alg -ne 'ES256') {
                    throw "Unexpected signing algorithm: $($parsedBody.alg)"
                }
                $b64 = ([string]$parsedBody.value).Replace('-', '+').Replace('_', '/')
                switch ($b64.Length % 4) {
                    2 { $b64 += '==' }
                    3 { $b64 += '=' }
                }
                $digest = [System.Convert]::FromBase64String($b64)
                if ($digest.Length -ne 32) {
                    throw "Expected 32-byte SHA-256 digest, got $($digest.Length)"
                }

                if ($state.OverrideSignatureLength -gt 0) {
                    $badBytes = [byte[]]::new($state.OverrideSignatureLength)
                    $b64UrlBad = ([System.Convert]::ToBase64String($badBytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
                    return [pscustomobject]@{ kid = $state.Kid; value = $b64UrlBad }
                }

                $p1363 = $state.CaKey.SignHash($digest)
                if ($state.ForceHighBitSignature) {
                    for ($try = 0; $try -lt 64; $try++) {
                        if (($p1363[0] -band 0x80) -ne 0 -and ($p1363[32] -band 0x80) -ne 0) {
                            break
                        }
                        $p1363 = $state.CaKey.SignHash($digest)
                    }
                }
                if ($state.CorruptSignature) {
                    $p1363[0] = $p1363[0] -bxor 0xFF
                }
                $sigB64Url = ([System.Convert]::ToBase64String($p1363)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
                return [pscustomobject]@{
                    kid   = $state.Kid
                    value = $sigB64Url
                }
            }
            throw "Unexpected mock Key Vault HTTP call: $Method $Uri"
        }.GetNewClosure()

        $state | Add-Member -NotePropertyName Requester -NotePropertyValue $requester
        return $state
    }

    function script:Assert-LeafVerifiedByCustomRoot {
        param(
            [Parameter(Mandatory)][string]$LeafCertPath,
            [Parameter(Mandatory)][string]$CaCertPath
        )
        $leafPem = Get-Content -LiteralPath $LeafCertPath -Raw -Encoding utf8
        $caPem = Get-Content -LiteralPath $CaCertPath -Raw -Encoding utf8
        $leaf = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($leafPem)
        $ca = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($caPem)
        try {
            $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
            try {
                $chain.ChainPolicy.TrustMode = [System.Security.Cryptography.X509Certificates.X509ChainTrustMode]::CustomRootTrust
                $null = $chain.ChainPolicy.CustomTrustStore.Add($ca)
                $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                $ok = $chain.Build($leaf)
                $ok | Should -BeTrue -Because ("Chain status: " + (($chain.ChainStatus | ForEach-Object { $_.StatusInformation }) -join '; '))
            }
            finally {
                $chain.Dispose()
            }

            $bc = @($leaf.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })[0]
            $bc | Should -Not -BeNullOrEmpty
            ([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$bc).CertificateAuthority | Should -BeFalse

            $ku = @($leaf.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.15' })[0]
            $ku | Should -Not -BeNullOrEmpty
            (([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]$ku).KeyUsages -band [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature) | Should -Not -Be 0

            $akiExt = @($leaf.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.35' })[0]
            $akiExt | Should -Not -BeNullOrEmpty
            $parsedAki = [System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::new($akiExt.RawData, $false)
            $caHasSki = @($ca.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.14' }).Count -gt 0
            if ($caHasSki) {
                $parsedAki.KeyIdentifier | Should -Not -BeNullOrEmpty
            }
            else {
                $parsedAki.NamedIssuer | Should -Not -BeNullOrEmpty
                $parsedAki.SerialNumber | Should -Not -BeNullOrEmpty
            }

            $serialBigEndian = $leaf.GetSerialNumber()
            [Array]::Reverse($serialBigEndian)
            ($serialBigEndian[0] -band 0x80) | Should -Be 0
        }
        finally {
            $ca.Dispose()
            $leaf.Dispose()
        }
    }
}

Describe '1. Key Vault REST API v7.4 Compliance & SSRF Guards' {
    It 'Contains zero /certificates/.../sign endpoints in CA and enrollment scripts' {
        foreach ($path in @($script:CaScript, $script:LeafScript, $script:HostEnrollScript)) {
            $raw = Get-Content -LiteralPath $path -Raw -Encoding utf8
            $raw | Should -Not -Match '/certificates/[^"''`\s]*/sign' -Because "Legacy non-existent Key Vault certificate sign endpoint must be removed from $path"
        }
    }

    It 'Rejects non-HTTPS EnrollmentEndpoint before sending bearer token' {
        $tracker = @{ TokenSent = $false }
        $secretsDir = Join-Path $TestDrive 'ssrf-http-enroll'
        $rejectReq = { param($m, $u, $h, $b) $tracker.TokenSent = $true; throw 'Should not reach network' }.GetNewClosure()
        {
            & $script:LeafScript -BatchId 'b20261227-0100' -Role 'driver' -KeyVaultName 'kv-bm-test' `
                -SecretsRoot $secretsDir -EnrollmentEndpoint 'http://ca.contoso.local/enroll' `
                -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                -ImdsTokenFetcher { return 'mock-token' } `
                -HttpRequester $rejectReq
        } | Should -Throw '*non-HTTPS*'
        $tracker.TokenSent | Should -BeFalse

        $hostSecrets = Join-Path $TestDrive 'ssrf-http-host'
        {
            & $script:HostEnrollScript -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' `
                -SecretsRoot $hostSecrets -EnrollmentEndpoint 'http://ca.contoso.local/enroll' `
                -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                -ImdsTokenFetcher { return 'mock-token' } `
                -HttpRequester $rejectReq
        } | Should -Throw '*non-HTTPS*'
        $tracker.TokenSent | Should -BeFalse
    }

    It 'Rejects Key Vault kid with mismatched host or non-HTTPS scheme before POST {kid}/sign' {
        foreach ($badKid in @(
            'http://kv-bm-test.vault.azure.net/keys/avdbm-batch-root-ca/v1',
            'https://attacker.contoso.com/keys/avdbm-batch-root-ca/v1'
        )) {
            $kv = New-MockKeyVaultState -OverrideKid $badKid
            try {
                $secretsDir = Join-Path $TestDrive ("ssrf-kid-" + [guid]::NewGuid().ToString('N'))
                {
                    & $script:LeafScript -BatchId 'b20261227-0100' -Role 'driver' -KeyVaultName 'kv-bm-test' `
                        -SecretsRoot $secretsDir `
                        -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                        -ImdsTokenFetcher { return 'mock-mi-token' } `
                        -HttpRequester $kv.Requester
                } | Should -Throw
                $kv.SignCalls | Should -Be 0

                $hostDir = Join-Path $TestDrive ("ssrf-host-kid-" + [guid]::NewGuid().ToString('N'))
                {
                    & $script:HostEnrollScript -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' `
                        -SecretsRoot $hostDir `
                        -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                        -ImdsTokenFetcher { return 'mock-mi-token' } `
                        -HttpRequester $kv.Requester
                } | Should -Throw
                $kv.SignCalls | Should -Be 0
            }
            finally {
                $kv.CaCert.Dispose()
                $kv.CaKey.Dispose()
            }
        }
    }
}

Describe '2. New-AvdBatchCertificateAuthority.ps1 Key-Backed REST Protocol' {
    It 'Creates non-exportable EC P-256 key-backed CA:TRUE root CA, stores public metadata secret, and signs CSR via POST {kid}/sign?api-version=7.4' {
        $kv = New-MockKeyVaultState
        try {
            $caRes = & $script:CaScript -Action CreateCA -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' `
                -PlannedCeilingHours 2.5 -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester

            $caRes.Exportable | Should -BeFalse
            $caRes.CaKeyId | Should -Be 'https://kv-bm-test.vault.azure.net/keys/avdbm-batch-root-ca/v1'
            $null -eq $caRes.CaPrivateKeyPem | Should -BeTrue
            $kv.KeyCreateCalls | Should -Be 1
            $kv.CreateCalls | Should -Be 0
            $kv.SecretPutCalls | Should -Be 1
            $kv.SignCalls | Should -Be 1

            $caCertObj = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($caRes.CaCertificatePem)
            try {
                $caBc = @($caCertObj.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })[0]
                $caBc | Should -Not -BeNullOrEmpty
                $caBcExt = [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$caBc
                $caBcExt.CertificateAuthority | Should -BeTrue
                $caBcExt.HasPathLengthConstraint | Should -BeTrue
                $caBcExt.PathLengthConstraint | Should -Be 0
            }
            finally {
                $caCertObj.Dispose()
            }

            $leafKey = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
            try {
                $csrReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                    'CN=driver-01.b20261227-0100', $leafKey, [System.Security.Cryptography.HashAlgorithmName]::SHA256
                )
                $san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
                $san.AddDnsName('driver.b20261227-0100.avdbm.local')
                $san.AddUri([Uri]'urn:avdbm:role:driver:b20261227-0100')
                $csrReq.CertificateExtensions.Add($san.Build())
                $eku = [System.Security.Cryptography.OidCollection]::new()
                foreach ($oid in @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.61111.1.1')) {
                    [void]$eku.Add([System.Security.Cryptography.Oid]::new($oid))
                }
                $csrReq.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $false))
                $csrPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE REQUEST', $csrReq.CreateSigningRequest()))

                $signed = & $script:CaScript -Action SignCsr -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' `
                    -TargetRole 'driver' -CsrPem $csrPem -PlannedCeilingHours 2.5 `
                    -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester

                $kv.SecretGetCalls | Should -Be 1
                $kv.CertGetCalls | Should -Be 0
                $kv.SignCalls | Should -Be 2

                $tmpDir = Join-Path $TestDrive 'ca-sign-verify'
                New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
                $leafPath = Join-Path $tmpDir 'driver.crt'
                $caPath = Join-Path $tmpDir 'ca.crt'
                [System.IO.File]::WriteAllText($leafPath, $signed.LeafCertificatePem, [System.Text.UTF8Encoding]::new($false))
                [System.IO.File]::WriteAllText($caPath, $signed.CaCertificatePem, [System.Text.UTF8Encoding]::new($false))
                Assert-LeafVerifiedByCustomRoot -LeafCertPath $leafPath -CaCertPath $caPath

                # Leaf and host enroll scripts read the public CA metadata secret first
                $leafDir = Join-Path $TestDrive 'ca-secret-leaf'
                $leafRes = & $script:LeafScript -BatchId 'b20261227-0100' -Role 'sidecar' -HostId 'sc-01' `
                    -KeyVaultName 'kv-bm-test' -SecretsRoot $leafDir -PlannedCeilingHours 2.5 `
                    -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
                $leafRes.EnrollmentUri | Should -Be 'https://kv-bm-test.vault.azure.net/secrets/avdbm-batch-root-ca-public?api-version=7.4'
                Assert-LeafVerifiedByCustomRoot -LeafCertPath $leafRes.CertificatePath -CaCertPath $leafRes.CaCertificatePath

                $hostDir = Join-Path $TestDrive 'ca-secret-host'
                $hostRes = & $script:HostEnrollScript -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut-01' `
                    -SecretsRoot $hostDir -CloudProfile 'commercial' -PlannedCeilingHours 2.5 `
                    -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
                $hostRes.Enrolled | Should -BeTrue
                Assert-LeafVerifiedByCustomRoot -LeafCertPath $hostRes.CertificatePath -CaCertPath $hostRes.CaCertificatePath
                $kv.CertGetCalls | Should -Be 0

                # Reject CSR requesting CA=true
                $badReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                    'CN=driver-01.b20261227-0100', $leafKey, [System.Security.Cryptography.HashAlgorithmName]::SHA256
                )
                $badReq.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
                $badReq.CertificateExtensions.Add($san.Build())
                $badReq.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $false))
                $badPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE REQUEST', $badReq.CreateSigningRequest()))
                {
                    & $script:CaScript -Action SignCsr -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' `
                        -TargetRole 'driver' -CsrPem $badPem -CaKeyId $caRes.CaKeyId -CaCertificatePem $caRes.CaCertificatePem `
                        -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
                } | Should -Throw '*CA=true*'
            }
            finally {
                $leafKey.Dispose()
            }
        }
        finally {
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
        }
    }

    It 'Rejects non-64-byte P1363 signatures and tampered Key Vault signatures' {
        $badLenKv = New-MockKeyVaultState -OverrideSignatureLength 63
        try {
            $secDir = Join-Path $TestDrive 'bad-len-leaf'
            {
                & $script:LeafScript -BatchId 'b20261227-0100' -Role 'driver' -KeyVaultName 'kv-bm-test' `
                    -SecretsRoot $secDir -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                    -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $badLenKv.Requester
            } | Should -Throw '*64-byte*'
        }
        finally {
            $badLenKv.CaCert.Dispose()
            $badLenKv.CaKey.Dispose()
        }

        $corruptKv = New-MockKeyVaultState -CorruptSignature $true
        try {
            $secDir2 = Join-Path $TestDrive 'corrupt-sig-leaf'
            {
                & $script:LeafScript -BatchId 'b20261227-0100' -Role 'driver' -KeyVaultName 'kv-bm-test' `
                    -SecretsRoot $secDir2 -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                    -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $corruptKv.Requester
            } | Should -Throw '*cryptographic verification*'
        }
        finally {
            $corruptKv.CaCert.Dispose()
            $corruptKv.CaKey.Dispose()
        }

        $highBitKv = New-MockKeyVaultState -ForceHighBitSignature $true
        try {
            $secDir3 = Join-Path $TestDrive 'highbit-sig-leaf'
            $hbRes = & $script:LeafScript -BatchId 'b20261227-0100' -Role 'driver' -KeyVaultName 'kv-bm-test' `
                -SecretsRoot $secDir3 -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $highBitKv.Requester
            Assert-LeafVerifiedByCustomRoot -LeafCertPath $hbRes.CertificatePath -CaCertPath $hbRes.CaCertificatePath
        }
        finally {
            $highBitKv.CaCert.Dispose()
            $highBitKv.CaKey.Dispose()
        }
    }
}

Describe '3. Request-AvdBatchLeafCertificate.ps1 Key Vault & Controller-CA Paths' {
    It 'Enrolls driver, sut, and sidecar via default Key Vault key-backed REST path and passes X509Chain CustomRootTrust' {
        $kv = New-MockKeyVaultState
        try {
            foreach ($role in @('driver', 'sut', 'sidecar')) {
                $secretsDir = Join-Path $TestDrive "kv-leaf-$role"
                $res = & $script:LeafScript -BatchId 'b20261227-0100' -Role $role -HostId "$role-01" `
                    -KeyVaultName 'kv-bm-test' -CloudProfile 'commercial' -SecretsRoot $secretsDir -PlannedCeilingHours 3.0 `
                    -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                    -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester

                $res.Role | Should -Be $role
                $res.EnrollmentUri | Should -Be 'https://kv-bm-test.vault.azure.net/certificates/avdbm-batch-root-ca?api-version=7.4'
                Assert-LeafVerifiedByCustomRoot -LeafCertPath $res.CertificatePath -CaCertPath $res.CaCertificatePath
            }
            $kv.SignCalls | Should -Be 3
        }
        finally {
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
        }
    }

    It 'Falls back to IssuerAndSerialNumber AKI when CA certificate has no SubjectKeyIdentifier' {
        $kvNoSki = New-MockKeyVaultState -IncludeCaSki $false
        try {
            $secretsDir = Join-Path $TestDrive 'kv-leaf-no-ski'
            $res = & $script:LeafScript -BatchId 'b20261227-0100' -Role 'sut' -HostId 'sut-noski' `
                -KeyVaultName 'kv-bm-test' -SecretsRoot $secretsDir `
                -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kvNoSki.Requester

            Assert-LeafVerifiedByCustomRoot -LeafCertPath $res.CertificatePath -CaCertPath $res.CaCertificatePath
        }
        finally {
            $kvNoSki.CaCert.Dispose()
            $kvNoSki.CaKey.Dispose()
        }
    }

    It 'Enrolls via custom HTTPS controller-CA -EnrollmentEndpoint' {
        $kv = New-MockKeyVaultState
        $caScriptPath = $script:CaScript
        try {
            $ctrlRequester = {
                param($Method, $Uri, $Headers, $Body)
                if ($Method -ne 'Post') { throw "Expected Post, got $Method" }
                if ($Uri -ne 'https://ca-controller.contoso.local/v1/enroll') { throw "Unexpected URI $Uri" }
                if ($Headers['Authorization'] -ne 'Bearer mock-mi-token') { throw 'Missing bearer token' }
                $reqObj = $Body | ConvertFrom-Json -AsHashtable
                return & $caScriptPath -Action SignCsr -BatchId $reqObj.batchId -TargetRole $reqObj.role `
                    -CsrPem $reqObj.csrPem -PlannedCeilingHours $reqObj.leafTtlHours -KeyVaultName 'kv-bm-test' `
                    -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
            }.GetNewClosure()
            $secretsDir = Join-Path $TestDrive 'ctrl-leaf'
            $res = & $script:LeafScript -BatchId 'b20261227-0100' -Role 'sidecar' -HostId 'sc-01' `
                -KeyVaultName 'kv-bm-test' -SecretsRoot $secretsDir -EnrollmentEndpoint 'https://ca-controller.contoso.local/v1/enroll' `
                -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $ctrlRequester

            $res.EnrollmentUri | Should -Be 'https://ca-controller.contoso.local/v1/enroll'
            Assert-LeafVerifiedByCustomRoot -LeafCertPath $res.CertificatePath -CaCertPath $res.CaCertificatePath
        }
        finally {
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
        }
    }
}

Describe '4. Enroll-AvdAutomatedHostMtls.ps1 Key Vault, Controller-CA & PS 5.1 Smoke' {
    It 'Enrolls SUT host via default Key Vault key-backed REST path and verifies leaf signature & local EC point' {
        $kv = New-MockKeyVaultState
        try {
            $secretsDir = Join-Path $TestDrive 'host-kv-default'
            $res = & $script:HostEnrollScript -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut-01' `
                -SecretsRoot $secretsDir -CloudProfile 'commercial' -PlannedCeilingHours 4 `
                -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester

            $res.Enrolled | Should -BeTrue
            $kv.CertGetCalls | Should -Be 1
            $kv.SignCalls | Should -Be 1
            Assert-LeafVerifiedByCustomRoot -LeafCertPath $res.CertificatePath -CaCertPath $res.CaCertificatePath
        }
        finally {
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
        }
    }

    It 'Enrolls SUT host via HTTPS controller-CA -EnrollmentEndpoint' {
        $kv = New-MockKeyVaultState
        $caScriptPath = $script:CaScript
        try {
            $ctrlRequester = {
                param($Method, $Uri, $Headers, $Body)
                if ($Method -ne 'Post') { throw "Expected Post, got $Method" }
                if ($Uri -ne 'https://ca-controller.contoso.local/v1/enroll') { throw "Unexpected URI $Uri" }
                $reqObj = $Body | ConvertFrom-Json -AsHashtable
                return & $caScriptPath -Action SignCsr -BatchId $reqObj.batchId -TargetRole $reqObj.role `
                    -CsrPem $reqObj.csrPem -PlannedCeilingHours $reqObj.leafTtlHours -KeyVaultName 'kv-bm-test' `
                    -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
            }.GetNewClosure()
            $secretsDir = Join-Path $TestDrive 'host-ctrl-ca'
            $res = & $script:HostEnrollScript -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut-02' `
                -SecretsRoot $secretsDir -EnrollmentEndpoint 'https://ca-controller.contoso.local/v1/enroll' `
                -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $ctrlRequester

            $res.Enrolled | Should -BeTrue
            Assert-LeafVerifiedByCustomRoot -LeafCertPath $res.CertificatePath -CaCertPath $res.CaCertificatePath
        }
        finally {
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
        }
    }

    It 'Runs end-to-end under Windows PowerShell 5.1 (powershell.exe) with public secret, fallback, and without CA SKI' -Skip:(-not $IsWindows) {
        $ps51 = Get-Command powershell.exe -ErrorAction SilentlyContinue
        $ps51 | Should -Not -BeNullOrEmpty

        foreach ($case in @(
            @{ Name = 'ski-secret'; WithSki = 1; UsePublicSecret = 1 },
            @{ Name = 'noski-fallback'; WithSki = 0; UsePublicSecret = 0 }
        )) {
            $secretsDir = Join-Path $TestDrive ("ps51-enroll-" + $case.Name)
            $smokeScript = @"
`$ErrorActionPreference = 'Stop'
if (`$PSVersionTable.PSVersion.Major -ne 5) { throw "Expected PowerShell 5.1, got `$(`$PSVersionTable.PSVersion)" }
`$caKey = New-Object System.Security.Cryptography.ECDsaCng([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
`$caReq = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=avdbm-batch-ca.b20261227-0100', `$caKey, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
`$caReq.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension(`$true, `$true, 0, `$true)))
if ($($case.WithSki) -eq 1) {
    `$caReq.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension(`$caReq.PublicKey, `$false)))
}
`$now = [DateTimeOffset]::UtcNow
`$caCert = `$caReq.CreateSelfSigned(`$now.AddMinutes(-5), `$now.AddDays(35))
`$caCerB64 = [Convert]::ToBase64String(`$caCert.RawData)
`$kid = 'https://kv-bm-test.vault.azure.net/keys/avdbm-batch-root-ca/v1'
`$usePubSecret = $($case.UsePublicSecret)
`$requester = {
    param(`$Method, `$Uri, `$Headers, `$Body)
    if (`$Method -eq 'Get' -and `$Uri -match '/secrets/avdbm-batch-root-ca-public\?api-version=7\.4$') {
        if (`$usePubSecret -eq 1) {
            `$meta = @{ cer = `$caCerB64; kid = `$kid } | ConvertTo-Json -Compress
            return [pscustomobject]@{ value = `$meta }
        }
        throw '404 Not Found'
    }
    if (`$Method -eq 'Get' -and `$Uri -match '/certificates/avdbm-batch-root-ca\?api-version=7\.4$') {
        return [pscustomobject]@{ cer = `$caCerB64; kid = `$kid }
    }
    if (`$Method -eq 'Post' -and `$Uri -eq "`$kid/sign?api-version=7.4") {
        `$reqBody = `$Body | ConvertFrom-Json
        `$b64 = ([string]`$reqBody.value).Replace('-', '+').Replace('_', '/')
        switch (`$b64.Length % 4) { 2 { `$b64 += '==' } 3 { `$b64 += '=' } }
        `$digest = [Convert]::FromBase64String(`$b64)
        `$p1363 = `$caKey.SignHash(`$digest)
        `$sigB64Url = ([Convert]::ToBase64String(`$p1363)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        return [pscustomobject]@{ kid = `$kid; value = `$sigB64Url }
    }
    throw "Unexpected PS 5.1 URI: `$Method `$Uri"
}.GetNewClosure()
`$res = & '$($script:HostEnrollScript)' -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut-ps51' ``
    -SecretsRoot '$secretsDir' -CloudProfile 'commercial' -PlannedCeilingHours 4 ``
    -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest ``
    -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester `$requester
if (-not `$res.Enrolled) { throw 'Expected Enrolled=true' }
`$caCert.Dispose()
`$caKey.Dispose()
"@
            $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($smokeScript))
            $out = & $ps51.Source -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1
            $LASTEXITCODE | Should -Be 0 -Because (($out | ForEach-Object { "$_" }) -join "`n")
            Assert-LeafVerifiedByCustomRoot -LeafCertPath (Join-Path $secretsDir 'sut.crt') -CaCertPath (Join-Path $secretsDir 'ca.crt')
        }
    }
}

Describe '5. Hygiene, Encoding & Help Parity' {
    It 'Enforces strict ASCII, UTF-8 no BOM, AST validity, and .PARAMETER help parity' {
        foreach ($filePath in @($script:CaScript, $script:LeafScript, $script:HostEnrollScript, $script:SelfTestPath)) {
            $bytes = [System.IO.File]::ReadAllBytes($filePath)
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $hasBom | Should -BeFalse -Because "UTF-8 BOM prohibited in $filePath"
            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            ($text -match '[^\x00-\x7F]') | Should -BeFalse -Because "Non-ASCII char prohibited in $filePath"

            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($filePath, [ref]$tokens, [ref]$errors)
            @($errors).Count | Should -Be 0 -Because "AST error in $filePath"

            if ($filePath -ne $script:SelfTestPath) {
                $headerEnd = if ($ast.ParamBlock) { $ast.ParamBlock.Extent.StartOffset } else { $ast.Extent.Text.Length }
                $headerText = $ast.Extent.Text.Substring(0, $headerEnd)
                ($headerText -match '(?m)^[ \t]*#[^\r\n]*\r?\n[ \t]*<#') | Should -BeFalse -Because "Blank line required before <# in $filePath"

                $help = Get-Help -Name $filePath -Full
                $synopsis = if ($help.PSObject.Properties['Synopsis'] -and $help.Synopsis) { "$($help.Synopsis)".Trim() } else { '' }
                $synopsis | Should -Not -BeNullOrEmpty -Because "Missing .SYNOPSIS in $filePath"
                $synopsis | Should -Not -Match '\.ps1(\s|$)' -Because "Unparsed .SYNOPSIS in $filePath"

                $declared = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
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
