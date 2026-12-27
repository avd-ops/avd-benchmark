#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:SelfTestPath = $PSCommandPath
    $script:LeafScript = Join-Path $script:RepoRoot 'scripts' 'mtls' 'Request-AvdBatchLeafCertificate.ps1'
    $script:HostEnrollScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Enroll-AvdAutomatedHostMtls.ps1'
    $script:SutClockScript = Join-Path $script:RepoRoot 'scripts' 'calibration' 'Start-AvdSutClockResponder.ps1'
    $script:CalScript = Join-Path $script:RepoRoot 'scripts' 'calibration' 'Measure-AvdClockCalibration.ps1'
    $script:CaPreflightScript = Join-Path $script:RepoRoot 'scripts' 'preflight' 'Test-AvdConditionalAccessPreflight.ps1'

    Import-Module (Join-Path $script:RepoRoot 'scripts' 'AvdBenchmarkV2.psm1') -Force

    function script:New-MockKeyVaultState {
        param(
            [string]$VaultUri = 'https://kv-bm-test.vault.azure.net',
            [string]$CertName = 'avdbm-batch-root-ca',
            [bool]$FailOnSign = $false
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
        $caReq.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($caReq.PublicKey, $false)
        )
        $now = [DateTimeOffset]::UtcNow
        $caCert = $caReq.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays(35))
        $caCerB64 = [System.Convert]::ToBase64String($caCert.RawData)
        $kid = "$VaultUri/keys/$CertName/v1"

        $state = [pscustomobject]@{
            VaultUri    = $VaultUri
            CertName    = $CertName
            Kid         = $kid
            CaKey       = $caKey
            CaCert      = $caCert
            CaCerBase64 = $caCerB64
            FailOnSign  = $FailOnSign
            SignCalls   = 0
        }

        $requester = {
            param($Method, $Uri, $Headers, $Body)
            if ($Headers['Authorization'] -notlike 'Bearer *') {
                throw "Missing bearer token on request to $Uri"
            }
            if ($Method -eq 'Get' -and $Uri -match '/certificates/[^/?]+\?api-version=7\.4$') {
                return [pscustomobject]@{
                    cer = $state.CaCerBase64
                    kid = $state.Kid
                }
            }
            if ($Method -eq 'Post' -and $Uri -match '/keys/[^/]+/[^/]+/sign\?api-version=7\.4$') {
                $state.SignCalls++
                if ($state.FailOnSign) {
                    throw 'Simulated Key Vault sign failure for rollback verification.'
                }
                $parsedBody = $Body | ConvertFrom-Json -AsHashtable
                $b64 = ([string]$parsedBody.value).Replace('-', '+').Replace('_', '/')
                switch ($b64.Length % 4) {
                    2 { $b64 += '==' }
                    3 { $b64 += '=' }
                }
                $digest = [System.Convert]::FromBase64String($b64)
                $p1363 = $state.CaKey.SignHash($digest)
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

    function script:New-MockCngStore {
        param(
            [string[]]$PreExistingKeyNames = @(),
            [bool]$SimulateDeleteFail = $false
        )
        $store = [pscustomobject]@{
            Keys               = @{}
            CreationRecords    = [System.Collections.Generic.List[object]]::new()
            DeletedKeys        = [System.Collections.Generic.List[string]]::new()
            LoadCalls          = [System.Collections.Generic.List[object]]::new()
            SimulateDeleteFail = $SimulateDeleteFail
        }
        foreach ($existing in $PreExistingKeyNames) {
            $store.Keys[$existing] = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        }

        $operator = {
            param($Operation, $KeyName, $CreationParams, $Provider, $OpenOptions)
            switch ($Operation) {
                'Exists' {
                    return $store.Keys.ContainsKey($KeyName)
                }
                'Create' {
                    if ($store.Keys.ContainsKey($KeyName)) {
                        throw "Key '$KeyName' already exists in mock CNG store."
                    }
                    $secProp = $null
                    foreach ($p in $CreationParams.Parameters) {
                        if ($p.Name -ceq 'Security Descr') {
                            $secProp = $p
                            break
                        }
                    }
                    $sddl = ''
                    if ($null -ne $secProp) {
                        $bytes = $secProp.GetValue()
                        $rsd = [System.Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
                        $sddl = $rsd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
                    }
                    $store.CreationRecords.Add([pscustomobject]@{
                        KeyName            = $KeyName
                        Provider           = if ($CreationParams.Provider) { $CreationParams.Provider.Provider } else { '' }
                        ExportPolicy       = $CreationParams.ExportPolicy
                        KeyCreationOptions = $CreationParams.KeyCreationOptions
                        KeyUsage           = $CreationParams.KeyUsage
                        HasSecurityDescr   = ($null -ne $secProp)
                        SecurityDescrOpts  = if ($null -ne $secProp) { $secProp.Options } else { $null }
                        SecurityDescrSddl  = $sddl
                    })
                    $ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
                    $store.Keys[$KeyName] = $ecdsa
                    return $ecdsa
                }
                'Open' {
                    if (-not $store.Keys.ContainsKey($KeyName)) {
                        throw "Key '$KeyName' does not exist in mock CNG store."
                    }
                    return $store.Keys[$KeyName]
                }
                'Delete' {
                    $store.DeletedKeys.Add($KeyName)
                    if (-not $store.SimulateDeleteFail -and $store.Keys.ContainsKey($KeyName)) {
                        $k = $store.Keys[$KeyName]
                        $store.Keys.Remove($KeyName)
                        if ($null -ne $k) { $k.Dispose() }
                    }
                    return $true
                }
                default {
                    throw "Unsupported mock CNG operation: $Operation"
                }
            }
        }.GetNewClosure()

        $loader = {
            param($KeyName, $Provider, $OpenOptions)
            $store.LoadCalls.Add([pscustomobject]@{
                KeyName     = $KeyName
                Provider    = $Provider
                OpenOptions = $OpenOptions
            })
            if (-not $store.Keys.ContainsKey($KeyName)) {
                throw "Key '$KeyName' not found in mock CNG store."
            }
            $params = $store.Keys[$KeyName].ExportParameters($true)
            return [System.Security.Cryptography.ECDsa]::Create($params)
        }.GetNewClosure()

        $store | Add-Member -NotePropertyName Operator -NotePropertyValue $operator
        $store | Add-Member -NotePropertyName Loader -NotePropertyValue $loader
        return $store
    }

    function script:New-SignedCertForEcdsa {
        param(
            [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$CaCert,
            [Parameter(Mandatory)][System.Security.Cryptography.ECDsa]$CaKey,
            [Parameter(Mandatory)][System.Security.Cryptography.ECDsa]$LeafKey,
            [Parameter(Mandatory)][string]$Role,
            [string]$BatchId = 'b20261227-0100'
        )
        $ekus = switch ($Role) {
            'driver' { @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.61111.1.1') }
            'sut'    { @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.61111.1.2') }
            default  { throw "Unsupported role: $Role" }
        }
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            "CN=$Role-01.$BatchId",
            $LeafKey,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256
        )
        $req.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true)
        )
        $req.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,
                $true
            )
        )
        $oidCol = [System.Security.Cryptography.OidCollection]::new()
        foreach ($o in $ekus) { [void]$oidCol.Add([System.Security.Cryptography.Oid]::new($o)) }
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oidCol, $false))
        $san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $san.AddDnsName("$Role.$BatchId.avdbm.local")
        if ($Role -eq 'sut') {
            $san.AddDnsName('localhost')
            $san.AddIpAddress([System.Net.IPAddress]::Loopback)
        }
        $san.AddUri([Uri]"urn:avdbm:role:${Role}:${BatchId}")
        $req.CertificateExtensions.Add($san.Build())
        $serial = [byte[]]::new(16)
        [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
        $serial[0] = ($serial[0] -band 0x7F) -bor 0x01
        $now = [DateTimeOffset]::UtcNow
        $caSigner = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem(
            [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $CaCert.RawData))
        )
        $caWithKey = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::CopyWithPrivateKey($caSigner, $CaKey)
        try {
            $signedPub = $req.Create($caWithKey, $now.AddMinutes(-2), $now.AddHours(4), $serial)
            try {
                return [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::CopyWithPrivateKey($signedPub, $LeafKey)
            }
            finally {
                $signedPub.Dispose()
            }
        }
        finally {
            $caWithKey.Dispose()
            $caSigner.Dispose()
        }
    }

    function script:New-MockCaGraphState {
        param(
            [object[]]$Policies = @(),
            [object[]]$RoleAssignments = @(),
            [object[]]$RoleEligibilitySchedules = @(),
            [object[]]$RoleDefinitions = @(),
            [object[]]$AppRoleAssignments = @(),
            [hashtable]$ResourceServicePrincipalsById = @{},
            [hashtable]$UsersById = @{},
            [bool]$SimulatePim403 = $false,
            [bool]$SimulateResourceSp403 = $false,
            [string]$NextLinkOverride = '',
            [string]$ThrowErrorMessage = ''
        )
        $state = [pscustomobject]@{
            Policies                      = $Policies
            RoleAssignments               = $RoleAssignments
            RoleEligibilitySchedules      = $RoleEligibilitySchedules
            RoleDefinitions               = $RoleDefinitions
            AppRoleAssignments            = $AppRoleAssignments
            ResourceServicePrincipalsById = $ResourceServicePrincipalsById
            UsersById                     = $UsersById
            SimulatePim403                = $SimulatePim403
            SimulateResourceSp403         = $SimulateResourceSp403
            NextLinkOverride              = $NextLinkOverride
            ThrowErrorMessage             = $ThrowErrorMessage
            SeenRequests                  = [System.Collections.Generic.List[object]]::new()
        }

        $invoker = {
            param($Method, $Uri)
            $state.SeenRequests.Add([pscustomobject]@{ Method = $Method; Uri = $Uri })
            if ($Method -cne 'GET') {
                throw "Non-GET Graph request refused: $Method $Uri"
            }
            if (-not [string]::IsNullOrWhiteSpace($state.ThrowErrorMessage)) {
                throw $state.ThrowErrorMessage
            }
            if ($Uri -match '/v1\.0/identity/conditionalAccess/policies') {
                if (-not [string]::IsNullOrWhiteSpace($state.NextLinkOverride)) {
                    return @{
                        value             = @($state.Policies)
                        '@odata.nextLink' = $state.NextLinkOverride
                    }
                }
                return @{ value = @($state.Policies) }
            }
            if ($Uri -match '/v1\.0/roleManagement/directory/roleAssignments') {
                return @{ value = @($state.RoleAssignments) }
            }
            if ($Uri -match '/v1\.0/roleManagement/directory/roleEligibilitySchedules') {
                if ($state.SimulatePim403) {
                    $ex = [System.Net.Http.HttpRequestException]::new(
                        '403 Forbidden {"odata.error":{"code":"Authorization_RequestDenied","message":"sensitive-tenant-msg"}}',
                        $null,
                        [System.Net.HttpStatusCode]::Forbidden
                    )
                    throw $ex
                }
                return @{ value = @($state.RoleEligibilitySchedules) }
            }
            if ($Uri -match '/v1\.0/roleManagement/directory/roleDefinitions') {
                return @{ value = @($state.RoleDefinitions) }
            }
            if ($Uri -match '/v1\.0/servicePrincipals/[^/]+/appRoleAssignments') {
                return @{ value = @($state.AppRoleAssignments) }
            }
            if ($Uri -match '/v1\.0/servicePrincipals/([^/?]+)$') {
                $spId = [Uri]::UnescapeDataString($Matches[1]).ToLowerInvariant()
                if ($state.SimulateResourceSp403) {
                    $ex = [System.Net.Http.HttpRequestException]::new(
                        '403 Forbidden {"odata.error":{"code":"Authorization_RequestDenied","message":"sensitive-sp-msg"}}',
                        $null,
                        [System.Net.HttpStatusCode]::Forbidden
                    )
                    throw $ex
                }
                if ($state.ResourceServicePrincipalsById.ContainsKey($spId)) {
                    return $state.ResourceServicePrincipalsById[$spId]
                }
                return @{ id = $spId; appRoles = @() }
            }
            if ($Uri -match '/v1\.0/users/([^/?]+)') {
                $uid = [Uri]::UnescapeDataString($Matches[1])
                if ($state.UsersById.ContainsKey($uid)) {
                    return $state.UsersById[$uid]
                }
                return @{
                    id                = $uid
                    userPrincipalName = 'avd-bm-test-01@contoso.com'
                }
            }
            throw "Unexpected Graph URI: $Uri"
        }.GetNewClosure()

        $state | Add-Member -NotePropertyName Invoker -NotePropertyValue $invoker
        return $state
    }
}

Describe '1. CNG KSP Keystore & Non-PKCS12 Runtime Loading' {
    It 'Refuses PemFile on Windows without -AllowInsecurePemForOfflineTest' -Skip:(-not $IsWindows) {
        $kv = New-MockKeyVaultState
        try {
            $sec1 = Join-Path $TestDrive 'win-refuse-pem-leaf'
            {
                & $script:LeafScript -BatchId 'b20261227-0100' -Role 'sut' -HostId 'sut-01' `
                    -KeyVaultName 'kv-bm-test' -SecretsRoot $sec1 -KeyStorageMode 'PemFile' `
                    -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
            } | Should -Throw '*AllowInsecurePemForOfflineTest*'

            $sec2 = Join-Path $TestDrive 'win-refuse-pem-host'
            {
                & $script:HostEnrollScript -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut-01' `
                    -SecretsRoot $sec2 -KeyStorageMode 'PemFile' `
                    -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
            } | Should -Throw '*AllowInsecurePemForOfflineTest*'
        }
        finally {
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
        }
    }

    It 'Fails closed on CngMachineKey when non-elevated without -CngKeyOperator on Windows, or when CngMachineKey is requested on non-Windows' {
        $kv = New-MockKeyVaultState
        try {
            if ($IsWindows) {
                $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
                $principal = [System.Security.Principal.WindowsPrincipal]::new($id)
                $isElevated = ($id.IsSystem -or $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator))
                if ($isElevated) {
                    Set-ItResult -Skipped -Because 'Current process is elevated; non-elevated CngMachineKey rejection cannot be triggered in-process.'
                    return
                }
                $secDir = Join-Path $TestDrive 'non-elevated-cng'
                $err = {
                    & $script:LeafScript -BatchId 'b20261227-0100' -Role 'sut' -HostId 'sut-01' `
                        -KeyVaultName 'kv-bm-test' -SecretsRoot $secDir `
                        -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
                } | Should -Throw -PassThru
                $err.Exception.Message | Should -Match 'elevated|SYSTEM|Administrator'
            }
            else {
                $secDir = Join-Path $TestDrive 'linux-cng-fail'
                {
                    & $script:LeafScript -BatchId 'b20261227-0100' -Role 'sut' -HostId 'sut-01' `
                        -KeyVaultName 'kv-bm-test' -SecretsRoot $secDir -KeyStorageMode 'CngMachineKey' `
                        -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
                } | Should -Throw
            }
        }
        finally {
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
        }
    }

    It 'Enforces ^avdbm-[a-z0-9-]+$ key naming under CngMachineKey and rejects invalid BatchId/HostId characters' {
        $kv = New-MockKeyVaultState
        $cng = New-MockCngStore
        try {
            $secBadBatch = Join-Path $TestDrive 'cng-bad-batch'
            $errBatch = {
                & $script:LeafScript -BatchId 'b20261227-0100-dot.1' -Role 'sut' -HostId 'sut-01' `
                    -KeyVaultName 'kv-bm-test' -SecretsRoot $secBadBatch -KeyStorageMode 'CngMachineKey' `
                    -CngKeyOperator $cng.Operator -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
            } | Should -Throw -PassThru
            $errBatch.Exception.Message | Should -Match 'a-z0-9-|BatchId|keyName|CngMachineKey'

            $secBadHost = Join-Path $TestDrive 'cng-bad-host'
            $errHost = {
                & $script:HostEnrollScript -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut_01' `
                    -SecretsRoot $secBadHost -KeyStorageMode 'CngMachineKey' `
                    -CngKeyOperator $cng.Operator -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
            } | Should -Throw -PassThru
            $errHost.Exception.Message | Should -Match 'a-z0-9-|HostId|keyName|CngMachineKey'
        }
        finally {
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
            foreach ($k in $cng.Keys.Values) { $k.Dispose() }
        }
    }

    It 'Creates MachineKey (32), ExportPolicy=None, Security Descr D:P(A;;GA;;;SY)(A;;GA;;;BA) (Persist -bor 4), and protected .cng.json metadata' {
        $kv = New-MockKeyVaultState
        $cng = New-MockCngStore
        try {
            $leafSec = Join-Path $TestDrive 'cng-leaf-create'
            $leafRes = & $script:LeafScript -BatchId 'b20261227-0100' -Role 'driver' -HostId 'driver-01' `
                -KeyVaultName 'kv-bm-test' -SecretsRoot $leafSec -KeyStorageMode 'CngMachineKey' `
                -CngKeyOperator $cng.Operator -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester

            $hostSec = Join-Path $TestDrive 'cng-host-create'
            $hostRes = & $script:HostEnrollScript -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut-01' `
                -SecretsRoot $hostSec -KeyStorageMode 'CngMachineKey' `
                -CngKeyOperator $cng.Operator -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester

            $cng.CreationRecords.Count | Should -Be 2
            foreach ($rec in $cng.CreationRecords) {
                $rec.KeyName | Should -Match '^avdbm-[a-z0-9-]+$'
                $rec.Provider | Should -Be 'Microsoft Software Key Storage Provider'
                $rec.ExportPolicy | Should -Be ([System.Security.Cryptography.CngExportPolicies]::None)
                ([int]$rec.KeyCreationOptions) | Should -Be 32
                $rec.KeyUsage | Should -Be ([System.Security.Cryptography.CngKeyUsages]::Signing)
                $rec.HasSecurityDescr | Should -BeTrue
                $rec.SecurityDescrOpts | Should -Be ([System.Security.Cryptography.CngPropertyOptions]::Persist -bor [System.Security.Cryptography.CngPropertyOptions]4)
                $rec.SecurityDescrSddl | Should -Match 'D:P.*\(A;;GA;;;SY\).*\(A;;GA;;;BA\)'
            }

            $leafMetaPath = Join-Path $leafSec 'driver.cng.json'
            $hostMetaPath = Join-Path $hostSec 'sut.cng.json'
            Test-Path -LiteralPath $leafMetaPath -PathType Leaf | Should -BeTrue
            Test-Path -LiteralPath $hostMetaPath -PathType Leaf | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $leafSec 'driver.key') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $hostSec 'sut.key') | Should -BeFalse
            $leafRes.KeyStorageMode | Should -Be 'CngMachineKey'
            $hostRes.KeyStorageMode | Should -Be 'CngMachineKey'

            $hostMeta = Get-Content -LiteralPath $hostMetaPath -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
            $hostMeta.schema | Should -Be 'avdbm-cng-key-ref/v1'
            $hostMeta.keyName | Should -Be 'avdbm-b20261227-0100-sut-sut-01'
            $hostMeta.provider | Should -Be 'Microsoft Software Key Storage Provider'
            $hostMeta.role | Should -Be 'sut'
            $hostMeta.batchId | Should -Be 'b20261227-0100'
            $hostMeta.thumbprint | Should -Match '^[0-9a-fA-F]{40}$'

            if ($IsWindows) {
                foreach ($dir in @($leafSec, $hostSec)) {
                    $acl = Get-Acl -LiteralPath $dir
                    @($acl.Access | Where-Object { $_.IdentityReference.Value -match 'Users$' }).Count | Should -Be 0
                }
            }
        }
        finally {
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
            foreach ($k in $cng.Keys.Values) { $k.Dispose() }
        }
    }

    It 'Refuses pre-create CNG machine key collision and rolls back newly created key when CSR signing fails' {
        $existingKeyName = 'avdbm-b20261227-0100-sut-sut-01'
        $kvOk = New-MockKeyVaultState
        $cngCollide = New-MockCngStore -PreExistingKeyNames @($existingKeyName)
        try {
            $secCollide = Join-Path $TestDrive 'cng-collide'
            $errCollide = {
                & $script:LeafScript -BatchId 'b20261227-0100' -Role 'sut' -HostId 'sut-01' `
                    -KeyVaultName 'kv-bm-test' -SecretsRoot $secCollide -KeyStorageMode 'CngMachineKey' `
                    -CngKeyOperator $cngCollide.Operator -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kvOk.Requester
            } | Should -Throw -PassThru
            $errCollide.Exception.Message | Should -Match 'already exists|overwrite|collision'
            $cngCollide.Keys.ContainsKey($existingKeyName) | Should -BeTrue
            $cngCollide.DeletedKeys.Count | Should -Be 0
        }
        finally {
            $kvOk.CaCert.Dispose()
            $kvOk.CaKey.Dispose()
            foreach ($k in $cngCollide.Keys.Values) { $k.Dispose() }
        }

        $kvFail = New-MockKeyVaultState -FailOnSign $true
        $cngRollback = New-MockCngStore
        try {
            $secRollback = Join-Path $TestDrive 'cng-rollback'
            {
                & $script:HostEnrollScript -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut-01' `
                    -SecretsRoot $secRollback -KeyStorageMode 'CngMachineKey' `
                    -CngKeyOperator $cngRollback.Operator -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kvFail.Requester
            } | Should -Throw '*rollback*'
            $cngRollback.DeletedKeys | Should -Contain $existingKeyName
            $cngRollback.Keys.Count | Should -Be 0
            Test-Path -LiteralPath (Join-Path $secRollback 'sut.cng.json') | Should -BeFalse
        }
        finally {
            $kvFail.CaCert.Dispose()
            $kvFail.CaKey.Dispose()
            foreach ($k in $cngRollback.Keys.Values) { $k.Dispose() }
        }
    }

    It 'Refuses reparse points in SecretsRoot or .cng.json path on enroll, responder load, and purge' -Skip:(-not $IsWindows) {
        $kv = New-MockKeyVaultState
        $cng = New-MockCngStore
        try {
            $targetDir = Join-Path $TestDrive 'cng-reparse-target'
            New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
            $linkDir = Join-Path $TestDrive 'cng-reparse-link'
            $null = & cmd /c mklink /J "`"$linkDir`"" "`"$targetDir`""

            {
                & $script:LeafScript -BatchId 'b20261227-0100' -Role 'sut' -HostId 'sut-01' `
                    -KeyVaultName 'kv-bm-test' -SecretsRoot $linkDir -KeyStorageMode 'CngMachineKey' `
                    -CngKeyOperator $cng.Operator -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
            } | Should -Throw '*reparse*'

            $realSec = Join-Path $TestDrive 'cng-reparse-file'
            New-Item -ItemType Directory -Path $realSec -Force | Out-Null
            $targetMeta = Join-Path $targetDir 'sut.cng.json'
            '{"schema":"avdbm-cng-key-ref/v1","keyName":"avdbm-b20261227-0100-sut-sut-01","provider":"Microsoft Software Key Storage Provider","thumbprint":"0000000000000000000000000000000000000000","role":"sut","batchId":"b20261227-0100"}' |
                Set-Content -LiteralPath $targetMeta -Encoding utf8
            $linkMeta = Join-Path $realSec 'sut.cng.json'
            $null = & cmd /c mklink /H "`"$linkMeta`"" "`"$targetMeta`""
            # Also test symbolic/junction parent on Start-AvdSutClockResponder
            $certPemPath = Join-Path $linkDir 'sut.crt'
            'dummy' | Set-Content -LiteralPath (Join-Path $targetDir 'sut.crt') -Encoding utf8
            {
                & $script:SutClockScript -Once -CaCertificatePath (Join-Path $targetDir 'sut.crt') `
                    -ServerCertificatePath $certPemPath -ServerKeyPath (Join-Path $linkDir 'sut.cng.json') `
                    -CngKeyLoader $cng.Loader
            } | Should -Throw '*reparse*'
        }
        finally {
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
            foreach ($k in $cng.Keys.Values) { $k.Dispose() }
        }
    }

    It 'Loads .cng.json via -CngKeyLoader with CopyWithPrivateKey (no PKCS#12 export) and completes live loopback mTLS calibration' {
        $kv = New-MockKeyVaultState
        $cng = New-MockCngStore
        try {
            $secSut = Join-Path $TestDrive 'cng-live-sut'
            $secDrv = Join-Path $TestDrive 'cng-live-drv'
            $sutRes = & $script:HostEnrollScript -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut-01' `
                -SecretsRoot $secSut -KeyStorageMode 'CngMachineKey' -CngKeyOperator $cng.Operator `
                -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester
            $drvRes = & $script:LeafScript -BatchId 'b20261227-0100' -Role 'driver' -HostId 'driver-01' `
                -KeyVaultName 'kv-bm-test' -SecretsRoot $secDrv -KeyStorageMode 'CngMachineKey' -CngKeyOperator $cng.Operator `
                -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester

            # Rebuild responder/client certs using ECDsa with localhost/loopback SAN for loopback TLS test
            $sutKey = $cng.Keys['avdbm-b20261227-0100-sut-sut-01']
            $drvKey = $cng.Keys['avdbm-b20261227-0100-driver-driver-01']
            $sutLoopCert = New-SignedCertForEcdsa -CaCert $kv.CaCert -CaKey $kv.CaKey -LeafKey $sutKey -Role 'sut'
            $drvLoopCert = New-SignedCertForEcdsa -CaCert $kv.CaCert -CaKey $kv.CaKey -LeafKey $drvKey -Role 'driver'
            try {
                $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
                [System.IO.File]::WriteAllText($sutRes.CertificatePath, [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $sutLoopCert.RawData)), $utf8NoBom)
                [System.IO.File]::WriteAllText($drvRes.CertificatePath, [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $drvLoopCert.RawData)), $utf8NoBom)

                $sutMetaPath = Join-Path $secSut 'sut.cng.json'
                $drvMetaPath = Join-Path $secDrv 'driver.cng.json'

                $evalRes = & $script:SutClockScript -Once -CaCertificatePath $sutRes.CaCertificatePath `
                    -ServerCertificatePath $sutRes.CertificatePath -ServerKeyPath $sutMetaPath `
                    -CngKeyLoader $cng.Loader `
                    -EvaluateRequestHandler {
                        param($CaCert, $ServerCert, $AllowedRoles)
                        return [pscustomobject]@{
                            HasPrivateKey = $ServerCert.HasPrivateKey
                            Subject       = $ServerCert.Subject
                        }
                    }
                $evalRes.HasPrivateKey | Should -BeTrue
                $cng.LoadCalls.Count | Should -BeGreaterOrEqual 1
                $cng.LoadCalls[0].KeyName | Should -Be 'avdbm-b20261227-0100-sut-sut-01'

                # Verify Start-AvdSutClockResponder + Measure-AvdClockCalibration live loopback handshake with .cng.json
                $calLoop = & $script:SutClockScript -Once -CaCertificatePath $sutRes.CaCertificatePath `
                    -ServerCertificatePath $sutRes.CertificatePath -ServerKeyPath $sutMetaPath `
                    -TestClientCertificate $drvLoopCert -CngKeyLoader $cng.Loader
                $calLoop.StatusCode | Should -Be 200
                $calLoop.Payload.serverRole | Should -Be 'sut'
                $calLoop.Payload.clientRole | Should -Be 'driver'

                $readySignal = [System.Threading.ManualResetEventSlim]::new($false)
                $endpointBox = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
                $psBg = [powershell]::Create()
                try {
                    $null = $psBg.AddScript({
                        param($SutScript, $CaPath, $CertPath, $KeyMetaPath, $Loader, $ReadyEvt, $Queue)
                        & $SutScript -ListenAddress '127.0.0.1' -Port 0 -MaxRequests 6 -TimeoutSeconds 15 `
                            -CaCertificatePath $CaPath -ServerCertificatePath $CertPath -ServerKeyPath $KeyMetaPath `
                            -CngKeyLoader $Loader -ReadyCallback {
                                param($info)
                                $Queue.Enqueue($info.Endpoint)
                                $ReadyEvt.Set()
                            }.GetNewClosure()
                    }).AddArgument($script:SutClockScript).AddArgument($sutRes.CaCertificatePath).AddArgument($sutRes.CertificatePath).AddArgument($sutMetaPath).AddArgument($cng.Loader).AddArgument($readySignal).AddArgument($endpointBox)
                    $asyncHandle = $psBg.BeginInvoke()
                    $readySignal.Wait(10000) | Should -BeTrue
                    $liveEndpoint = $null
                    $endpointBox.TryDequeue([ref]$liveEndpoint) | Should -BeTrue
                    $liveCal = & $script:CalScript -SutEndpoint $liveEndpoint -RequiresSidecar:$false -SamplesPerBurst 3 `
                        -RunDurationMinutes 1.0 -CaCertificatePath $drvRes.CaCertificatePath `
                        -ClientCertificatePath $drvRes.CertificatePath -ClientKeyPath $drvMetaPath `
                        -CngKeyLoader $cng.Loader
                    $liveCal.Schema | Should -Be 'avdbm-clock-calibration/v1'
                    $liveCal.ClockDriftValid | Should -BeTrue
                    $liveCal.WireAttributionValid | Should -BeTrue
                    $null = $psBg.EndInvoke($asyncHandle)
                    $psBg.HadErrors | Should -BeFalse
                }
                finally {
                    $readySignal.Dispose()
                    $psBg.Dispose()
                }

                $sutRaw = Get-Content -LiteralPath $script:SutClockScript -Raw -Encoding utf8
                $calRaw = Get-Content -LiteralPath $script:CalScript -Raw -Encoding utf8
                $sutRaw | Should -Match 'CopyWithPrivateKey'
                $calRaw | Should -Match 'CopyWithPrivateKey'
            }
            finally {
                $sutLoopCert.Dispose()
                $drvLoopCert.Dispose()
            }
        }
        finally {
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
            foreach ($k in $cng.Keys.Values) { $k.Dispose() }
        }
    }

    It 'Purges CNG machine key and .cng.json via -Action Purge and fails closed if key persists after Delete' {
        $kv = New-MockKeyVaultState
        $cng = New-MockCngStore
        try {
            $secHost = Join-Path $TestDrive 'cng-purge-host'
            $null = & $script:HostEnrollScript -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut-01' `
                -SecretsRoot $secHost -KeyStorageMode 'CngMachineKey' -CngKeyOperator $cng.Operator `
                -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester

            Test-Path -LiteralPath (Join-Path $secHost 'sut.cng.json') -PathType Leaf | Should -BeTrue
            $purgeRes = & $script:HostEnrollScript -Action Purge -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut-01' `
                -SecretsRoot $secHost -KeyStorageMode 'CngMachineKey' -CngKeyOperator $cng.Operator
            $purgeRes.Purged | Should -BeTrue
            $cng.Keys.Count | Should -Be 0
            Test-Path -LiteralPath (Join-Path $secHost 'sut.cng.json') | Should -BeFalse

            # Reject invalid schema in <role>.cng.json on -Action Purge
            $secBadSchema = Join-Path $TestDrive 'cng-purge-bad-schema'
            New-Item -ItemType Directory -Path $secBadSchema -Force | Out-Null
            $badSchemaMeta = Join-Path $secBadSchema 'sut.cng.json'
            '{"schema":"bad-schema/v0","keyName":"avdbm-b20261227-0100-sut-sut-01","provider":"Microsoft Software Key Storage Provider","thumbprint":"0000000000000000000000000000000000000000","role":"sut","batchId":"b20261227-0100"}' |
                Set-Content -LiteralPath $badSchemaMeta -Encoding utf8
            $errBadSchema = {
                & $script:HostEnrollScript -Action Purge -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut-01' `
                    -SecretsRoot $secBadSchema -KeyStorageMode 'CngMachineKey' -CngKeyOperator $cng.Operator
            } | Should -Throw -PassThru
            $errBadSchema.Exception.Message | Should -Match 'schema'

            # Fail closed when key still exists after Delete()
            $cngSticky = New-MockCngStore -SimulateDeleteFail $true
            try {
                $secSticky = Join-Path $TestDrive 'cng-purge-sticky'
                $null = & $script:LeafScript -BatchId 'b20261227-0100' -Role 'driver' -HostId 'driver-01' `
                    -KeyVaultName 'kv-bm-test' -SecretsRoot $secSticky -KeyStorageMode 'CngMachineKey' -CngKeyOperator $cngSticky.Operator `
                    -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester $kv.Requester

                $errSticky = {
                    & $script:LeafScript -Action Purge -BatchId 'b20261227-0100' -Role 'driver' -HostId 'driver-01' `
                        -KeyVaultName 'kv-bm-test' -SecretsRoot $secSticky -KeyStorageMode 'CngMachineKey' -CngKeyOperator $cngSticky.Operator
                } | Should -Throw -PassThru
                $errSticky.Exception.Message | Should -Match 'still exists|purge|delete'
            }
            finally {
                foreach ($k in $cngSticky.Keys.Values) { $k.Dispose() }
            }
        }
        finally {
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
            foreach ($k in $cng.Keys.Values) { $k.Dispose() }
        }
    }

    It 'Refuses ancestor NTFS directory junctions and tampered .cng.json across enroll, responder, calibration, and purge' -Skip:(-not $IsWindows) {
        $realParent = Join-Path $TestDrive 'cng-anc-real'
        $subSecrets = Join-Path $realParent 'nested\secrets'
        New-Item -ItemType Directory -Path $subSecrets -Force | Out-Null
        $juncParent = Join-Path $TestDrive 'cng-anc-junc'
        $null = & cmd /c mklink /J "`"$juncParent`"" "`"$realParent`""
        $juncSecrets = Join-Path $juncParent 'nested\secrets'

        {
            & $script:LeafScript -BatchId 'b20261227-0100' -Role 'sut' -HostId 'sut-01' `
                -KeyVaultName 'kv-bm-test' -SecretsRoot $juncSecrets -KeyStorageMode 'PemFile' -AllowInsecurePemForOfflineTest `
                -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester { throw 'should not reach network' }
        } | Should -Throw '*reparse*'

        {
            & $script:HostEnrollScript -BatchId 'b20261227-0100' -KeyVaultName 'kv-bm-test' -HostId 'sut-01' `
                -SecretsRoot $juncSecrets -KeyStorageMode 'PemFile' -AllowInsecurePemForOfflineTest `
                -ImdsTokenFetcher { return 'mock-mi-token' } -HttpRequester { throw 'should not reach network' }
        } | Should -Throw '*reparse*'

        {
            & $script:SutClockScript -Once -CaCertificatePath (Join-Path $juncSecrets 'ca.crt') `
                -ServerCertificatePath (Join-Path $juncSecrets 'sut.crt') -ServerKeyPath (Join-Path $juncSecrets 'sut.cng.json')
        } | Should -Throw '*reparse*'

        {
            & $script:CalScript -CaCertificatePath (Join-Path $juncSecrets 'ca.crt') `
                -ClientCertificatePath (Join-Path $juncSecrets 'driver.crt') -ClientKeyPath (Join-Path $juncSecrets 'driver.cng.json')
        } | Should -Throw '*reparse*'

        $tampDir = Join-Path $TestDrive 'cng-tampered-meta'
        New-Item -ItemType Directory -Path $tampDir -Force | Out-Null
        $kvTamp = New-MockKeyVaultState
        try {
            $tampCert = Join-Path $tampDir 'sut.crt'
            [System.IO.File]::WriteAllText($tampCert, [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $kvTamp.CaCert.RawData)), [System.Text.UTF8Encoding]::new($false))
            $tampMeta = Join-Path $tampDir 'sut.cng.json'
            foreach ($badMeta in @(
                '{"schema":"avdbm-cng-key-ref/v1","keyName":"avdbm-b20261227-0100-sut-sut-01","provider":"Evil Provider","thumbprint":"0000000000000000000000000000000000000000","role":"sut","batchId":"b20261227-0100"}',
                '{"schema":"avdbm-cng-key-ref/v1","keyName":"../bad","provider":"Microsoft Software Key Storage Provider","thumbprint":"0000000000000000000000000000000000000000","role":"sut","batchId":"b20261227-0100"}',
                '{"keyName":"avdbm-b20261227-0100-sut-sut-01","provider":"Microsoft Software Key Storage Provider","thumbprint":"0000000000000000000000000000000000000000","role":"sut","batchId":"b20261227-0100"}'
            )) {
                [System.IO.File]::WriteAllText($tampMeta, $badMeta, [System.Text.UTF8Encoding]::new($false))
                {
                    & $script:SutClockScript -Once -CaCertificatePath $tampCert -ServerCertificatePath $tampCert -ServerKeyPath $tampMeta -CngKeyLoader { throw 'should not invoke loader' }
                } | Should -Throw
                {
                    & $script:CalScript -CaCertificatePath $tampCert -ClientCertificatePath $tampCert -ClientKeyPath $tampMeta -CngKeyLoader { throw 'should not invoke loader' }
                } | Should -Throw
            }
        }
        finally {
            $kvTamp.CaCert.Dispose()
            $kvTamp.CaKey.Dispose()
        }
    }

    It 'Completes loopback mTLS with real non-exportable ECDsaCng (ExportPolicy=None) without PKCS#12 export and constructs CngProperty in PS 5.1' -Skip:(-not $IsWindows) {
        $kv = New-MockKeyVaultState
        $sutKeyName = 'avdbm-stage2-sut-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $drvKeyName = 'avdbm-stage2-drv-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $prov = [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
        $sutCng = $null
        $drvCng = $null
        try {
            $cp = [System.Security.Cryptography.CngKeyCreationParameters]::new()
            $cp.Provider = $prov
            $cp.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::None
            $cp.KeyUsage = [System.Security.Cryptography.CngKeyUsages]::Signing
            $sutCng = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, $sutKeyName, $cp)
            $drvCng = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, $drvKeyName, $cp)
            $sutEc = [System.Security.Cryptography.ECDsaCng]::new($sutCng)
            $drvEc = [System.Security.Cryptography.ECDsaCng]::new($drvCng)
            $sutCert = New-SignedCertForEcdsa -CaCert $kv.CaCert -CaKey $kv.CaKey -LeafKey $sutEc -Role 'sut'
            $drvCert = New-SignedCertForEcdsa -CaCert $kv.CaCert -CaKey $kv.CaKey -LeafKey $drvEc -Role 'driver'
            try {
                $loopRes = & $script:SutClockScript -Once -CaCertificate $kv.CaCert -ServerCertificate $sutCert -TestClientCertificate $drvCert
                $loopRes.StatusCode | Should -Be 200
                $loopRes.Payload.serverRole | Should -Be 'sut'
                $loopRes.Payload.clientRole | Should -Be 'driver'
            }
            finally {
                $sutCert.Dispose()
                $drvCert.Dispose()
                $sutEc.Dispose()
                $drvEc.Dispose()
            }

            $ps51 = Get-Command powershell.exe -ErrorAction SilentlyContinue
            $ps51 | Should -Not -BeNullOrEmpty
            $ps51Check = @'
$ErrorActionPreference = 'Stop'
$rawSd = New-Object System.Security.AccessControl.RawSecurityDescriptor('D:P(A;;GA;;;SY)(A;;GA;;;BA)')
$sdBytes = New-Object byte[] $rawSd.BinaryLength
$rawSd.GetBinaryForm($sdBytes, 0)
$secOpts = ([System.Security.Cryptography.CngPropertyOptions]::Persist -bor [System.Security.Cryptography.CngPropertyOptions]4)
$secProp = New-Object System.Security.Cryptography.CngProperty('Security Descr', $sdBytes, $secOpts)
if ($secProp.Name -cne 'Security Descr' -or $secProp.GetValue().Length -ne $sdBytes.Length) { throw 'Bad CngProperty' }
'@
            $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($ps51Check))
            $out = & $ps51.Source -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1
            $LASTEXITCODE | Should -Be 0 -Because (($out | ForEach-Object { "$_" }) -join "`n")
        }
        finally {
            if ($null -ne $sutCng) { try { $sutCng.Delete() } catch { try { $sutCng.Dispose() } catch {} } }
            if ($null -ne $drvCng) { try { $drvCng.Delete() } catch { try { $drvCng.Dispose() } catch {} } }
            $kv.CaCert.Dispose()
            $kv.CaKey.Dispose()
        }
    }
}

Describe '2. Test-AvdConditionalAccessPreflight.ps1 Offline Graph Mock' {
    It 'Evaluates Fail vs Warn Conditional Access policy matrix (<CaseName>)' -TestCases @(
        @{
            CaseName        = 'Fail: AVD ARM Provider 50e95039 targeted when enabled'
            State           = 'enabled'
            IncludeApps     = @('50e95039-b200-4007-bc97-8d5790743a63')
            ExcludeUsers    = @()
            ExcludeGroups   = @()
            BuiltInControls = @('mfa')
            ControlOp       = 'OR'
            SignInFreq      = $null
            ExpectedPassed  = $false
            ExpectedBlock   = 1
            ExpectedWarn    = 0
        },
        @{
            CaseName        = 'Fail: block control on AVD app 9cdead84'
            State           = 'enabled'
            IncludeApps     = @('9cdead84-a844-4324-93f2-b2e6bb768d07')
            ExcludeUsers    = @()
            ExcludeGroups   = @()
            BuiltInControls = @('block')
            ControlOp       = 'OR'
            SignInFreq      = $null
            ExpectedPassed  = $false
            ExpectedBlock   = 1
            ExpectedWarn    = 0
        },
        @{
            CaseName        = 'Fail: compliantDevice on Windows 365 app 0af06dc6'
            State           = 'enabled'
            IncludeApps     = @('0af06dc6-e4b5-4f28-818e-e78e62d137a5')
            ExcludeUsers    = @()
            ExcludeGroups   = @()
            BuiltInControls = @('compliantDevice', 'mfa')
            ControlOp       = 'OR'
            SignInFreq      = $null
            ExpectedPassed  = $false
            ExpectedBlock   = 1
            ExpectedWarn    = 0
        },
        @{
            CaseName        = 'Fail: mfa on Windows Cloud Login 270efc09'
            State           = 'enabled'
            IncludeApps     = @('270efc09-cd0d-444b-a71f-39af4910ec45')
            ExcludeUsers    = @()
            ExcludeGroups   = @()
            BuiltInControls = @('mfa')
            ControlOp       = 'AND'
            SignInFreq      = $null
            ExpectedPassed  = $false
            ExpectedBlock   = 1
            ExpectedWarn    = 0
        },
        @{
            CaseName        = 'Fail: signInFrequency everyTime on All apps'
            State           = 'enabled'
            IncludeApps     = @('All')
            ExcludeUsers    = @()
            ExcludeGroups   = @()
            BuiltInControls = @()
            ControlOp       = 'OR'
            SignInFreq      = @{ isEnabled = $true; frequencyInterval = 'everyTime' }
            ExpectedPassed  = $false
            ExpectedBlock   = 1
            ExpectedWarn    = 0
        },
        @{
            CaseName        = 'Warn: enabledForReportingButNotEnforced on AVD app'
            State           = 'enabledForReportingButNotEnforced'
            IncludeApps     = @('9cdead84-a844-4324-93f2-b2e6bb768d07')
            ExcludeUsers    = @()
            ExcludeGroups   = @()
            BuiltInControls = @('block')
            ControlOp       = 'OR'
            SignInFreq      = $null
            ExpectedPassed  = $true
            ExpectedBlock   = 0
            ExpectedWarn    = 1
        },
        @{
            CaseName        = 'Warn: enabled MFA policy cleanly excludes synthetic test user'
            State           = 'enabled'
            IncludeApps     = @('9cdead84-a844-4324-93f2-b2e6bb768d07')
            ExcludeUsers    = @('11111111-2222-3333-4444-555555555555')
            ExcludeGroups   = @()
            BuiltInControls = @('mfa')
            ControlOp       = 'OR'
            SignInFreq      = $null
            ExpectedPassed  = $true
            ExpectedBlock   = 0
            ExpectedWarn    = 1
        },
        @{
            CaseName        = 'Warn: enabled compliantDevice policy cleanly excludes synthetic test group'
            State           = 'enabled'
            IncludeApps     = @('270efc09-cd0d-444b-a71f-39af4910ec45')
            ExcludeUsers    = @()
            ExcludeGroups   = @('aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee')
            BuiltInControls = @('compliantDevice')
            ControlOp       = 'AND'
            SignInFreq      = $null
            ExpectedPassed  = $true
            ExpectedBlock   = 0
            ExpectedWarn    = 1
        }
    ) {
        param(
            $CaseName,
            $State,
            $IncludeApps,
            $ExcludeUsers,
            $ExcludeGroups,
            $BuiltInControls,
            $ControlOp,
            $SignInFreq,
            $ExpectedPassed,
            $ExpectedBlock,
            $ExpectedWarn
        )

        $policy = @{
            id          = '99999999-8888-7777-6666-555555555555'
            displayName = 'Synthetic Contoso CA Policy'
            state       = $State
            conditions  = @{
                applications = @{
                    includeApplications = $IncludeApps
                }
                users        = @{
                    includeUsers  = @('All')
                    excludeUsers  = $ExcludeUsers
                    excludeGroups = $ExcludeGroups
                }
            }
            grantControls   = @{
                operator        = $ControlOp
                builtInControls = $BuiltInControls
            }
            sessionControls = if ($null -ne $SignInFreq) { @{ signInFrequency = $SignInFreq } } else { @{} }
        }

        $graph = New-MockCaGraphState -Policies @($policy)
        $res = & $script:CaPreflightScript `
            -TenantContextLabel 'synthetic-lab' `
            -TestUserIds @('11111111-2222-3333-4444-555555555555') `
            -TestUserGroupIds @('aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee') `
            -RunnerServicePrincipalId '22222222-3333-4444-5555-666666666666' `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') `
            -GraphInvoker $graph.Invoker

        $res.passed | Should -Be $ExpectedPassed
        $res.graphVerified.blockingPoliciesCount | Should -Be $ExpectedBlock
        ($res.graphVerified.reportingOnlyPoliciesCount + $res.graphVerified.excludedPoliciesCount) | Should -Be $ExpectedWarn
    }

    It 'Fails closed on runner write roles, PIM eligible write roles, PIM 403 (pimChecked=false), write token scopes, and appRoleAssignments' {
        $runnerId = '22222222-3333-4444-5555-666666666666'
        $caAdminRoleDefId = 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9'
        $roleDef = @{ id = $caAdminRoleDefId; displayName = 'Conditional Access Administrator' }

        # 1. Active write role assignment
        $gActive = New-MockCaGraphState `
            -RoleDefinitions @($roleDef) `
            -RoleAssignments @(@{ principalId = $runnerId; roleDefinitionId = $caAdminRoleDefId })
        $rActive = & $script:CaPreflightScript -RunnerServicePrincipalId $runnerId `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gActive.Invoker
        $rActive.passed | Should -BeFalse
        $rActive.graphVerified.runnerHasDirectoryWriteRole | Should -BeTrue
        $rActive.graphVerified.pimChecked | Should -BeTrue

        # 2. PIM eligible write role
        $gPim = New-MockCaGraphState `
            -RoleDefinitions @($roleDef) `
            -RoleEligibilitySchedules @(@{ principalId = $runnerId; roleDefinitionId = $caAdminRoleDefId })
        $rPim = & $script:CaPreflightScript -RunnerServicePrincipalId $runnerId `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gPim.Invoker
        $rPim.passed | Should -BeFalse
        $rPim.graphVerified.pimChecked | Should -BeTrue
        $rPim.graphVerified.runnerHasPimWriteRole | Should -BeTrue

        # 3. PIM 403 unavailable -> pimChecked = false, fail closed
        $gPim403 = New-MockCaGraphState -SimulatePim403 $true
        $rPim403 = & $script:CaPreflightScript -RunnerServicePrincipalId $runnerId `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gPim403.Invoker
        $rPim403.passed | Should -BeFalse
        $rPim403.graphVerified.pimChecked | Should -BeFalse
        $rPim403.errorClasses | Should -Contain 'PIM_CHECK_UNAVAILABLE'

        # 4. Write token scope rejected (via TokenScopesOrRoles and TokenClaimsProvider)
        $gClean = New-MockCaGraphState
        {
            & $script:CaPreflightScript -RunnerServicePrincipalId $runnerId `
                -TokenScopesOrRoles @('Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess') -GraphInvoker $gClean.Invoker
        } | Should -Throw '*write*'

        {
            & $script:CaPreflightScript -RunnerServicePrincipalId $runnerId `
                -TokenClaimsProvider { return @('RoleManagement.ReadWrite.Directory') } -GraphInvoker $gClean.Invoker
        } | Should -Throw '*write*'

        # 5. Runner appRoleAssignments holding write Graph app role
        $gAppRole = New-MockCaGraphState -AppRoleAssignments @(@{
            appRoleId   = '01c0a623-fc9b-48e9-b794-0756f8e8f067'
            appRoleName = 'Policy.ReadWrite.ConditionalAccess'
            principalId = $runnerId
        })
        $rAppRole = & $script:CaPreflightScript -RunnerServicePrincipalId $runnerId `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gAppRole.Invoker
        $rAppRole.passed | Should -BeFalse
        $rAppRole.graphVerified.runnerHasWriteAppRole | Should -BeTrue

        # 6. ID-only appRoleAssignments resolved via servicePrincipals/{resourceId}
        $graphSpId = '33333333-4444-5555-6666-777777777777'
        $readOnlyAppRoleId = '44444444-5555-6666-7777-888888888888'
        $gSpReadOnly = New-MockCaGraphState `
            -AppRoleAssignments @(@{
                appRoleId   = $readOnlyAppRoleId
                resourceId  = $graphSpId
                principalId = $runnerId
            }) `
            -ResourceServicePrincipalsById @{
                $graphSpId = @{
                    id       = $graphSpId
                    appRoles = @(@{ id = $readOnlyAppRoleId; value = 'Policy.Read.All'; displayName = 'Read conditional access policies' })
                }
            }
        $rSpReadOnly = & $script:CaPreflightScript -RunnerServicePrincipalId $runnerId `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gSpReadOnly.Invoker
        $rSpReadOnly.passed | Should -BeTrue
        $rSpReadOnly.graphVerified.runnerHasWriteAppRole | Should -BeFalse

        # 7. Unverified / 403 on servicePrincipals/{resourceId} fails closed with APP_ROLE_UNVERIFIED
        $gSp403 = New-MockCaGraphState `
            -AppRoleAssignments @(@{
                appRoleId   = $readOnlyAppRoleId
                resourceId  = $graphSpId
                principalId = $runnerId
            }) `
            -SimulateResourceSp403 $true
        $rSp403 = & $script:CaPreflightScript -RunnerServicePrincipalId $runnerId `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gSp403.Invoker
        $rSp403.passed | Should -BeFalse
        $rSp403.graphVerified.runnerHasWriteAppRole | Should -BeTrue
        $rSp403.errorClasses | Should -Contain 'APP_ROLE_UNVERIFIED'
        $rSp403.failures | Should -Contain 'runner-has-unverified-app-role'
    }

    It 'Enforces test user ^avd-bm-test- UPN naming and zero directory admin roles when -RequireUserLookup is set' {
        $testUid = '11111111-2222-3333-4444-555555555555'
        $adminRoleId = '62e90394-69f5-4237-9190-012177145e10'

        $gOk = New-MockCaGraphState -UsersById @{
            $testUid = @{ id = $testUid; userPrincipalName = 'avd-bm-test-01@contoso.com' }
        }
        $rOk = & $script:CaPreflightScript -TestUserIds @($testUid) -RequireUserLookup `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All') `
            -GraphInvoker $gOk.Invoker
        $rOk.passed | Should -BeTrue
        $rOk.graphVerified.testUserPrefixViolations | Should -Be 0
        $rOk.graphVerified.testUserAdminRoleCount | Should -Be 0

        $gBadPrefix = New-MockCaGraphState -UsersById @{
            $testUid = @{ id = $testUid; userPrincipalName = 'normal.user@contoso.com' }
        }
        $rBadPrefix = & $script:CaPreflightScript -TestUserIds @($testUid) -RequireUserLookup `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All') `
            -GraphInvoker $gBadPrefix.Invoker
        $rBadPrefix.passed | Should -BeFalse
        $rBadPrefix.graphVerified.testUserPrefixViolations | Should -BeGreaterOrEqual 1

        $gAdminUser = New-MockCaGraphState `
            -UsersById @{ $testUid = @{ id = $testUid; userPrincipalName = 'avd-bm-test-01@contoso.com' } } `
            -RoleDefinitions @(@{ id = $adminRoleId; displayName = 'Global Administrator' }) `
            -RoleAssignments @(@{ principalId = $testUid; roleDefinitionId = $adminRoleId })
        $rAdminUser = & $script:CaPreflightScript -TestUserIds @($testUid) -RequireUserLookup `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All') `
            -GraphInvoker $gAdminUser.Invoker
        $rAdminUser.passed | Should -BeFalse
        $rAdminUser.graphVerified.testUserAdminRoleCount | Should -BeGreaterOrEqual 1
    }

    It 'Separates operatorAttestations from graphVerified and binds approval.json digest' {
        $approvalPath = Join-Path $TestDrive 'approval.json'
        $expectedDigest = ('a' * 64)
        $approvalJson = "{`"schema`":`"avdbm-approval/v1`",`"batchId`":`"b20261227-0100`",`"totalUsd`":12.50,`"batchEstimateDigest`":`"$expectedDigest`"}"
        [System.IO.File]::WriteAllText($approvalPath, $approvalJson, [System.Text.UTF8Encoding]::new($false))

        $graph = New-MockCaGraphState
        $res = & $script:CaPreflightScript `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') `
            -LicenseEntitlementConfirmed `
            -IncrementalLicenseCostUsd 4.25 `
            -SutLocalNonAdminConfirmed `
            -ApprovalFile $approvalPath `
            -GraphInvoker $graph.Invoker

        $res.operatorAttestations.licenseEntitlementConfirmed | Should -BeTrue
        $res.operatorAttestations.incrementalLicenseCostUsd | Should -Be 4.25
        $res.operatorAttestations.sutLocalNonAdminConfirmed | Should -BeTrue
        $res.operatorAttestations.batchEstimateDigest | Should -Be $expectedDigest
        $null -eq $res.graphVerified.licenseEntitlementConfirmed | Should -BeTrue
    }

    It 'Handles commercial, usgov, usgov -UseDodGraph, and fails closed on ussec/usnat without -GraphEndpointOverride' {
        foreach ($airGap in @('ussec', 'usnat')) {
            {
                & $script:CaPreflightScript -CloudProfile $airGap `
                    -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory')
            } | Should -Throw '*GraphEndpointOverride*'
        }

        {
            & $script:CaPreflightScript -CloudProfile 'ussec' -GraphEndpointOverride 'http://graph.microsoft.scloud' `
                -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory')
        } | Should -Throw '*https*'

        $gDod = New-MockCaGraphState
        $rDod = & $script:CaPreflightScript -CloudProfile 'usgov' -UseDodGraph `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gDod.Invoker
        $rDod.passed | Should -BeTrue
        ($gDod.SeenRequests[0].Uri) | Should -Match '^https://dod-graph\.microsoft\.us/v1\.0/'

        $gGov = New-MockCaGraphState
        $null = & $script:CaPreflightScript -CloudProfile 'usgov' `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gGov.Invoker
        ($gGov.SeenRequests[0].Uri) | Should -Match '^https://graph\.microsoft\.us/v1\.0/'

        $gComm = New-MockCaGraphState
        $null = & $script:CaPreflightScript -CloudProfile 'commercial' `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gComm.Invoker
        ($gComm.SeenRequests[0].Uri) | Should -Match '^https://graph\.microsoft\.com/v1\.0/'
    }

    It 'Enforces GET-only Graph calls, closed error-class redaction, and @odata.nextLink SSRF host/path rejection' {
        foreach ($badNext in @(
            'https://evil.contoso.com/v1.0/identity/conditionalAccess/policies?$skiptoken=1',
            'http://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=1',
            'https://graph.microsoft.com/v1.0/users?$skiptoken=1'
        )) {
            $gSsrf = New-MockCaGraphState -NextLinkOverride $badNext
            $rSsrf = & $script:CaPreflightScript `
                -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gSsrf.Invoker
            $rSsrf.passed | Should -BeFalse
            $rSsrf.errorClasses | Should -Contain 'INVALID_NEXTLINK'
            @($gSsrf.SeenRequests | Where-Object { $_.Uri -eq $badNext }).Count | Should -Be 0
        }

        $gErr = New-MockCaGraphState -ThrowErrorMessage 'Secret raw message with 11111111-2222-3333-4444-555555555555 and odata.error leak'
        $outErrPath = Join-Path $TestDrive 'ca-err-report.json'
        $rErr = & $script:CaPreflightScript `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') `
            -OutputPath $outErrPath -GraphInvoker $gErr.Invoker
        $rErr.passed | Should -BeFalse
        $errJson = Get-Content -LiteralPath $outErrPath -Raw -Encoding utf8
        $errJson | Should -Not -Match 'Secret raw message|odata\.error|11111111-2222-3333-4444-555555555555'
        (Protect-AvdV2RunRedaction -RunObject $errJson).Passed | Should -BeTrue
    }

    It 'Emits zero GUIDs, UPNs, domains, odata.error, or first-party app IDs in JSON report and passes Protect-AvdV2RunRedaction' {
        $testUid = '11111111-2222-3333-4444-555555555555'
        $policy = @{
            id          = '99999999-8888-7777-6666-555555555555'
            displayName = 'Contoso AVD Policy contoso.com'
            state       = 'enabledForReportingButNotEnforced'
            conditions  = @{
                applications = @{ includeApplications = @('9cdead84-a844-4324-93f2-b2e6bb768d07') }
                users        = @{ includeUsers = @('All'); excludeUsers = @($testUid); excludeGroups = @() }
            }
            grantControls = @{ operator = 'OR'; builtInControls = @('mfa') }
        }
        $graph = New-MockCaGraphState -Policies @($policy) -UsersById @{
            $testUid = @{ id = $testUid; userPrincipalName = 'avd-bm-test-01@contoso.com' }
        }
        $outPath = Join-Path $TestDrive 'ca-clean-report.json'
        $res = & $script:CaPreflightScript `
            -TenantContextLabel 'synthetic-lab' `
            -TestUserIds @($testUid) `
            -RequireUserLookup `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All') `
            -OutputPath $outPath `
            -GraphInvoker $graph.Invoker

        $res.passed | Should -BeTrue
        foreach ($req in $graph.SeenRequests) {
            $req.Method | Should -Be 'GET'
        }
        $jsonText = Get-Content -LiteralPath $outPath -Raw -Encoding utf8
        $jsonText | Should -Not -Match 'contoso\.com|odata\.error|9cdead84-a844-4324-93f2-b2e6bb768d07|50e95039-b200-4007-bc97-8d5790743a63'
        (Protect-AvdV2RunRedaction -RunObject $jsonText).Passed | Should -BeTrue
    }

    It 'Rejects adversarial @odata.nextLink payloads (userinfo, /beta/, traversal, duplicate loop, >100 pages)' {
        foreach ($badNext in @(
            'https://user@graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=1',
            'https://graph.microsoft.com/beta/identity/conditionalAccess/policies?$skiptoken=1',
            'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies/../users?$skiptoken=1',
            'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies%2f..%2fusers'
        )) {
            $gSsrf = New-MockCaGraphState -NextLinkOverride $badNext
            $rSsrf = & $script:CaPreflightScript `
                -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gSsrf.Invoker
            $rSsrf.passed | Should -BeFalse
            $rSsrf.errorClasses | Should -Contain 'INVALID_NEXTLINK'
        }

        $loopNext = 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$skiptoken=loop1'
        $gLoop = New-MockCaGraphState -NextLinkOverride $loopNext
        $rLoop = & $script:CaPreflightScript `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gLoop.Invoker
        $rLoop.passed | Should -BeFalse
        $rLoop.errorClasses | Should -Contain 'INVALID_NEXTLINK'

        $pageState = @{ idx = 0 }
        $manyInv = {
            param($Method, $Uri)
            if ($Uri -match '/v1\.0/identity/conditionalAccess/policies') {
                $pageState.idx++
                return @{
                    value             = @()
                    '@odata.nextLink' = "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?`$skiptoken=p$($pageState.idx)"
                }
            }
            return @{ value = @() }
        }.GetNewClosure()
        $rMany = & $script:CaPreflightScript `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $manyInv
        $rMany.passed | Should -BeFalse
        $rMany.errorClasses | Should -Contain 'INVALID_NEXTLINK'
        $pageState.idx | Should -BeLessOrEqual 100
    }

    It 'Fails closed on real Microsoft Graph appRoleAssignments carrying only appRoleId and resourceId without appRoleName' {
        $runnerId = '22222222-3333-4444-5555-666666666666'
        $gAppIdOnly = New-MockCaGraphState -AppRoleAssignments @(@{
            id                  = 'aaaaaaaa-1111-2222-3333-444444444444'
            appRoleId           = '9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8'
            principalId         = $runnerId
            principalType       = 'ServicePrincipal'
            resourceId          = '00000003-0000-0000-c000-000000000000'
            resourceDisplayName = 'Microsoft Graph'
        })
        $rAppIdOnly = & $script:CaPreflightScript -RunnerServicePrincipalId $runnerId `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gAppIdOnly.Invoker
        $rAppIdOnly.passed | Should -BeFalse
        $rAppIdOnly.failures.Count | Should -BeGreaterOrEqual 1
    }

    It 'Handles CA policy edge cases (includeUsers None, omitted includeUsers, excludeApplications, signInFrequency isEnabled=false)' {
        $pIncludeNone = @{
            id          = '99999999-8888-7777-6666-555555555551'
            displayName = 'Include None Policy'
            state       = 'enabled'
            conditions  = @{
                applications = @{ includeApplications = @('9cdead84-a844-4324-93f2-b2e6bb768d07') }
                users        = @{ includeUsers = @('None'); excludeUsers = @() }
            }
            grantControls = @{ operator = 'OR'; builtInControls = @('block') }
        }
        $gNone = New-MockCaGraphState -Policies @($pIncludeNone)
        $rNone = & $script:CaPreflightScript `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gNone.Invoker
        $rNone.passed | Should -BeTrue
        $rNone.graphVerified.blockingPoliciesCount | Should -Be 0

        $pGroupOnly = @{
            id          = '99999999-8888-7777-6666-555555555552'
            displayName = 'Group Only Policy'
            state       = 'enabled'
            conditions  = @{
                applications = @{ includeApplications = @('9cdead84-a844-4324-93f2-b2e6bb768d07') }
                users        = @{ includeGroups = @('aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee') }
            }
            grantControls = @{ operator = 'OR'; builtInControls = @('block') }
        }
        $gGroupOnly = New-MockCaGraphState -Policies @($pGroupOnly)
        $rGroupOnly = & $script:CaPreflightScript `
            -TestUserIds @('11111111-2222-3333-4444-555555555555') `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gGroupOnly.Invoker
        $rGroupOnly.passed | Should -BeTrue
        $rGroupOnly.graphVerified.blockingPoliciesCount | Should -Be 0

        $pExcludedApps = @{
            id          = '99999999-8888-7777-6666-555555555553'
            displayName = 'Excluded Client Apps Policy'
            state       = 'enabled'
            conditions  = @{
                applications = @{
                    includeApplications = @('All')
                    excludeApplications = @('9cdead84-a844-4324-93f2-b2e6bb768d07', '270efc09-cd0d-444b-a71f-39af4910ec45', '0af06dc6-e4b5-4f28-818e-e78e62d137a5')
                }
                users = @{ includeUsers = @('All') }
            }
            grantControls = @{ operator = 'OR'; builtInControls = @('mfa') }
        }
        $gExclApps = New-MockCaGraphState -Policies @($pExcludedApps)
        $rExclApps = & $script:CaPreflightScript `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gExclApps.Invoker
        $rExclApps.passed | Should -BeTrue
        $rExclApps.graphVerified.blockingPoliciesCount | Should -Be 0

        $pSifDisabled = @{
            id          = '99999999-8888-7777-6666-555555555554'
            displayName = 'Disabled SignInFrequency Policy'
            state       = 'enabled'
            conditions  = @{
                applications = @{ includeApplications = @('9cdead84-a844-4324-93f2-b2e6bb768d07') }
                users        = @{ includeUsers = @('All') }
            }
            grantControls   = @{ operator = 'OR'; builtInControls = @() }
            sessionControls = @{ signInFrequency = @{ isEnabled = $false; frequencyInterval = 'everyTime' } }
        }
        $gSifOff = New-MockCaGraphState -Policies @($pSifDisabled)
        $rSifOff = & $script:CaPreflightScript `
            -TokenScopesOrRoles @('Policy.Read.All', 'RoleManagement.Read.Directory') -GraphInvoker $gSifOff.Invoker
        $rSifOff.passed | Should -BeTrue
        $rSifOff.graphVerified.blockingPoliciesCount | Should -Be 0
    }
}

Describe '3. PR C Hygiene, Encoding & Help Parity' {
    It 'Enforces strict ASCII, UTF-8 no BOM, AST validity, AU limitation note, and .PARAMETER help parity across PR C files' {
        $caRaw = Get-Content -LiteralPath $script:CaPreflightScript -Raw -Encoding utf8
        $caRaw | Should -Match 'Administrative Units'

        $files = @($script:LeafScript, $script:HostEnrollScript, $script:SutClockScript, $script:CalScript, $script:CaPreflightScript, $script:SelfTestPath)
        foreach ($filePath in $files) {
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
