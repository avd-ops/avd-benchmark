#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:SelfTestPath = $PSCommandPath

    Import-Module (Join-Path $script:RepoRoot 'scripts' 'AvdBenchmarkV2.psm1') -Force
    Import-Module (Join-Path $script:RepoRoot 'scripts' 'runner' 'AvdBenchmarkRunner.psm1') -Force

    function script:Invoke-BicepBuildCheck {
        param([Parameter(Mandatory)][string]$BicepPath)

        $cmd = Get-Command bicep -ErrorAction SilentlyContinue
        if ($cmd) {
            $null = & $cmd.Source build $BicepPath --stdout
            return $LASTEXITCODE
        }
        if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
            $winBin = Join-Path $env:USERPROFILE '.azure' 'bin' 'bicep.exe'
            if (Test-Path -LiteralPath $winBin -PathType Leaf) {
                $null = & $winBin build $BicepPath --stdout
                return $LASTEXITCODE
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($HOME)) {
            $unixBin = Join-Path $HOME '.azure' 'bin' 'bicep'
            if (Test-Path -LiteralPath $unixBin -PathType Leaf) {
                $null = & $unixBin build $BicepPath --stdout
                return $LASTEXITCODE
            }
        }
        $azCmd = Get-Command az -ErrorAction SilentlyContinue
        if ($azCmd) {
            $null = & $azCmd.Source bicep build --file $BicepPath --stdout
            return $LASTEXITCODE
        }
        throw 'Neither bicep nor az bicep is available.'
    }

    function script:New-TestBatchPki {
        param([string]$BatchId = 'b20261226-0900')

        $caRsa = [System.Security.Cryptography.RSA]::Create(2048)
        $caReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            "CN=avdbm-ca-$BatchId",
            $caRsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        )
        $caReq.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true)
        )
        $caReq.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign -bor
                [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CrlSign,
                $true
            )
        )
        $now = [DateTimeOffset]::UtcNow
        $caCert = $caReq.CreateSelfSigned($now.AddMinutes(-5), $now.AddHours(24))

        $issueLeaf = {
            param(
                [string]$Role,
                [string[]]$EkuOids,
                [string]$SanDns,
                [string]$SanUri
            )
            $leafRsa = [System.Security.Cryptography.RSA]::Create(2048)
            $leafReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                "CN=$Role-01.$BatchId",
                $leafRsa,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
            )
            $leafReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true)
            )
            $leafReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                    [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature -bor
                    [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyEncipherment,
                    $true
                )
            )
            $oids = [System.Security.Cryptography.OidCollection]::new()
            foreach ($oidStr in $EkuOids) {
                $null = $oids.Add([System.Security.Cryptography.Oid]::new($oidStr))
            }
            $leafReq.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false)
            )
            $sanBuilder = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
            if ($SanDns) {
                $sanBuilder.AddDnsName($SanDns)
                if ($SanDns -like 'sut.*' -or $SanDns -like 'sidecar.*') {
                    $sanBuilder.AddDnsName('localhost')
                    $sanBuilder.AddIpAddress([System.Net.IPAddress]::Loopback)
                }
            }
            if ($SanUri) {
                $sanBuilder.AddUri([Uri]$SanUri)
            }
            $leafReq.CertificateExtensions.Add($sanBuilder.Build())
            $serial = [byte[]]::new(8)
            [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
            $signed = $leafReq.Create($caCert, $now.AddMinutes(-2), $now.AddHours(4), $serial)
            return [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($signed, $leafRsa)
        }

        return [pscustomobject]@{
            CaCert             = $caCert
            Driver             = & $issueLeaf 'driver' @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.61111.1.1') "driver.$BatchId.avdbm.local" "urn:avdbm:role:driver:$BatchId"
            Sut                = & $issueLeaf 'sut' @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.61111.1.2') "sut.$BatchId.avdbm.local" "urn:avdbm:role:sut:$BatchId"
            WrongRole          = & $issueLeaf 'wrong' @('1.3.6.1.5.5.7.3.2') "driver.$BatchId.avdbm.local" "urn:avdbm:role:driver:$BatchId"
            ForgedDnsSan       = & $issueLeaf 'driver' @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.61111.1.1') 'driver.evil.com' "urn:avdbm:role:driver:$BatchId"
            EmptyBatchSan      = & $issueLeaf 'driver' @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.61111.1.1') "driver.$BatchId.avdbm.local" 'urn:avdbm:role:driver:'
            MismatchedBatchSan = & $issueLeaf 'driver' @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.61111.1.1') 'driver.batch1.avdbm.local' 'urn:avdbm:role:driver:batch2'
        }
    }

    function script:Export-TestX509PemFiles {
        param(
            [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
            [Parameter(Mandatory)][string]$CertPath,
            [string]$KeyPath = ''
        )
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        $certPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE', $Cert.RawData))
        [System.IO.File]::WriteAllText($CertPath, $certPem, $utf8NoBom)
        if (-not [string]::IsNullOrWhiteSpace($KeyPath)) {
            $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
            try {
                $keyPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('PRIVATE KEY', $rsa.ExportPkcs8PrivateKey()))
                [System.IO.File]::WriteAllText($KeyPath, $keyPem, $utf8NoBom)
            }
            finally {
                $rsa.Dispose()
            }
        }
    }
}

Describe '1. Driver VM Bicep & driver-bootstrap.ps1' {
    function script:Get-CompiledArmTemplate {
        param([Parameter(Mandatory)][string]$BicepPath)

        $cmd = Get-Command bicep -ErrorAction SilentlyContinue
        if ($cmd) {
            $out = & $cmd.Source build $BicepPath --stdout
        }
        elseif (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE) -and (Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.azure' 'bin' 'bicep.exe') -PathType Leaf)) {
            $out = & (Join-Path $env:USERPROFILE '.azure' 'bin' 'bicep.exe') build $BicepPath --stdout
        }
        elseif (-not [string]::IsNullOrWhiteSpace($HOME) -and (Test-Path -LiteralPath (Join-Path $HOME '.azure' 'bin' 'bicep') -PathType Leaf)) {
            $out = & (Join-Path $HOME '.azure' 'bin' 'bicep') build $BicepPath --stdout
        }
        else {
            $azCmd = Get-Command az -ErrorAction SilentlyContinue
            if (-not $azCmd) { throw 'Neither bicep nor az bicep is available.' }
            $out = & $azCmd.Source bicep build --file $BicepPath --stdout
        }
        if ($LASTEXITCODE -ne 0) {
            throw "bicep build failed ($LASTEXITCODE) for $BicepPath"
        }
        return ($out -join "`n") | ConvertFrom-Json
    }

    It 'Compiles infra/driver-vm/main.bicep cleanly with Wave 2 KV/NSG params, Dasv6 NVMe/AccNet guards, and zero commercial endpoints' {
        $bicepPath = Join-Path $script:RepoRoot 'infra' 'driver-vm' 'main.bicep'
        $arm = Get-CompiledArmTemplate -BicepPath $bicepPath
        $arm.parameters.vmSize.allowedValues | Should -Contain 'Standard_D4as_v6'
        $arm.parameters.vmSize.allowedValues | Should -Contain 'Standard_D8as_v6'
        $arm.parameters.diskControllerType.defaultValue | Should -Match "endsWith.*'_v6'.*'NVMe'.*'SCSI'"
        $arm.variables.effectiveDiskControllerType | Should -Match "isV6Sku.*'NVMe'"
        $arm.variables.effectiveAcceleratedNetworking | Should -Match 'isV6Sku.*true'

        $raw = Get-Content -LiteralPath $bicepPath -Raw
        $raw | Should -Not -Match 'core\.windows\.net|vault\.azure\.net|management\.azure\.com|opinsights\.azure\.com|wvd\.microsoft\.com|azurecr\.io|azurewebsites\.net|database\.windows\.net|servicebus\.windows\.net|cloudapp\.azure\.com'
        foreach ($token in @('batchId', 'sessionsPerDriverVm', '@allowed([1])', 'driverIndex', 'batchKeyVaultName', 'batchKeyVaultSecretName', 'enableNsg', 'nsgAllowedSourcePrefixes', 'environment().suffixes.keyvaultDns')) {
            $raw | Should -Match ([regex]::Escape($token))
        }
    }

    It 'Keeps driver SKU catalogs synchronized across schemas, AvdBenchmarkV2.psm1, and driver-bootstrap.ps1' {
        $runSchema = Get-Content -Raw -LiteralPath (Join-Path $script:RepoRoot 'contracts' 'benchmark-run-v2.schema.json') | ConvertFrom-Json
        $batchSchema = Get-Content -Raw -LiteralPath (Join-Path $script:RepoRoot 'contracts' 'benchmark-batch.schema.json') | ConvertFrom-Json
        $runDriverSkus = @($runSchema.properties.driverTopology.properties.driverVmSku.enum | Sort-Object)
        $batchDriverSkus = @($batchSchema.'$defs'.trialParams.properties.driverVmSku.enum | Sort-Object)
        $v2Text = Get-Content -Raw -LiteralPath (Join-Path $script:RepoRoot 'scripts' 'AvdBenchmarkV2.psm1')
        $bootText = Get-Content -Raw -LiteralPath (Join-Path $script:RepoRoot 'infra' 'driver-vm' 'driver-bootstrap.ps1')
        $v2Block = [regex]::Match($v2Text, '(?s)\$script:AllowedDriverSkus\s*=\s*@\{(.*?)\r?\n\}').Groups[1].Value
        $v2DriverSkus = @([regex]::Matches($v2Block, "'(Standard_[A-Za-z0-9_]+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object)
        $bootBlock = [regex]::Match($bootText, '(?s)\$script:DriverSkuCatalog\s*=\s*@\{(.*?)\r?\n\}').Groups[1].Value
        $bootCatalogSkus = @([regex]::Matches($bootBlock, "'(Standard_[A-Za-z0-9_]+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object)

        ($batchDriverSkus -join ',') | Should -Be ($runDriverSkus -join ',')
        ($v2DriverSkus -join ',') | Should -Be ($runDriverSkus -join ',')
        ($bootCatalogSkus -join ',') | Should -Be ($runDriverSkus -join ',')
        $runDriverSkus | Should -Contain 'Standard_D4as_v6'
        $runDriverSkus | Should -Contain 'Standard_D8as_v6'
    }

    It 'Enforces Winlogon + LsaStorePrivateData, reparse-point refusal, interactive session, and >=30s saturation guard' {
        $bootstrapPath = Join-Path $script:RepoRoot 'infra' 'driver-vm' 'driver-bootstrap.ps1'
        Test-Path -LiteralPath $bootstrapPath -PathType Leaf | Should -BeTrue
        $raw = Get-Content -LiteralPath $bootstrapPath -Raw
        $raw | Should -Match 'LsaStorePrivateData'
        $raw | Should -Match 'OpenInputDesktop'
        $raw | Should -Match 'CreateJobObjectW'
        $raw | Should -Match '0x2000|KILL_ON_JOB_CLOSE'

        $scratchRoot = Join-Path $TestDrive 'driver-scratch'
        $secretsRoot = Join-Path $TestDrive 'driver-secrets'
        New-Item -ItemType Directory -Path $scratchRoot, $secretsRoot -Force | Out-Null

        # Reject non-bmdriver or multi-session attempts
        { & $bootstrapPath -Action ConfigureAutoLogon -LocalUsername 'admin' -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot } | Should -Throw
        { & $bootstrapPath -Action Bootstrap -SessionsPerDriverVm 2 -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot } | Should -Throw

        $regWrites = [System.Collections.Generic.List[hashtable]]::new()
        $lsaWrites = [System.Collections.Generic.List[hashtable]]::new()

        $kvFetcher = { param($Vault, $SecretName, $Suffix) return 'ephemeral-test-pass-value' }
        $acctProv = { param($User) return @{ provisioned = $true; username = $User } }
        $regWriter = { param($Path, $Values) $regWrites.Add(@{ path = $Path; values = $Values }) }
        $lsaWriter = { param($KeyName, $SecretVal) $lsaWrites.Add(@{ key = $KeyName; value = $SecretVal }) }

        $null = & $bootstrapPath -Action ConfigureAutoLogon -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot `
            -KeyVaultName 'kv-bm-test' -AutoLogonCount 2 `
            -KeyVaultSecretFetcher $kvFetcher -LocalAccountProvisioner $acctProv `
            -RegistryWriter $regWriter -LsaSecretWriter $lsaWriter

        $regWrites.Count | Should -BeGreaterOrEqual 1
        $winlogon = $regWrites[0].values
        $winlogon['AutoAdminLogon'] | Should -Be '1'
        $winlogon['DefaultUserName'] | Should -Be 'bmdriver'
        $winlogon['DefaultDomainName'] | Should -Be '.'
        $winlogon['AutoLogonCount'] | Should -Be 2
        ($winlogon['AutoLogonCount'] -is [int]) | Should -BeTrue
        $winlogon.ContainsKey('DefaultPassword') | Should -BeFalse
        $lsaWrites[0].key | Should -Be 'DefaultPassword'
        $lsaWrites[0].value | Should -Be 'ephemeral-test-pass-value'

        # Cleanup clears LSA secret and resets AutoAdminLogon and REG_DWORD AutoLogonCount
        $null = & $bootstrapPath -Action Cleanup -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot `
            -RegistryWriter $regWriter -LsaSecretWriter $lsaWriter
        $lastLsa = $lsaWrites[$lsaWrites.Count - 1]
        $null -eq $lastLsa.value | Should -BeTrue
        $cleanupWinlogon = $regWrites[$regWrites.Count - 1].values
        $cleanupWinlogon['AutoAdminLogon'] | Should -Be '0'
        $cleanupWinlogon['AutoLogonCount'] | Should -Be 0
        ($cleanupWinlogon['AutoLogonCount'] -is [int]) | Should -BeTrue

        # Pre-live Windows 11 contract checks: DWord, Users group, Start non-admin ACL safety, pwsh path, @secure customDataBase64
        $bootstrapRaw = Get-Content -LiteralPath $bootstrapPath -Raw -Encoding utf8
        $bootstrapRaw | Should -Match "New-ItemProperty\s+-LiteralPath\s+\`$script:WinlogonRegistryPath.*-PropertyType\s+\`$propType"
        $bootstrapRaw | Should -Match "Add-LocalGroupMember\s+-Group\s+'Users'\s+-Member\s+\`$Username"
        $bootstrapRaw | Should -Match "Join-Path\s+\`$PSHOME\s+'pwsh\.exe'"
        $startBlockMatch = [regex]::Match($bootstrapRaw, "(?s)'Start'\s*\{(.*?)'Poll'\s*\{")
        $startBlockMatch.Success | Should -BeTrue
        $startBlockMatch.Groups[1].Value | Should -Not -Match 'Invoke-DriverPrepareScratch'
        $startBlockMatch.Groups[1].Value | Should -Not -Match 'Set-DriverProtectedDirectoryAcl'

        $sidecarBicepRaw = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'infra' 'sidecar-vm' 'main.bicep') -Raw -Encoding utf8
        $sidecarBicepRaw | Should -Match "(?s)@secure\(\)\s+@description\('[^']*customData[^']*'\)\s+param\s+customDataBase64\s+string"

        # PrepareScratch per-SID ACL + reparse refusal
        $sidRes = & $bootstrapPath -Action PrepareScratch -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot -DriverSid 'S-1-5-21-100-200-300-1001'
        Test-Path -LiteralPath (Join-Path $scratchRoot 'S-1-5-21-100-200-300-1001') -PathType Container | Should -BeTrue

        if ($IsWindows) {
            $junctionTarget = Join-Path $TestDrive 'junction-target'
            $junctionPath = Join-Path $scratchRoot 'S-1-5-21-100-200-300-1002'
            New-Item -ItemType Directory -Path $junctionTarget -Force | Out-Null
            $null = & cmd /c mklink /J "`"$junctionPath`"" "`"$junctionTarget`""
            { & $bootstrapPath -Action PrepareScratch -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot -DriverSid 'S-1-5-21-100-200-300-1002' } | Should -Throw '*reparse*'
        }

        # Interactive session fail-closed on Session 0 / locked desktop
        $guardInstallRoot = Join-Path $TestDrive 'drv-guard-install'
        New-Item -ItemType Directory -Path $guardInstallRoot -Force | Out-Null
        $guardStub = Join-Path $guardInstallRoot 'stub-runner.ps1'
        [System.IO.File]::WriteAllText($guardStub, "# stub`n", [System.Text.UTF8Encoding]::new($false))
        $guardHash = (Get-FileHash -LiteralPath $guardStub -Algorithm SHA256).Hash.ToLowerInvariant()
        [System.IO.File]::WriteAllText(
            (Join-Path $guardInstallRoot 'manifest.sha256.json'),
            (@{ schema = 'avd-benchmark-rpa-manifest/v1'; files = @(@{ path = 'stub-runner.ps1'; sha256 = $guardHash }) } | ConvertTo-Json -Depth 4),
            [System.Text.UTF8Encoding]::new($false)
        )
        {
            & $bootstrapPath -Action Start -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot -DriverSid 'S-1-5-21-100-200-300-1001' `
                -InstallRoot $guardInstallRoot `
                -CanaryEndpoints @('example.com:443', '203.0.113.1:443') `
                -InternalHealthEndpoint '10.0.0.4:443' `
                -EgressProbe { param($ep, $role) return @{ Connected = ($role -eq 'internal') } } `
                -SessionValidator { return @{ sessionId = 0; desktopName = 'Winlogon' } }
        } | Should -Throw '*SessionId*'

        # Failed Start writes a best-effort phase=failed diagnostic record to driver-progress.jsonl
        $failProgressPath = Join-Path $scratchRoot 'S-1-5-21-100-200-300-1001' 'driver-progress.jsonl'
        Test-Path -LiteralPath $failProgressPath -PathType Leaf | Should -BeTrue
        $failLines = @(Get-Content -LiteralPath $failProgressPath | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_ | ConvertFrom-Json })
        $failLines.Count | Should -Be 1
        $failLines[0].phase | Should -Be 'failed'
        $failLines[0].error | Should -Match 'SessionId'

        if ($IsWindows) {
            # Verify non-inheriting Traverse|ReadAttributes ACE on ScratchRoot, FullControl on per-SID dir, and zero SID ACE on SecretsRoot
            $testSidObj = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-21-100-200-300-1001')
            $scratchAcl = Get-Acl -LiteralPath $scratchRoot
            $scratchSidRules = @($scratchAcl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $testSidObj.Value })
            $scratchSidRules.Count | Should -Be 1
            $scratchSidRules[0].AccessControlType | Should -Be 'Allow'
            $scratchSidRules[0].InheritanceFlags | Should -Be ([System.Security.AccessControl.InheritanceFlags]::None)
            $expectedTraverse = [System.Security.AccessControl.FileSystemRights]::Traverse -bor [System.Security.AccessControl.FileSystemRights]::ReadAttributes
            $actualNoSync = [System.Security.AccessControl.FileSystemRights](([int]$scratchSidRules[0].FileSystemRights) -band (-bnot [int][System.Security.AccessControl.FileSystemRights]::Synchronize))
            $actualNoSync | Should -Be $expectedTraverse
            (($scratchSidRules[0].FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::ListDirectory) -eq 0) | Should -BeTrue
            (($scratchSidRules[0].FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Write) -eq 0) | Should -BeTrue

            $perSidAcl = Get-Acl -LiteralPath (Join-Path $scratchRoot 'S-1-5-21-100-200-300-1001')
            $perSidRules = @($perSidAcl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $testSidObj.Value })
            $perSidRules.Count | Should -Be 1
            $perSidRules[0].FileSystemRights | Should -Be ([System.Security.AccessControl.FileSystemRights]::FullControl)
            $perSidRules[0].InheritanceFlags | Should -Be ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit)

            $secretsAcl = Get-Acl -LiteralPath $secretsRoot
            $secretsSidRules = @($secretsAcl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $testSidObj.Value })
            $secretsSidRules.Count | Should -Be 0

            # Live Windows CREATE_SUSPENDED + AssignProcessToJobObject smoke test with a real fast-exiting binary
            $jobInstallRoot = Join-Path $TestDrive 'drv-live-job-install'
            $jobScratchRoot = Join-Path $TestDrive 'drv-live-job-scratch'
            $jobSecretsRoot = Join-Path $TestDrive 'drv-live-job-secrets'
            New-Item -ItemType Directory -Path $jobInstallRoot -Force | Out-Null
            $cscPath = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
            $liveExe = Join-Path $jobInstallRoot 'fast-probe.exe'
            $liveCs = Join-Path $TestDrive 'fast-probe.cs'
            [System.IO.File]::WriteAllText($liveCs, "class P { static int Main(string[] args) { return 0; } }`n", [System.Text.UTF8Encoding]::new($false))
            & $cscPath /nologo /target:exe /out:$liveExe $liveCs
            $LASTEXITCODE | Should -Be 0
            $liveHash = (Get-FileHash -LiteralPath $liveExe -Algorithm SHA256).Hash.ToLowerInvariant()
            [System.IO.File]::WriteAllText(
                (Join-Path $jobInstallRoot 'manifest.sha256.json'),
                (@{ schema = 'avd-benchmark-rpa-manifest/v1'; files = @(@{ path = 'fast-probe.exe'; sha256 = $liveHash }) } | ConvertTo-Json -Depth 4),
                [System.Text.UTF8Encoding]::new($false)
            )
            $null = & $bootstrapPath -Action PrepareScratch -ScratchRoot $jobScratchRoot -SecretsRoot $jobSecretsRoot -DriverSid 'S-1-5-21-100-200-300-1001'
            $liveStart = & $bootstrapPath -Action Start -ScratchRoot $jobScratchRoot -SecretsRoot $jobSecretsRoot -DriverSid 'S-1-5-21-100-200-300-1001' `
                -InstallRoot $jobInstallRoot `
                -ScenarioRunnerPath $liveExe `
                -CanaryEndpoints @('example.com:443', '203.0.113.1:443') `
                -InternalHealthEndpoint '10.0.0.4:443' `
                -EgressProbe { param($ep, $role) return @{ Connected = ($role -eq 'internal') } } `
                -SessionValidator { return @{ SessionId = 1; InputDesktopName = 'Default' } }
            $liveStart.KillOnJobClose | Should -BeTrue
            $liveStart.JobResult.ExitCode | Should -Be 0
            $liveStart.JobResult.JobLimitFlags | Should -Be '0x00002000'
            $liveStart.JobResult.Details.ProcessId | Should -BeGreaterThan 0
        }

        # Saturation guard: <30s must not trip, >=30s must trip
        $telemPath = Join-Path $TestDrive 'driver-telem.json'
        $sub30 = & $bootstrapPath -Action CheckSaturation -DriverVmSku 'Standard_D4s_v5' `
            -SampleCpuPct 92 -SampleAvailMemoryMiB 8192 -SampleEgressMbps 100 -SustainedBreachSeconds 20 -TelemetryOutputPath $telemPath
        $sub30.driverSaturated | Should -BeFalse

        $over30 = & $bootstrapPath -Action CheckSaturation -DriverVmSku 'Standard_NV4ads_V710_v5' `
            -SampleCpuPct 85 -SampleGpuDecodePct 90 -SampleAvailMemoryMiB 1024 -SampleEgressMbps 3500 -SustainedBreachSeconds 30 -TelemetryOutputPath $telemPath
        $over30.driverSaturated | Should -BeTrue
        Test-Path -LiteralPath $telemPath -PathType Leaf | Should -BeTrue

        $d4v6Ok = & $bootstrapPath -Action CheckSaturation -DriverVmSku 'Standard_D4as_v6' `
            -SampleCpuPct 40 -SampleAvailMemoryMiB 2458 -SampleEgressMbps 9999 -SustainedBreachSeconds 30
        $d4v6Ok.driverSaturated | Should -BeFalse

        $d4v6Sat = & $bootstrapPath -Action CheckSaturation -DriverVmSku 'Standard_D4as_v6' `
            -SampleCpuPct 40 -SampleAvailMemoryMiB 2458 -SampleEgressMbps 10000 -SustainedBreachSeconds 30
        $d4v6Sat.driverSaturated | Should -BeTrue

        $d8v6MemSat = & $bootstrapPath -Action CheckSaturation -DriverVmSku 'Standard_D8as_v6' `
            -SampleCpuPct 40 -SampleAvailMemoryMiB 4915 -SampleEgressMbps 100 -SustainedBreachSeconds 30
        $d8v6MemSat.driverSaturated | Should -BeTrue
    }

    It 'Forwards -ScenarioRunnerPath in RegisterTask, runs Start->Poll->Collect happy path, and refuses dangling or nested junctions' {
        $bootstrapPath = Join-Path $script:RepoRoot 'infra' 'driver-vm' 'driver-bootstrap.ps1'
        $scratchRoot = Join-Path $TestDrive 'drv-flow-scratch'
        $secretsRoot = Join-Path $TestDrive 'drv-flow-secrets'
        $installRoot = Join-Path $TestDrive 'drv-flow-install'
        New-Item -ItemType Directory -Path $installRoot -Force | Out-Null
        $runnerStub = Join-Path $installRoot 'scenario-runner.ps1'
        [System.IO.File]::WriteAllText($runnerStub, "# stub`n", [System.Text.UTF8Encoding]::new($false))
        $runnerHash = (Get-FileHash -LiteralPath $runnerStub -Algorithm SHA256).Hash.ToLowerInvariant()
        [System.IO.File]::WriteAllText(
            (Join-Path $installRoot 'manifest.sha256.json'),
            (@{ schema = 'avd-benchmark-rpa-manifest/v1'; files = @(@{ path = 'scenario-runner.ps1'; sha256 = $runnerHash }) } | ConvertTo-Json -Depth 4),
            [System.Text.UTF8Encoding]::new($false)
        )
        $sid = 'S-1-5-21-100-200-300-1001'

        $reg = & $bootstrapPath -Action RegisterTask -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot -DriverSid $sid `
            -ScenarioRunnerPath $runnerStub -TaskOperator { param($op, $spec) return $spec }
        $reg.Registered | Should -BeTrue
        $reg.Details.actionTarget | Should -BeLike '*driver-bootstrap.ps1'
        $reg.Details.actionArgument | Should -Match '-Action Start'
        $reg.Details.actionArgument | Should -Match '-ScenarioRunnerPath'
        $reg.Details.scenarioRunnerPath | Should -Be $runnerStub

        $startRes = & $bootstrapPath -Action Start -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot -DriverSid $sid `
            -InstallRoot $installRoot `
            -CanaryEndpoints @('example.com:443', '203.0.113.1:443') `
            -InternalHealthEndpoint '10.0.0.4:443' `
            -EgressProbe { param($ep, $role) return @{ Connected = ($role -eq 'internal') } } `
            -ScenarioRunnerPath $runnerStub `
            -SessionValidator { return @{ SessionId = 2; InputDesktopName = 'Default' } } `
            -JobProcessRunner { param($exe, $argList, $timeout, $meta) return @{ ExitCode = 0 } }
        $startRes.SessionVerified | Should -BeTrue
        $startRes.SessionId | Should -Be 2
        $startRes.InputDesktopName | Should -Be 'Default'
        $startRes.KillOnJobClose | Should -BeTrue
        Test-Path -LiteralPath $startRes.ProgressPath -PathType Leaf | Should -BeTrue

        $pollRes = & $bootstrapPath -Action Poll -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot -DriverSid $sid `
            -DriverVmSku 'Standard_D4s_v5' -SampleCpuPct 25 -SampleAvailMemoryMiB 8192 -SampleEgressMbps 50 -SustainedBreachSeconds 0 `
            -TaskOperator { param($op, $spec) return @{ State = 'Running' } }
        $pollRes.ProgressRecords | Should -Be 1
        $pollRes.DriverSaturated | Should -BeFalse

        $collectTelem = Join-Path $TestDrive 'drv-collect-telem.json'
        $collectRes = & $bootstrapPath -Action Collect -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot -DriverSid $sid `
            -DriverVmSku 'Standard_D4s_v5' -SampleCpuPct 25 -SampleAvailMemoryMiB 8192 -SampleEgressMbps 50 -SustainedBreachSeconds 0 `
            -TelemetryOutputPath $collectTelem `
            -TaskOperator { param($op, $spec) return @{ State = 'Ready'; LastTaskResult = 0 } }
        $collectRes.ProgressRecords.Count | Should -Be 1
        $collectRes.DriverSaturated | Should -BeFalse
        Test-Path -LiteralPath $collectTelem -PathType Leaf | Should -BeTrue

        if ($IsWindows) {
            # Dangling junction refused by PrepareScratch
            $danglingTarget = Join-Path $TestDrive 'drv-dangling-target'
            $danglingPath = Join-Path $scratchRoot 'S-1-5-21-100-200-300-1009'
            New-Item -ItemType Directory -Path $danglingTarget -Force | Out-Null
            $null = & cmd /c mklink /J "`"$danglingPath`"" "`"$danglingTarget`""
            Remove-Item -LiteralPath $danglingTarget -Force
            { & $bootstrapPath -Action PrepareScratch -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot -DriverSid 'S-1-5-21-100-200-300-1009' } | Should -Throw '*reparse*'

            # Nested junction inside ScratchRoot refused by Cleanup without deleting target sentinel
            $cleanScratch = Join-Path $TestDrive 'drv-nested-scratch'
            $cleanSecrets = Join-Path $TestDrive 'drv-nested-secrets'
            $extTarget = Join-Path $TestDrive 'drv-ext-target'
            New-Item -ItemType Directory -Path (Join-Path $cleanScratch 'sub'), $cleanSecrets, $extTarget -Force | Out-Null
            $sentinel = Join-Path $extTarget 'sentinel.txt'
            [System.IO.File]::WriteAllText($sentinel, 'keep-me', [System.Text.UTF8Encoding]::new($false))
            $nestedLink = Join-Path $cleanScratch 'sub' 'nested'
            $null = & cmd /c mklink /J "`"$nestedLink`"" "`"$extTarget`""
            {
                & $bootstrapPath -Action Cleanup -ScratchRoot $cleanScratch -SecretsRoot $cleanSecrets `
                    -RegistryWriter { param($p, $v) } -LsaSecretWriter { param($k, $v) } `
                    -LocalAccountProvisioner { param($u, $act, $pw) } -TaskOperator { param($op, $s) }
            } | Should -Throw '*reparse*'
            Test-Path -LiteralPath $sentinel -PathType Leaf | Should -BeTrue
        }
    }
}

Describe '2. Sidecar VM Bicep, cloud-init.yaml & mock_responder.py' {
    It 'Compiles infra/sidecar-vm/main.bicep cleanly with zero commercial endpoints, Dasv6 NVMe/AccNet derivation, and strict network isolation' {
        $bicepPath = Join-Path $script:RepoRoot 'infra' 'sidecar-vm' 'main.bicep'
        Test-Path -LiteralPath $bicepPath -PathType Leaf | Should -BeTrue
        $arm = Get-CompiledArmTemplate -BicepPath $bicepPath
        $arm.parameters.vmSize.allowedValues | Should -Contain 'Standard_D2as_v6'
        $arm.variables.isV6Sku | Should -Match "endsWith.*'_v6'"
        $arm.variables.storageProfile | Should -Match "diskControllerType.*'NVMe'"
        $arm.variables.storageProfile | Should -Match 'baseStorageProfile'
        $nicRes = @($arm.resources | Where-Object { $_.type -eq 'Microsoft.Network/networkInterfaces' })[0]
        $nicRes.properties.enableAcceleratedNetworking | Should -Match 'isV6Sku'

        $raw = Get-Content -LiteralPath $bicepPath -Raw
        $raw | Should -Not -Match 'core\.windows\.net|vault\.azure\.net|management\.azure\.com|opinsights\.azure\.com|wvd\.microsoft\.com|azurecr\.io|azurewebsites\.net|database\.windows\.net|servicebus\.windows\.net|cloudapp\.azure\.com'
        $raw | Should -Match 'deploySidecar'
        $raw | Should -Match 'disableBgpRoutePropagation:\s*true'
        $raw | Should -Match 'DenyInternetOutbound'
        $raw | Should -Match 'disablePasswordAuthentication:\s*true'
        $raw | Should -Not -Match 'defaultOutboundAccess\s*:'
        $raw | Should -Not -Match 'param\s+diskControllerType'
    }

    It 'Enforces cloud-init.yaml <64 KiB, zero package manager downloads, 0600 secrets, and neutral hostname egress check' {
        $cloudInitPath = Join-Path $script:RepoRoot 'infra' 'sidecar-vm' 'cloud-init.yaml'
        Test-Path -LiteralPath $cloudInitPath -PathType Leaf | Should -BeTrue
        $bytes = [System.IO.File]::ReadAllBytes($cloudInitPath)
        $bytes.Length | Should -BeLessThan 65536

        $text = [System.Text.Encoding]::UTF8.GetString($bytes)
        $text | Should -Match 'package_update:\s*false'
        $text | Should -Match 'package_upgrade:\s*false'
        $text | Should -Not -Match '\b(apt-get|apt\s+install|yum\s+install|dnf\s+install|pip\s+install)\b'
        $text | Should -Match '/etc/avdbm/secrets'
        $text | Should -Match '0600'
        $text | Should -Match 'sha256sum'
        $text | Should -Match 'example\.com'
        $text | Should -Match 'avdbm-mock-responder\.service'
    }

    It 'Passes Python stdlib mock_responder unittest suite and uvx ruff check' {
        $py = Get-Command python -ErrorAction SilentlyContinue
        $py | Should -Not -BeNullOrEmpty
        & $py.Source -B -m unittest discover -s (Join-Path $script:RepoRoot 'tests') -p 'test_*.py' -v
        $LASTEXITCODE | Should -Be 0

        $uvx = Get-Command uvx -ErrorAction SilentlyContinue
        $uvx | Should -Not -BeNullOrEmpty
        & $uvx.Source ruff check (Join-Path $script:RepoRoot 'infra' 'sidecar-vm' 'mock_responder.py') (Join-Path $script:RepoRoot 'tests' 'test_mock_responder.py')
        $LASTEXITCODE | Should -Be 0
    }
}

Describe '3. Decoupled Monotonic Clock Calibration (SUT Primary & Optional Sidecar Cross-Check)' {
    It 'Enforces CustomRootTrust + NoRevocation on SUT responder and passes loopback mTLS vs wrong-role rejection' {
        $sutScript = Join-Path $script:RepoRoot 'scripts' 'calibration' 'Start-AvdSutClockResponder.ps1'
        Test-Path -LiteralPath $sutScript -PathType Leaf | Should -BeTrue
        $raw = Get-Content -LiteralPath $sutScript -Raw
        $raw | Should -Match 'CustomRootTrust'
        $raw | Should -Match 'RevocationMode'
        $raw | Should -Match 'NoCheck'
        $raw | Should -Match 'Stopwatch'
        $raw | Should -Match '1\.3\.6\.1\.4\.1\.61111\.1\.1'

        $pki = New-TestBatchPki -BatchId 'b20261226-0900'
        $ok = & $sutScript -Once -CaCertificate $pki.CaCert -ServerCertificate $pki.Sut -TestClientCertificate $pki.Driver
        $ok.StatusCode | Should -Be 200
        $ok.Payload.schema | Should -Be 'avdbm-clock-sample/v1'
        $ok.Payload.serverRole | Should -Be 'sut'
        $ok.Payload.clientRole | Should -Be 'driver'

        $bad = & $sutScript -Once -CaCertificate $pki.CaCert -ServerCertificate $pki.Sut -TestClientCertificate $pki.WrongRole
        $bad.StatusCode | Should -Be 403

        foreach ($badCert in @($pki.ForgedDnsSan, $pki.EmptyBatchSan, $pki.MismatchedBatchSan)) {
            $sanReject = & $sutScript -Once -CaCertificate $pki.CaCert -ServerCertificate $pki.Sut -TestClientCertificate $badCert
            $sanReject.StatusCode | Should -Be 403
        }
    }

    It 'Enables TCP_NODELAY and coalesces HTTP header/body writes on SUT and sidecar responders' {
        $sutScript = Join-Path $script:RepoRoot 'scripts' 'calibration' 'Start-AvdSutClockResponder.ps1'
        $sutRaw = Get-Content -LiteralPath $sutScript -Raw
        $sutRaw | Should -Match '\$client\.NoDelay\s*=\s*\$true'
        $sutFnMatch = [regex]::Match($sutRaw, '(?s)function Write-SutHttpJsonResponse\s*\{.*?\r?\n\}')
        $sutFnMatch.Success | Should -BeTrue
        $sutFnBody = $sutFnMatch.Value
        $sutFnBody | Should -Match '\[System\.Buffer\]::BlockCopy'
        ([regex]::Matches($sutFnBody, '\$Stream\.Write\(')).Count | Should -Be 1

        $sidecarScript = Join-Path $script:RepoRoot 'infra' 'sidecar-vm' 'mock_responder.py'
        $sidecarRaw = Get-Content -LiteralPath $sidecarScript -Raw
        $sidecarRaw | Should -Match 'disable_nagle_algorithm\s*=\s*True'
        $sendJsonMatch = [regex]::Match($sidecarRaw, '(?s)def _send_json\(.*?(?=\r?\n    def )')
        $sendJsonMatch.Success | Should -BeTrue
        ([regex]::Matches($sendJsonMatch.Value, 'self\.wfile\.write\(')).Count | Should -Be 1
        $sendJsonMatch.Value | Should -Not -Match 'self\.end_headers\('
    }

    It 'Completes live loopback HTTPS mTLS calibration without ProbeInvoker' {
        $sutScript = Join-Path $script:RepoRoot 'scripts' 'calibration' 'Start-AvdSutClockResponder.ps1'
        $calScript = Join-Path $script:RepoRoot 'scripts' 'calibration' 'Measure-AvdClockCalibration.ps1'
        $liveDir = Join-Path $TestDrive 'live-loopback-cal'
        New-Item -ItemType Directory -Path $liveDir -Force | Out-Null

        $pki = New-TestBatchPki -BatchId 'b20261226-0900'
        $caPem = Join-Path $liveDir 'ca.crt'
        $sutPem = Join-Path $liveDir 'sut.crt'
        $sutKey = Join-Path $liveDir 'sut.key'
        $drvPem = Join-Path $liveDir 'driver.crt'
        $drvKey = Join-Path $liveDir 'driver.key'
        $readyFile = Join-Path $liveDir 'ready.txt'

        Export-TestX509PemFiles -Cert $pki.CaCert -CertPath $caPem
        Export-TestX509PemFiles -Cert $pki.Sut -CertPath $sutPem -KeyPath $sutKey
        Export-TestX509PemFiles -Cert $pki.Driver -CertPath $drvPem -KeyPath $drvKey

        $bgScript = @'
$ErrorActionPreference = 'Stop'
& $env:AVDBM_SUT_SCRIPT `
    -ListenAddress '127.0.0.1' `
    -Port 0 `
    -MaxRequests 6 `
    -TimeoutSeconds 20 `
    -CaCertificatePath $env:AVDBM_CA_PEM `
    -ServerCertificatePath $env:AVDBM_SUT_PEM `
    -ServerKeyPath $env:AVDBM_SUT_KEY `
    -ReadyCallback {
        param($info)
        [System.IO.File]::WriteAllText($env:AVDBM_READY_FILE, $info.Endpoint, [System.Text.UTF8Encoding]::new($false))
    }
'@
        $bgB64 = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($bgScript))
        $psi = [System.Diagnostics.ProcessStartInfo]::new('pwsh', "-NoProfile -NonInteractive -EncodedCommand $bgB64")
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.Environment['AVDBM_SUT_SCRIPT'] = $sutScript
        $psi.Environment['AVDBM_CA_PEM'] = $caPem
        $psi.Environment['AVDBM_SUT_PEM'] = $sutPem
        $psi.Environment['AVDBM_SUT_KEY'] = $sutKey
        $psi.Environment['AVDBM_READY_FILE'] = $readyFile

        $proc = [System.Diagnostics.Process]::Start($psi)
        try {
            $deadline = [DateTime]::UtcNow.AddSeconds(12)
            while (-not (Test-Path -LiteralPath $readyFile -PathType Leaf)) {
                if ([DateTime]::UtcNow -gt $deadline -or $proc.HasExited) {
                    throw "Live SUT clock responder did not publish endpoint within timeout (exited=$($proc.HasExited))."
                }
                Start-Sleep -Milliseconds 50
            }
            $endpoint = (Get-Content -LiteralPath $readyFile -Raw).Trim()
            $endpoint | Should -Match '^https://127\.0\.0\.1:\d+/clock$'

            $liveCal = & $calScript -SutEndpoint $endpoint -RequiresSidecar:$false -SamplesPerBurst 3 -RunDurationMinutes 1.0 `
                -CaCertificatePath $caPem -ClientCertificatePath $drvPem -ClientKeyPath $drvKey
            $liveCal.Schema | Should -Be 'avdbm-clock-calibration/v1'
            $liveCal.PrimaryTarget | Should -Be 'sut'
            $liveCal.ClockDriftValid | Should -BeTrue
            $liveCal.WireAttributionValid | Should -BeTrue

            $exited = $proc.WaitForExit(5000)
            $exited | Should -BeTrue
            $proc.ExitCode | Should -Be 0
        }
        finally {
            if (-not $proc.HasExited) {
                $proc.Kill($true)
            }
            $proc.Dispose()
        }
    }

    It 'Measures clock calibration with requiresSidecar=false and requiresSidecar=true, failing closed on drift or RTT breaches' {
        $calScript = Join-Path $script:RepoRoot 'scripts' 'calibration' 'Measure-AvdClockCalibration.ps1'
        Test-Path -LiteralPath $calScript -PathType Leaf | Should -BeTrue

        $goodInvoker = {
            param($Role, $Phase, $Seq)
            return [pscustomobject]@{
                schema       = 'avdbm-clock-sample/v1'
                serverRole   = $Role
                clientRole   = 'driver'
                seq          = $Seq
                t1Ms         = 1000.0 + ($Seq * 10)
                t2Ms         = if ($Phase -eq 'pre') { 1002.0 + ($Seq * 10) } else { 1002.4 + ($Seq * 10) }
                t3Ms         = if ($Phase -eq 'pre') { 1002.1 + ($Seq * 10) } else { 1002.5 + ($Seq * 10) }
                t4Ms         = 1004.0 + ($Seq * 10)
            }
        }

        $noSidecar = & $calScript -RequiresSidecar:$false -RunDurationMinutes 5.0 -ProbeInvoker $goodInvoker
        $noSidecar.Schema | Should -Be 'avdbm-clock-calibration/v1'
        $noSidecar.PrimaryTarget | Should -Be 'sut'
        $noSidecar.SidecarCrossCheckUsed | Should -BeFalse
        $noSidecar.ClockDriftValid | Should -BeTrue
        $noSidecar.WireAttributionValid | Should -BeTrue

        $withSidecar = & $calScript -RequiresSidecar:$true -RunDurationMinutes 5.0 -ProbeInvoker $goodInvoker
        $withSidecar.SidecarCrossCheckUsed | Should -BeTrue
        $null -ne $withSidecar.SidecarCrossCheck | Should -BeTrue
        $null -ne $withSidecar.SidecarCrossCheck.PreCalibrationOffsetMs | Should -BeTrue
        $null -ne $withSidecar.SidecarCrossCheck.PostCalibrationOffsetMs | Should -BeTrue
        $withSidecar.SidecarCrossCheck.CrossCheckConsistent | Should -BeTrue

        $hyperVSkewInvoker = {
            param($Role, $Phase, $Seq)
            return [pscustomobject]@{
                schema     = 'avdbm-clock-sample/v1'
                serverRole = $Role
                clientRole = 'driver'
                seq        = $Seq
                t1Ms       = 1000.0
                t2Ms       = if ($Phase -eq 'pre') { 1001.0 } else { 1008.5 }
                t3Ms       = if ($Phase -eq 'pre') { 1001.1 } else { 1008.6 }
                t4Ms       = 1003.0
            }
        }
        $hyperVSkew = & $calScript -RequiresSidecar:$true -RunDurationMinutes 5.0 -ProbeInvoker $hyperVSkewInvoker
        $hyperVSkew.ClockDriftValid | Should -BeTrue
        $hyperVSkew.SidecarCrossCheck.SidecarDriftRateMsPerMin | Should -Be 1.5
        $hyperVSkew.SidecarCrossCheck.CrossCheckConsistent | Should -BeTrue

        $badDriftInvoker = {
            param($Role, $Phase, $Seq)
            return [pscustomobject]@{
                schema     = 'avdbm-clock-sample/v1'
                serverRole = $Role
                clientRole = 'driver'
                seq        = $Seq
                t1Ms       = 1000.0
                t2Ms       = if ($Phase -eq 'pre') { 1001.0 } else { 1015.0 }
                t3Ms       = if ($Phase -eq 'pre') { 1001.1 } else { 1015.1 }
                t4Ms       = 1003.0
            }
        }
        $badDrift = & $calScript -RequiresSidecar:$false -RunDurationMinutes 2.0 -ProbeInvoker $badDriftInvoker
        $badDrift.ClockDriftValid | Should -BeFalse
        $badDrift.WireAttributionValid | Should -BeFalse

        $badRttInvoker = {
            param($Role, $Phase, $Seq)
            return [pscustomobject]@{
                schema     = 'avdbm-clock-sample/v1'
                serverRole = $Role
                clientRole = 'driver'
                seq        = $Seq
                t1Ms       = 1000.0
                t2Ms       = 1020.0
                t3Ms       = 1020.1
                t4Ms       = 1040.0
            }
        }
        $badRtt = & $calScript -RequiresSidecar:$false -RunDurationMinutes 5.0 -ProbeInvoker $badRttInvoker
        $badRtt.ClockDriftValid | Should -BeTrue
        $badRtt.WireAttributionValid | Should -BeFalse
    }
}

Describe '4. Ephemeral Per-Batch Key Vault CA & mTLS Enrollment' {
    It 'Enforces exportable=false CA policy, ceil(H_planned_ceiling) leaf TTL, and role-distinct EKU/SAN' {
        $caScript = Join-Path $script:RepoRoot 'scripts' 'mtls' 'New-AvdBatchCertificateAuthority.ps1'
        $enrollScript = Join-Path $script:RepoRoot 'scripts' 'mtls' 'Request-AvdBatchLeafCertificate.ps1'
        Test-Path -LiteralPath $caScript -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath $enrollScript -PathType Leaf | Should -BeTrue

        $caResult = & $caScript -Action CreateCA -BatchId 'b20261226-0900' -KeyVaultName 'kv-bm-test' -PlannedCeilingHours 2.2 -OfflineMock
        $caResult.Exportable | Should -BeFalse
        $caResult.LeafTtlHours | Should -Be 3
        $null -eq $caResult.CaPrivateKeyPem | Should -BeTrue

        $secretsDir = Join-Path $TestDrive 'enroll-secrets'
        $leafResult = & $enrollScript -Role 'driver' -BatchId 'b20261226-0900' -HostId 'driver-01' `
            -KeyVaultName 'kv-bm-test' -CloudProfile 'commercial' -SecretsRoot $secretsDir -PlannedCeilingHours 2.2 `
            -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
            -ImdsTokenFetcher { return 'mock-mi-token' } `
            -CaEnrollmentClient {
                param($CsrPem, $Role, $Token, $VaultUri)
                $VaultUri | Should -Match '^https://kv-bm-test\.vault\.azure\.net'
                return & $caScript -Action SignCsr -BatchId 'b20261226-0900' -Role $Role -CsrPem $CsrPem -PlannedCeilingHours 2.2 -OfflineMock
            }

        $leafResult.Role | Should -Be 'driver'
        $leafResult.EkuOids | Should -Contain '1.3.6.1.4.1.61111.1.1'
        $leafResult.DnsSan | Should -Be 'driver.b20261226-0900.avdbm.local'
        $leafResult.UriSan | Should -Be 'urn:avdbm:role:driver:b20261226-0900'
        Test-Path -LiteralPath $leafResult.PrivateKeyPath -PathType Leaf | Should -BeTrue

        if ($IsWindows) {
            $acl = Get-Acl -LiteralPath $secretsDir
            $hasUsers = @($acl.Access | Where-Object { $_.IdentityReference.Value -match 'Users$' })
            $hasUsers.Count | Should -Be 0
        }

        # sut and sidecar enrollments + 720h ceiling
        $ca720 = & $caScript -Action CreateCA -BatchId 'b20261226-0900' -KeyVaultName 'kv-bm-test' -PlannedCeilingHours 720 -OfflineMock
        $ca720.LeafTtlHours | Should -Be 720

        foreach ($roleSpec in @(
            @{ Role = 'sut'; Eku = '1.3.6.1.4.1.61111.1.2' },
            @{ Role = 'sidecar'; Eku = '1.3.6.1.4.1.61111.1.3' }
        )) {
            $rDir = Join-Path $TestDrive ("enroll-" + $roleSpec.Role)
            $rRes = & $enrollScript -Role $roleSpec.Role -BatchId 'b20261226-0900' -HostId "$($roleSpec.Role)-01" `
                -KeyVaultName 'kv-bm-test' -CloudProfile 'commercial' -SecretsRoot $rDir -PlannedCeilingHours 720 `
                -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                -ImdsTokenFetcher { return 'mock-mi-token' } `
                -CaEnrollmentClient {
                    param($CsrPem, $Role, $Token, $VaultUri)
                    return & $caScript -Action SignCsr -BatchId 'b20261226-0900' -Role $Role -CsrPem $CsrPem -PlannedCeilingHours 720 -OfflineMock
                }
            $rRes.Role | Should -Be $roleSpec.Role
            $rRes.EkuOids | Should -Contain $roleSpec.Eku
            $rRes.DnsSan | Should -Be "$($roleSpec.Role).b20261226-0900.avdbm.local"
            $rRes.UriSan | Should -Be "urn:avdbm:role:$($roleSpec.Role):b20261226-0900"
        }

        # SignCsr rejects extra role EKU OID or conflicting SAN
        $badKey = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        try {
            $extraReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=driver-01.b20261226-0900', $badKey, [System.Security.Cryptography.HashAlgorithmName]::SHA256
            )
            $extraSan = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
            $extraSan.AddDnsName('driver.b20261226-0900.avdbm.local')
            $extraSan.AddUri([Uri]'urn:avdbm:role:driver:b20261226-0900')
            $extraReq.CertificateExtensions.Add($extraSan.Build())
            $extraEku = [System.Security.Cryptography.OidCollection]::new()
            foreach ($oid in @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.61111.1.1', '1.3.6.1.4.1.61111.1.2')) {
                [void]$extraEku.Add([System.Security.Cryptography.Oid]::new($oid))
            }
            $extraReq.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($extraEku, $false))
            $extraPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE REQUEST', $extraReq.CreateSigningRequest()))
            { & $caScript -Action SignCsr -BatchId 'b20261226-0900' -TargetRole 'driver' -CsrPem $extraPem -OfflineMock } | Should -Throw '*extra or conflicting role EKU*'

            $confReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=driver-01.b20261226-0900', $badKey, [System.Security.Cryptography.HashAlgorithmName]::SHA256
            )
            $confSan = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
            $confSan.AddDnsName('sut.b20261226-0900.avdbm.local')
            $confSan.AddUri([Uri]'urn:avdbm:role:sut:b20261226-0900')
            $confReq.CertificateExtensions.Add($confSan.Build())
            $confEku = [System.Security.Cryptography.OidCollection]::new()
            foreach ($oid in @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.61111.1.1')) {
                [void]$confEku.Add([System.Security.Cryptography.Oid]::new($oid))
            }
            $confReq.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($confEku, $false))
            $confPem = [string]::new([System.Security.Cryptography.PemEncoding]::Write('CERTIFICATE REQUEST', $confReq.CreateSigningRequest()))
            { & $caScript -Action SignCsr -BatchId 'b20261226-0900' -TargetRole 'driver' -CsrPem $confPem -OfflineMock } | Should -Throw '*conflicting*'
        }
        finally {
            $badKey.Dispose()
        }

        if ($IsWindows) {
            $dangSecTarget = Join-Path $TestDrive 'mtls-dangling-target'
            $dangSecLink = Join-Path $TestDrive 'mtls-dangling-secrets'
            New-Item -ItemType Directory -Path $dangSecTarget -Force | Out-Null
            $null = & cmd /c mklink /J "`"$dangSecLink`"" "`"$dangSecTarget`""
            Remove-Item -LiteralPath $dangSecTarget -Force
            {
                & $enrollScript -Role 'driver' -BatchId 'b20261226-0900' -HostId 'driver-01' `
                    -KeyVaultName 'kv-bm-test' -CloudProfile 'commercial' -SecretsRoot $dangSecLink `
                    -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                    -ImdsTokenFetcher { return 'mock-mi-token' } -CaEnrollmentClient { param($c, $r, $t, $v) }
            } | Should -Throw '*reparse*'
        }
    }
}

Describe '5. FederalAVD Guest Packaging & Automated Pool VM App' {
    It 'Locks SecretsRoot to SYSTEM/Administrators only, enforces reparse refusal, and cleans up on Uninstall' {
        $guestScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Install-AvdBenchmarkGuest.ps1'
        $bundleScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'New-AvdBenchmarkOfflineBundle.ps1'

        $bundleDir = Join-Path $TestDrive 'fed-bundle'
        $bundleOut = & $bundleScript -OutputPath $bundleDir
        Test-Path -LiteralPath (Join-Path $bundleDir 'Enroll-AvdAutomatedHostMtls.ps1') -PathType Leaf | Should -BeTrue

        $installRoot = Join-Path $TestDrive 'guest-install'
        $scratchRoot = Join-Path $TestDrive 'guest-scratch'
        $secretsRoot = Join-Path $TestDrive 'guest-secrets'
        $profilesRoot = Join-Path $TestDrive 'guest-profiles'
        New-Item -ItemType Directory -Path (Join-Path $profilesRoot 'testuser' 'AppData' 'Local' 'AvdBenchmarkTwin') -Force | Out-Null

        $instOut = & $guestScript -Action Install -SourcePath $bundleDir -InstallRoot $installRoot -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot -UserProfilesRoot $profilesRoot
        $instOut | Should -Contain 'INSTALLED'
        Test-Path -LiteralPath $secretsRoot -PathType Container | Should -BeTrue

        if ($IsWindows) {
            $secAcl = Get-Acl -LiteralPath $secretsRoot
            $usersRules = @($secAcl.Access | Where-Object { $_.IdentityReference.Value -match 'Users$' })
            $usersRules.Count | Should -Be 0 -Because 'SecretsRoot must never grant Users access'
        }

        $uninstOut = & $guestScript -Action Uninstall -SourcePath $bundleDir -InstallRoot $installRoot -ScratchRoot $scratchRoot -SecretsRoot $secretsRoot -UserProfilesRoot $profilesRoot
        $uninstOut | Should -Contain 'UNINSTALLED'
        Test-Path -LiteralPath $secretsRoot | Should -BeFalse
        Test-Path -LiteralPath $installRoot | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $profilesRoot 'testuser' 'AppData' 'Local' 'AvdBenchmarkTwin') | Should -BeFalse

        if ($IsWindows) {
            # Uninstall refuses nested junction inside ScratchRoot without deleting target sentinel
            $nestScratch = Join-Path $TestDrive 'guest-nested-scratch'
            $nestInst = Join-Path $TestDrive 'guest-nested-inst'
            $nestSec = Join-Path $TestDrive 'guest-nested-sec'
            $nestTarget = Join-Path $TestDrive 'guest-ext-target'
            New-Item -ItemType Directory -Path (Join-Path $nestScratch 'sub'), $nestTarget -Force | Out-Null
            $sentinel = Join-Path $nestTarget 'sentinel.txt'
            [System.IO.File]::WriteAllText($sentinel, 'keep', [System.Text.UTF8Encoding]::new($false))
            $nestLink = Join-Path $nestScratch 'sub' 'link'
            $null = & cmd /c mklink /J "`"$nestLink`"" "`"$nestTarget`""
            { & $guestScript -Action Uninstall -SourcePath $bundleDir -InstallRoot $nestInst -ScratchRoot $nestScratch -SecretsRoot $nestSec -UserProfilesRoot (Join-Path $TestDrive 'no-profiles') } | Should -Throw '*reparse*'
            Test-Path -LiteralPath $sentinel -PathType Leaf | Should -BeTrue

            # Uninstall refuses dangling junction
            $dangTarget = Join-Path $TestDrive 'guest-dang-target'
            $dangScratch = Join-Path $TestDrive 'guest-dang-scratch'
            New-Item -ItemType Directory -Path $dangTarget -Force | Out-Null
            $null = & cmd /c mklink /J "`"$dangScratch`"" "`"$dangTarget`""
            Remove-Item -LiteralPath $dangTarget -Force
            { & $guestScript -Action Uninstall -SourcePath $bundleDir -InstallRoot $nestInst -ScratchRoot $dangScratch -SecretsRoot $nestSec -UserProfilesRoot (Join-Path $TestDrive 'no-profiles') } | Should -Throw '*reparse*'
        }
    }

    It 'Executes Enroll-AvdAutomatedHostMtls end-to-end against OfflineMock CA and handles cer-only PSCustomObject under StrictMode' {
        $enrollHost = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Enroll-AvdAutomatedHostMtls.ps1'
        $caScript = Join-Path $script:RepoRoot 'scripts' 'mtls' 'New-AvdBatchCertificateAuthority.ps1'

        $sec1 = Join-Path $TestDrive 'auto-enroll-e2e'
        $e2eRes = & $enrollHost -BatchId 'b20261226-0900' -KeyVaultName 'kv-bm-test' -HostId 'sut-01' `
            -SecretsRoot $sec1 -CloudProfile 'commercial' -PlannedCeilingHours 4 `
            -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
            -ImdsTokenFetcher { return 'mock-mi-token' } `
            -CaEnrollmentClient {
                param($req)
                return & $caScript -Action SignCsr -BatchId $req.batchId -TargetRole $req.role -CsrPem $req.csrPem -PlannedCeilingHours $req.leafTtlHours -OfflineMock
            }

        $e2eRes.Enrolled | Should -BeTrue
        $e2eRes.Role | Should -Be 'sut'
        Test-Path -LiteralPath $e2eRes.CaCertificatePath -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath $e2eRes.CertificatePath -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath $e2eRes.PrivateKeyPath -PathType Leaf | Should -BeTrue

        $sec2 = Join-Path $TestDrive 'auto-enroll-cer'
        $cerRes = & $enrollHost -BatchId 'b20261226-0900' -KeyVaultName 'kv-bm-test' -HostId 'sut-02' `
            -SecretsRoot $sec2 -CloudProfile 'commercial' -PlannedCeilingHours 4 `
            -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
            -ImdsTokenFetcher { return 'mock-mi-token' } `
            -CaEnrollmentClient {
                param($req)
                $signed = & $caScript -Action SignCsr -BatchId $req.batchId -TargetRole $req.role -CsrPem $req.csrPem -PlannedCeilingHours $req.leafTtlHours -OfflineMock
                $leafCertObj = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($signed.LeafCertificatePem)
                try {
                    $cerB64 = [System.Convert]::ToBase64String($leafCertObj.RawData)
                }
                finally {
                    $leafCertObj.Dispose()
                }
                return [pscustomobject]@{ cer = $cerB64 }
            }

        $cerRes.Enrolled | Should -BeTrue
        $null -eq $cerRes.CaCertificatePath | Should -BeTrue
        Test-Path -LiteralPath $cerRes.CertificatePath -PathType Leaf | Should -BeTrue
    }

    It 'Packages Automated Pool VM App for Commercial only with MI mTLS enrollment and [verify in cloud] markers' {
        $enrollHost = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Enroll-AvdAutomatedHostMtls.ps1'
        $vmAppScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'New-AvdAutomatedPoolVmApp.ps1'
        Test-Path -LiteralPath $enrollHost -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath $vmAppScript -PathType Leaf | Should -BeTrue

        foreach ($nonComm in @('usgov', 'ussec', 'usnat')) {
            { & $vmAppScript -Cloud $nonComm -OutputPath (Join-Path $TestDrive "vmapp-$nonComm") } | Should -Throw '*commercial*'
        }

        $vmAppOutDir = Join-Path $TestDrive 'vmapp-commercial'
        $pkg = & $vmAppScript -Cloud 'commercial' -OutputPath $vmAppOutDir `
            -BatchId 'b20261228-0900' -KeyVaultName 'kv-bm-test' `
            -TargetRegions @('eastus2', 'centralus') `
            -GalleryResourceId '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-avd-images/providers/Microsoft.Compute/galleries/gal_avd_images' `
            -ImageVersion '26100.1.250101'
        Test-Path -LiteralPath $pkg.PackageZipPath -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath $pkg.VmApplicationMetadataPath -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath $pkg.SessionHostConfigurationPath -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath $pkg.VmApplicationsManifestPath -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath $pkg.SessionHostVmApplicationsSnippetPath -PathType Leaf | Should -BeTrue

        $shCfgText = Get-Content -LiteralPath $pkg.SessionHostConfigurationPath -Raw
        $shCfgText | Should -Match '\[verify in cloud\]'
        $shCfgText | Should -Not -Match 'Invoke-AzVMRunCommand|az vm run-command'

        # Verify Publish-VMApplications.ps1 manifest schema compatibility
        $pubManifest = Get-Content -LiteralPath $pkg.VmApplicationsManifestPath -Raw | ConvertFrom-Json -AsHashtable
        $pubManifest['applications'].Count | Should -Be 1
        $appEntry = $pubManifest['applications'][0]
        $appEntry['name'] | Should -Be 'AvdBenchmarkGuest'
        $appEntry['version'] | Should -Be '1.0.0'
        $appEntry['packageBlob'] | Should -Be 'vmapp/AvdBenchmarkGuest-1.0.0.zip'
        $appEntry['packageFileName'] | Should -Be 'AvdBenchmarkGuest-1.0.0.zip'
        $appEntry['supportedOSType'] | Should -Be 'Windows'
        $appEntry['install'].Length | Should -BeLessOrEqual 4096
        $appEntry['remove'].Length | Should -BeLessOrEqual 4096
        $appEntry['install'] | Should -Match 'ErrorActionPreference'
        $appEntry['install'] | Should -Match 'LASTEXITCODE'
        $appEntry['remove'] | Should -Match 'Set-Location -LiteralPath \$env:TEMP'
        $appEntry['remove'] | Should -Match '-Action Uninstall'
        $appEntry['targetRegions'].Count | Should -Be 2
        $appEntry['targetRegions'][0]['storageAccountType'] | Should -Be 'Standard_LRS'
        $appEntry['targetRegions'][0]['regionalReplicaCount'] | Should -Be 1

        # Verify strict SemVer sessionHostVmApplications.snippet.json (no /versions/latest)
        $snippet = Get-Content -LiteralPath $pkg.SessionHostVmApplicationsSnippetPath -Raw | ConvertFrom-Json -AsHashtable
        $snippet['sessionHostVmApplications'].Count | Should -Be 1
        $pkgRef = [string]$snippet['sessionHostVmApplications'][0]['packageReferenceId']
        $pkgRef | Should -Match '/versions/(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
        $pkgRef | Should -Not -Match '/versions/latest'
        $snippet['sessionHostVmApplications'][0]['order'] | Should -Be 1
        $snippet['sessionHostVmApplications'][0]['treatFailureAsDeploymentFailure'] | Should -BeTrue

        # Reject 'latest' in -ImageVersion and -CustomImageResourceId, and invalid BatchId
        { & $vmAppScript -Cloud 'commercial' -OutputPath (Join-Path $TestDrive 'vmapp-latest-ver') -ImageVersion 'latest' } | Should -Throw '*latest*'
        { & $vmAppScript -Cloud 'commercial' -OutputPath (Join-Path $TestDrive 'vmapp-latest-img') -CustomImageResourceId '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.Compute/galleries/gal/images/img/versions/latest' } | Should -Throw '*latest*'
        { & $vmAppScript -Cloud 'commercial' -OutputPath (Join-Path $TestDrive 'vmapp-bad-batch') -BatchId 'bad_batch!' } | Should -Throw

        $exJson = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'packaging' 'federalavd' 'vmApplication.example.json') -Raw | ConvertFrom-Json -AsHashtable
        $exJson['applications'][0]['packageBlob'] | Should -Be 'vmapp/AvdBenchmarkGuest-1.0.0.zip'
        $exJson['sessionHostVmApplications'][0]['packageReferenceId'] | Should -Match '/versions/1\.0\.0$'

        $vmAppReadme = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'packaging' 'federalavd' 'README.md') -Raw
        $vmAppReadme | Should -Match 'Enroll-AvdAutomatedHostMtls\.ps1'
        $vmAppReadme | Should -Match '\[verify in cloud\]'
        $vmAppReadme | Should -Match 'Standard_LRS'
        $vmAppReadme | Should -Match 'refuse deletion'
    }

    It 'Enforces Enroll vs Purge ParameterSets, HostId normalization/fallback, and reparse-safe CNG purge ordering on Uninstall' {
        $enrollHost = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Enroll-AvdAutomatedHostMtls.ps1'
        $guestScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Install-AvdBenchmarkGuest.ps1'
        $bundleScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'New-AvdBenchmarkOfflineBundle.ps1'

        # AST ParameterSet validation on Enroll-AvdAutomatedHostMtls.ps1
        $enrollCmdInfo = Get-Command -Name $enrollHost
        $enrollSet = $enrollCmdInfo.ParameterSets | Where-Object { $_.Name -eq 'Enroll' }
        $purgeSet = $enrollCmdInfo.ParameterSets | Where-Object { $_.Name -eq 'Purge' }
        $enrollSet | Should -Not -BeNullOrEmpty
        $purgeSet | Should -Not -BeNullOrEmpty
        ($enrollSet.Parameters | Where-Object { $_.Name -eq 'KeyVaultName' }).IsMandatory | Should -BeTrue
        ($purgeSet.Parameters | Where-Object { $_.Name -eq 'KeyVaultName' }) | Should -BeNullOrEmpty
        ($purgeSet.Parameters | Where-Object { $_.Name -eq 'Purge' }).IsMandatory | Should -BeTrue

        # Mixing -Purge with -KeyVaultName or passing -Action Purge must fail
        { & $enrollHost -Purge -KeyVaultName 'kv-bm-test' -BatchId 'b20261228-0900' } | Should -Throw
        { & $enrollHost -Action 'Purge' -KeyVaultName 'kv-bm-test' -BatchId 'b20261228-0900' } | Should -Throw

        # HostId normalization from $env:COMPUTERNAME including empty/punctuation -> 'sut-host' fallback
        $prevCompName = $env:COMPUTERNAME
        try {
            $env:COMPUTERNAME = '!!!___'
            $secFallback = Join-Path $TestDrive 'enroll-host-fallback'
            $caScript = Join-Path $script:RepoRoot 'scripts' 'mtls' 'New-AvdBatchCertificateAuthority.ps1'
            $fbRes = & $enrollHost -BatchId 'b20261228-0900' -KeyVaultName 'kv-bm-test' -SecretsRoot $secFallback `
                -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                -ImdsTokenFetcher { return 'mock-mi-token' } `
                -CaEnrollmentClient {
                    param($req)
                    return & $caScript -Action SignCsr -BatchId $req.batchId -TargetRole $req.role -CsrPem $req.csrPem -PlannedCeilingHours $req.leafTtlHours -OfflineMock
                }
            $fbRes.HostId | Should -Be 'sut-host'

            $env:COMPUTERNAME = 'AVD_HOST_01.internal'
            $secNorm = Join-Path $TestDrive 'enroll-host-norm'
            $normRes = & $enrollHost -BatchId 'b20261228-0900' -KeyVaultName 'kv-bm-test' -SecretsRoot $secNorm `
                -KeyStorageMode PemFile -AllowInsecurePemForOfflineTest `
                -ImdsTokenFetcher { return 'mock-mi-token' } `
                -CaEnrollmentClient {
                    param($req)
                    return & $caScript -Action SignCsr -BatchId $req.batchId -TargetRole $req.role -CsrPem $req.csrPem -PlannedCeilingHours $req.leafTtlHours -OfflineMock
                }
            $normRes.HostId | Should -Be 'avd-host-01-internal'
        }
        finally {
            $env:COMPUTERNAME = $prevCompName
        }

        # Install-AvdBenchmarkGuest.ps1 -Action Uninstall: malformed JSON fails BEFORE deleting SecretsRoot
        $bundleDir = Join-Path $TestDrive 'guest-cng-bundle'
        $null = & $bundleScript -OutputPath $bundleDir
        $badJsonSec = Join-Path $TestDrive 'guest-bad-cng-sec'
        $badJsonInst = Join-Path $TestDrive 'guest-bad-cng-inst'
        $badJsonScratch = Join-Path $TestDrive 'guest-bad-cng-scratch'
        $null = & $guestScript -Action Install -SourcePath $bundleDir -InstallRoot $badJsonInst -ScratchRoot $badJsonScratch -SecretsRoot $badJsonSec -UserProfilesRoot (Join-Path $TestDrive 'no-prof-1')
        try {
            $sentinelSecret = Join-Path $badJsonSec 'keep-until-valid.txt'
            [System.IO.File]::WriteAllText($sentinelSecret, 'do-not-delete', [System.Text.UTF8Encoding]::new($false))
            [System.IO.File]::WriteAllText((Join-Path $badJsonSec 'sut.cng.json'), '{not-valid-json', [System.Text.UTF8Encoding]::new($false))

            { & $guestScript -Action Uninstall -SourcePath $bundleDir -InstallRoot $badJsonInst -ScratchRoot $badJsonScratch -SecretsRoot $badJsonSec -UserProfilesRoot (Join-Path $TestDrive 'no-prof-1') } | Should -Throw
            Test-Path -LiteralPath $sentinelSecret -PathType Leaf | Should -BeTrue -Because 'Malformed sut.cng.json must fail before SecretsRoot deletion'
        }
        finally {
            Remove-Item -LiteralPath (Join-Path $badJsonSec 'sut.cng.json') -Force -ErrorAction SilentlyContinue
            $null = & $guestScript -Action Uninstall -SourcePath $bundleDir -InstallRoot $badJsonInst -ScratchRoot $badJsonScratch -SecretsRoot $badJsonSec -UserProfilesRoot (Join-Path $TestDrive 'no-prof-1')
        }

        # Valid sut.cng.json + sut-enrollment.json invokes -CngPurgeHandler and switches CWD to $env:TEMP before removing InstallRoot
        $goodSec = Join-Path $TestDrive 'guest-good-cng-sec'
        $goodInst = Join-Path $TestDrive 'guest-good-cng-inst'
        $goodScratch = Join-Path $TestDrive 'guest-good-cng-scratch'
        $null = & $guestScript -Action Install -SourcePath $bundleDir -InstallRoot $goodInst -ScratchRoot $goodScratch -SecretsRoot $goodSec -UserProfilesRoot (Join-Path $TestDrive 'no-prof-2')
        $validEnroll = '{"schema":"avdbm-mtls-enrollment/v1","role":"sut","batchId":"b20261228-0900","hostId":"sut-01"}'
        $validCng = '{"schema":"avdbm-cng-key-ref/v1","provider":"Microsoft Software Key Storage Provider","keyName":"avdbm-b20261228-0900-sut-sut-01","role":"sut","batchId":"b20261228-0900"}'
        [System.IO.File]::WriteAllText((Join-Path $goodSec 'sut-enrollment.json'), $validEnroll, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::WriteAllText((Join-Path $goodSec 'sut.cng.json'), $validCng, [System.Text.UTF8Encoding]::new($false))

        $purgeCaptured = [System.Collections.Generic.List[string]]::new()
        $origLoc = (Get-Location).Path
        try {
            Set-Location -LiteralPath $goodInst
            $unOut = & $guestScript -Action Uninstall -SourcePath $bundleDir -InstallRoot $goodInst -ScratchRoot $goodScratch -SecretsRoot $goodSec -UserProfilesRoot (Join-Path $TestDrive 'no-prof-2') `
                -CngPurgeHandler {
                    param($cngMeta, $secPath, $enrMeta)
                    $purgeCaptured.Add($cngMeta.keyName)
                    return @{ Purged = $true }
                }
            $unOut | Should -Contain 'UNINSTALLED'
            $purgeCaptured | Should -Contain 'avdbm-b20261228-0900-sut-sut-01'
            Test-Path -LiteralPath $goodSec | Should -BeFalse
            Test-Path -LiteralPath $goodInst | Should -BeFalse
            (Get-Location).Path.TrimEnd('\', '/') | Should -Be ($env:TEMP.TrimEnd('\', '/'))
        }
        finally {
            Set-Location -LiteralPath $origLoc
        }
    }
}

Describe '6. euc-benchmark-run/v2 Schema, Capability Comparability & Allowlisted Redactor' {
    It 'Validates euc-benchmark-run/v2 schema rules (dcv protocol-only, x-* extension, clientDescriptor, capabilities, covariates)' {
        $schemaPath = Join-Path $script:RepoRoot 'contracts' 'benchmark-run-v2.schema.json'
        $schemaObj = Read-RunnerJsonSafe -Path $schemaPath
        $schemaObj['$id'] | Should -Be 'https://assess.avd-ops.dev/schemas/euc-benchmark-run/v2.json'
        $schemaObj['properties']['schema']['const'] | Should -Be 'euc-benchmark-run/v2'

        $bundle = New-AvdV2OfflineRunBundle -ScenarioId 'knowledge-worker-multiapp' -Cloud 'commercial' -Platform 'avd' -RemotingProtocol 'dcv'
        $bundle['schema'] | Should -Be 'euc-benchmark-run/v2'
        $bundle['redaction']['redactedArtifactSha256'] | Should -Match '^[0-9a-f]{64}$'
        $bundle['redaction'].Contains('rawArtifactSha256') | Should -BeFalse

        { Test-RunnerJsonSchema -Data $bundle -Schema $schemaObj -RootSchema $schemaObj -ThrowOnError } | Should -Not -Throw

        $badPlatform = $bundle | ConvertTo-Json -Depth 12 | ConvertFrom-Json -AsHashtable -DateKind String
        $badPlatform['platform'] = 'dcv'
        { Test-RunnerJsonSchema -Data $badPlatform -Schema $schemaObj -RootSchema $schemaObj -ThrowOnError } | Should -Throw

        $extBundle = $bundle | ConvertTo-Json -Depth 12 | ConvertFrom-Json -AsHashtable -DateKind String
        $extBundle['platform'] = 'x-custom-euc'
        $extBundle['remotingProtocol'] = 'x-custom-proto'
        { Test-RunnerJsonSchema -Data $extBundle -Schema $schemaObj -RootSchema $schemaObj -ThrowOnError } | Should -Not -Throw
    }

    It 'Enforces Test-AvdV2CapabilityComparability across guestPerfMon, clockCalibration, and controlPlaneTelemetry' {
        $armA = New-AvdV2OfflineRunBundle -ScenarioId 'knowledge-worker-multiapp' -Cloud 'commercial'
        $armB = New-AvdV2OfflineRunBundle -ScenarioId 'knowledge-worker-multiapp' -Cloud 'commercial'

        (Test-AvdV2CapabilityComparability -BaselineBundle $armA -TreatmentBundle $armB -Metric 'lWireMs').Comparable | Should -BeTrue

        $armB['capabilities']['clockCalibration'] = $false
        $cmp = Test-AvdV2CapabilityComparability -BaselineBundle $armA -TreatmentBundle $armB -Metric 'lWireMs'
        $cmp.Comparable | Should -BeFalse
        { Test-AvdV2CapabilityComparability -BaselineBundle $armA -TreatmentBundle $armB -Metric 'lWireMs' -ThrowOnFailure } | Should -Throw

        $armB['capabilities']['clockCalibration'] = $true
        $armB['capabilities']['guestPerfMon'] = $false
        (Test-AvdV2CapabilityComparability -BaselineBundle $armA -TreatmentBundle $armB -Metric 'lGuestMs').Comparable | Should -BeFalse
    }

    It 'Wires New-RunnerEucBenchmarkRunBundle allowlisted redactor and Test-RunnerC25PinGate cleanly' {
        $src = Join-Path $TestDrive 'euc-raw-src'
        $out = Join-Path $TestDrive 'euc-redacted-out'
        New-Item -ItemType Directory -Path $src -Force | Out-Null

        $canaryUpn = @('canaryuser', 'contoso.com') -join '@'
        [System.IO.File]::WriteAllText((Join-Path $src 'trace.json'), "{`"user`":`"$canaryUpn`",`"ok`":true}", [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::WriteAllBytes((Join-Path $src 'frame.png'), [byte[]]@(0x89, 0x50, 0x4E, 0x47))

        $base = New-AvdV2OfflineRunBundle -ScenarioId 'knowledge-worker-multiapp' -Cloud 'commercial' -Mode 'SandboxBatch'
        $res = New-RunnerEucBenchmarkRunBundle `
            -SourceDirectory $src `
            -OutputDirectory $out `
            -RunId 'bmv2-20261226-wave2-test' `
            -BatchId 'b20261226-0900' `
            -Mode 'SandboxBatch' `
            -Source 'sandbox' `
            -Platform 'avd' `
            -RemotingProtocol 'rdp-shortpath' `
            -ClientDescriptor $base['clientDescriptor'] `
            -Capabilities $base['capabilities'] `
            -Covariates $base['covariates'] `
            -Scenario $base['scenario'] `
            -HardwareDescriptor $base['hardwareDescriptor'] `
            -Middleware $base['middleware'] `
            -DriverTopology $base['driverTopology'] `
            -Correlation $base['correlation'] `
            -Evaluator $base['evaluator'] `
            -Validity $base['validity'] `
            -TelemetryIntegrity $base['telemetryIntegrity'] `
            -LifecycleAttestation $base['lifecycleAttestation'] `
            -RepoRoot $script:RepoRoot

        Test-Path -LiteralPath $res.BundlePath -PathType Leaf | Should -BeTrue
        $res.RedactedArtifactSha256 | Should -Match '^[0-9a-f]{64}$'
        Test-Path -LiteralPath (Join-Path $out 'frame.png') | Should -BeFalse

        $pinPass = Test-RunnerC25PinGate -RepoRoot $script:RepoRoot -TargetProfileId 'multisession-density'
        $pinPass.PinValid | Should -BeTrue
        $pinPass.ProfileAllowedInC25 | Should -BeTrue

        $pinBlock = Test-RunnerC25PinGate -RepoRoot $script:RepoRoot -TargetProfileId 'gpu-remoting-ux'
        $pinBlock.PinValid | Should -BeTrue
        $pinBlock.ProfileAllowedInC25 | Should -BeFalse
    }
}

Describe '7. Wave 2 Hygiene, Encoding, Leak-Safety & Help Parity' {
    It 'Enforces strict ASCII, UTF-8 no BOM, AST validity, zero dynamic script evaluation, and help parity on all Wave 2 scripts' {
        $wave2PsFiles = @(
            (Join-Path $script:RepoRoot 'infra' 'driver-vm' 'driver-bootstrap.ps1'),
            (Join-Path $script:RepoRoot 'scripts' 'calibration' 'Start-AvdSutClockResponder.ps1'),
            (Join-Path $script:RepoRoot 'scripts' 'calibration' 'Measure-AvdClockCalibration.ps1'),
            (Join-Path $script:RepoRoot 'scripts' 'mtls' 'New-AvdBatchCertificateAuthority.ps1'),
            (Join-Path $script:RepoRoot 'scripts' 'mtls' 'Request-AvdBatchLeafCertificate.ps1'),
            (Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Install-AvdBenchmarkGuest.ps1'),
            (Join-Path $script:RepoRoot 'packaging' 'federalavd' 'New-AvdBenchmarkOfflineBundle.ps1'),
            (Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Enroll-AvdAutomatedHostMtls.ps1'),
            (Join-Path $script:RepoRoot 'packaging' 'federalavd' 'New-AvdAutomatedPoolVmApp.ps1'),
            (Join-Path $script:RepoRoot 'scripts' 'AvdBenchmarkV2.psm1'),
            (Join-Path $script:RepoRoot 'scripts' 'runner' 'AvdBenchmarkRunner.psm1'),
            $script:SelfTestPath
        )

        foreach ($filePath in $wave2PsFiles) {
            Test-Path -LiteralPath $filePath -PathType Leaf | Should -BeTrue -Because "Expected Wave 2 file: $filePath"
            $bytes = [System.IO.File]::ReadAllBytes($filePath)
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $hasBom | Should -BeFalse -Because "UTF-8 BOM prohibited in $filePath"

            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            ($text -match '[^\x00-\x7F]') | Should -BeFalse -Because "Non-ASCII char prohibited in $filePath"
            ($text -match ('\bInvoke-' + 'Expression\b')) | Should -BeFalse -Because "Dynamic script evaluation prohibited in $filePath"

            $winUserPrefix = ('C:' + [char]92 + 'Users' + [char]92)
            ($text -match [regex]::Escape($winUserPrefix)) | Should -BeFalse -Because "Local user path prohibited in $filePath"

            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($filePath, [ref]$tokens, [ref]$errors)
            @($errors).Count | Should -Be 0 -Because "AST error in $filePath"

            if ($filePath.EndsWith('.ps1')) {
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
}
