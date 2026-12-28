#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:SelfTestPath = $PSCommandPath

    function script:Get-CompiledSidecarArmTemplate {
        param([Parameter(Mandatory)][string]$BicepPath)

        $cmd = Get-Command bicep -ErrorAction SilentlyContinue
        if ($cmd) {
            $out = & $cmd.Source build $BicepPath --stdout
        }
        elseif (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE) -and (Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.azure' 'bin' 'bicep.exe') -PathType Leaf)) {
            $out = & (Join-Path $env:USERPROFILE '.azure' 'bin' 'bicep.exe') build $BicepPath --stdout
        }
        elseif (-not [string]::IsNullOrWhiteSpace($HOME)) {
            $unixBin = Join-Path $HOME '.azure' 'bin' 'bicep'
            if (Test-Path -LiteralPath $unixBin -PathType Leaf) {
                $out = & $unixBin build $BicepPath --stdout
            }
            else {
                $azCmd = Get-Command az -ErrorAction SilentlyContinue
                if (-not $azCmd) { throw 'Neither bicep nor az bicep is available.' }
                $out = & $azCmd.Source bicep build --file $BicepPath --stdout
            }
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
}

Describe 'Sidecar VM Phase 2b Browser Mock Bicep & cloud-init.yaml' {
    It 'Compiles infra/sidecar-vm/main.bicep with opt-in browser mock NSG, Private DNS Zone, outputs, and Bicep invariants' {
        $bicepPath = Join-Path $script:RepoRoot 'infra' 'sidecar-vm' 'main.bicep'
        $arm = Get-CompiledSidecarArmTemplate -BicepPath $bicepPath
        $raw = Get-Content -LiteralPath $bicepPath -Raw

        $arm.parameters.enableBrowserMock.defaultValue | Should -BeFalse
        $arm.parameters.browserPort.defaultValue | Should -Be 443
        $arm.parameters.browserPort.minValue | Should -Be 1
        $arm.parameters.browserPort.maxValue | Should -Be 65535
        $arm.parameters.enablePrivateDnsZone.defaultValue | Should -BeFalse
        $arm.parameters.privateDnsZoneName.defaultValue | Should -Be 'internal.example.com'
        ($arm.parameters.privateDnsZoneName.allowedValues -join ',') | Should -Be 'internal.example.com'
        $arm.parameters.privateDnsVnetId.defaultValue | Should -Be ''
        $arm.parameters.privateDnsRecordName.defaultValue | Should -Be 'mock'

        $raw | Should -Match 'AllowBrowserMockFromSut'
        $raw | Should -Match 'priority:\s*110'
        $raw | Should -Match 'enableBrowserMock\s*&&\s*!empty\(sutPrivateIpPrefixes\)'
        $raw | Should -Match 'sourceAddressPrefixes:\s*sutPrivateIpPrefixes'
        $raw | Should -Match 'destinationPortRange:\s*string\(browserPort\)'
        $raw | Should -Not -Match 'AllowBrowserMockFromSut[\s\S]*driverPrivateIpPrefixes'

        $raw | Should -Match "Microsoft\.Network/privateDnsZones@2020-06-01"
        $raw | Should -Match "Microsoft\.Network/privateDnsZones/virtualNetworkLinks@2020-06-01"
        $raw | Should -Match "Microsoft\.Network/privateDnsZones/A@2020-06-01"
        $raw | Should -Match 'registrationEnabled:\s*false'
        $raw | Should -Match 'ttl:\s*60'

        $outputNames = @($arm.outputs.PSObject.Properties.Name)
        $outputNames | Should -Contain 'sidecarPrivateIp'
        $outputNames | Should -Contain 'browserMockUrl'
        $outputNames | Should -Contain 'privateDnsZoneId'

        $raw | Should -Not -Match 'defaultOutboundAccess\s*:'
        $raw | Should -Not -Match 'param\s+diskControllerType'
        $raw | Should -Match 'DenyInternetOutbound'
        $raw | Should -Match 'disableBgpRoutePropagation:\s*true'
        $raw | Should -Not -Match 'core\.windows\.net|vault\.azure\.net|management\.azure\.com|opinsights\.azure\.com|wvd\.microsoft\.com|azurecr\.io|azurewebsites\.net|database\.windows\.net|servicebus\.windows\.net|cloudapp\.azure\.com'
    }

    It 'Configures hardened DynamicUser avdbm-browser-mock.service and full cloud-init/waagent scrubbing in cloud-init.yaml' {
        $cloudInitPath = Join-Path $script:RepoRoot 'infra' 'sidecar-vm' 'cloud-init.yaml'
        $bytes = [System.IO.File]::ReadAllBytes($cloudInitPath)
        $bytes.Length | Should -BeLessThan 65536
        $text = [System.Text.Encoding]::UTF8.GetString($bytes)

        $text | Should -Match '/etc/systemd/system/avdbm-browser-mock\.service'
        $text | Should -Match 'DynamicUser=yes'
        $text | Should -Match 'AmbientCapabilities=CAP_NET_BIND_SERVICE'
        $text | Should -Match 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE'
        $text | Should -Match 'NoNewPrivileges=true'
        $text | Should -Match 'ProtectSystem=strict'
        $text | Should -Match 'PrivateDevices=yes'
        $text | Should -Match 'ProtectKernelTunables=yes'
        $text | Should -Match 'ProtectControlGroups=yes'
        $text | Should -Match 'RestrictAddressFamilies=AF_INET AF_INET6'
        $text | Should -Match 'LoadCredential=browser\.crt:/etc/avdbm/browser-secrets/browser\.crt'
        $text | Should -Match 'LoadCredential=browser\.key:/etc/avdbm/browser-secrets/browser\.key'
        $text | Should -Match 'ExecStart=/usr/bin/python3 /opt/avdbm/mock_responder\.py --port 0 --browser-host 0\.0\.0\.0 --browser-port 443 --browser-cert %d/browser\.crt --browser-key %d/browser\.key'

        foreach ($scrubPath in @(
                '/var/lib/waagent/CustomData',
                '/var/lib/waagent/ovf-env.xml',
                '/var/lib/cloud/instances/*/user-data.txt',
                '/var/lib/cloud/instances/*/user-data.txt.i',
                '/var/lib/cloud/instance/user-data.txt*',
                '/var/lib/cloud/seed/nocloud*/user-data'
            )) {
            $text | Should -Match ([regex]::Escape($scrubPath))
        }
        $text | Should -Match 'BEGIN\[[^\]]*\]\*PRIVATE KEY'
        $text | Should -Match '/var/log/cloud-init\*\.log'
        $text | Should -Match '/var/log/waagent\*\.log'
        $text | Should -Match '/etc/avdbm/browser-secrets'
        $text | Should -Not -Match 'systemctl,\s*enable,\s*--now,\s*avdbm-browser-mock\.service'
    }

    It 'Scrubs ovf-env.xml CustomData in-place without truncating ProvisioningSection' {
        $cloudInitPath = Join-Path $script:RepoRoot 'infra' 'sidecar-vm' 'cloud-init.yaml'
        $yamlText = (Get-Content -LiteralPath $cloudInitPath -Raw).Replace("`r`n", "`n")
        $pyMatch = [regex]::Match($yamlText, "(?s)python3 - <<'PY'\n(.*?)\n      PY")
        $pyMatch.Success | Should -BeTrue
        $pyLines = $pyMatch.Groups[1].Value.Split([char]"`n") | ForEach-Object {
            if ($_.Length -ge 6) { $_.Substring(6) } else { $_ }
        }
        $pyScript = $pyLines -join "`n"
        $scrubMatch = [regex]::Match($pyScript, '(?s)(ovf = "/var/lib/waagent/ovf-env\.xml".*?wf\.write\(scrubbed\))')
        $scrubMatch.Success | Should -BeTrue -Because 'cloud-init.yaml scrubber must read before opening for write'

        $tmpDir = Join-Path $TestDrive 'ovf-scrub-test'
        $null = New-Item -ItemType Directory -Path $tmpDir -Force
        $ovfPath = Join-Path $tmpDir 'ovf-env.xml'
        $udPath = Join-Path $tmpDir 'CustomData'
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        [System.IO.File]::WriteAllText($ovfPath, '<Environment><CustomData>SECRET</CustomData><ProvisioningSection>keep</ProvisioningSection></Environment>', $utf8NoBom)
        [System.IO.File]::WriteAllText($udPath, 'BEGIN PRIVATE KEY', $utf8NoBom)

        $snippet = $scrubMatch.Groups[1].Value.Replace('/var/lib/waagent/ovf-env.xml', $ovfPath.Replace('\', '/')).Replace('/var/lib/waagent/CustomData', $udPath.Replace('\', '/'))
        $harness = @(
            'import glob, os, re',
            'm6 = int("0600", 8)',
            'if not hasattr(os, "chown"): os.chown = lambda *a: None',
            $snippet
        ) -join "`n"

        $py = Get-Command python -ErrorAction SilentlyContinue
        $py | Should -Not -BeNullOrEmpty
        $harness | & $py.Source -
        $LASTEXITCODE | Should -Be 0

        $ovfAfter = [System.IO.File]::ReadAllText($ovfPath, $utf8NoBom)
        $ovfAfter | Should -Be '<Environment><CustomData></CustomData><ProvisioningSection>keep</ProvisioningSection></Environment>'
        $udAfter = [System.IO.File]::ReadAllText($udPath, $utf8NoBom)
        $udAfter | Should -Be ''
    }

    It 'Enforces strict ASCII, UTF-8 no BOM, AST validity, and leak hygiene on SidecarBrowserMock.Tests.ps1' {
        $bytes = [System.IO.File]::ReadAllBytes($script:SelfTestPath)
        $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
        $hasBom | Should -BeFalse

        $text = [System.Text.Encoding]::UTF8.GetString($bytes)
        ($text -match '[^\x00-\x7F]') | Should -BeFalse
        ($text -match ('\bInvoke-' + 'Expression\b')) | Should -BeFalse
        $winUserPrefix = ('C:' + [char]92 + 'Users' + [char]92)
        ($text -match [regex]::Escape($winUserPrefix)) | Should -BeFalse

        $tokens = $null
        $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($script:SelfTestPath, [ref]$tokens, [ref]$errors)
        @($errors).Count | Should -Be 0
    }
}
