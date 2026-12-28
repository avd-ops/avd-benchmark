#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Builds a deterministic, offline-verified < 64 KiB customDataBase64 cloud-init payload for the mock sidecar VM.

.DESCRIPTION
Packages infra/sidecar-vm/cloud-init.yaml, infra/sidecar-vm/mock_responder.py, a deterministic
/opt/avdbm/manifest.sha256 checksum manifest, and the batch mTLS CA and sidecar certificate/key PEMs
into a single #cloud-config Base64 payload ready for infra/sidecar-vm/main.bicep customDataBase64.

Normalizes verify_offline_boot.sh (extracted from cloud-init.yaml using YAML '|' clip-chomping rules),
mock_responder.py, manifest.sha256, and ca.crt/sidecar.crt/sidecar.key PEMs to LF with exactly one
trailing newline before computing SHA-256 digests and before emitting 6-space indented content: | blocks.
Enforces reparse-point checks on all input/output paths, fail-closed PEM cert/key validation, zero
package-manager downloads, and the strict < 65536-byte (64 KiB) Azure customData Base64 limit.

.PARAMETER CaCertificatePath
Path to the batch root CA certificate PEM file packaged to /etc/avdbm/secrets/ca.crt (0600).

.PARAMETER SidecarCertificatePath
Path to the sidecar server certificate PEM file packaged to /etc/avdbm/secrets/sidecar.crt (0600).

.PARAMETER SidecarKeyPath
Path to the sidecar server private key PEM file packaged to /etc/avdbm/secrets/sidecar.key (0600).

.PARAMETER CloudInitTemplatePath
Path to the base cloud-init YAML template. Defaults to infra/sidecar-vm/cloud-init.yaml.

.PARAMETER MockResponderPath
Path to the stdlib Python mTLS mock responder script. Defaults to infra/sidecar-vm/mock_responder.py.

.PARAMETER OutputPath
Optional file path where the Base64 customData string is written as UTF-8 without BOM.

.PARAMETER EnableBrowserMock
Enables the opt-in server-TLS browser mock listener (avdbm-browser-mock.service) and stages its distinct leaf certificate/key under /etc/avdbm/browser-secrets/.

.PARAMETER BrowserPort
TCP port for avdbm-browser-mock.service when EnableBrowserMock is set (1..65535, defaults to 443; must not collide with 8443 or 8444).

.PARAMETER BrowserCertificatePath
Path to the distinct browser mock leaf certificate PEM packaged to /etc/avdbm/browser-secrets/browser.crt (0600) when EnableBrowserMock is set.

.PARAMETER BrowserKeyPath
Path to the distinct browser mock leaf private key PEM packaged to /etc/avdbm/browser-secrets/browser.key (0600) when EnableBrowserMock is set.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$CaCertificatePath,

    [Parameter(Mandatory)]
    [string]$SidecarCertificatePath,

    [Parameter(Mandatory)]
    [string]$SidecarKeyPath,

    [Parameter()]
    [string]$CloudInitTemplatePath = (Join-Path $PSScriptRoot 'cloud-init.yaml'),

    [Parameter()]
    [string]$MockResponderPath = (Join-Path $PSScriptRoot 'mock_responder.py'),

    [Parameter()]
    [string]$OutputPath = '',

    [Parameter()]
    [switch]$EnableBrowserMock,

    [Parameter()]
    [int]$BrowserPort = 443,

    [Parameter()]
    [string]$BrowserCertificatePath = '',

    [Parameter()]
    [string]$BrowserKeyPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($IsWindows -and -not ('AvdBm.SidecarCustomDataReparseGuard' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace AvdBm {
    public static class SidecarCustomDataReparseGuard {
        private const uint FILE_READ_ATTRIBUTES = 0x0080;
        private const uint FILE_SHARE_ALL = 0x00000007;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const int FILE_ATTRIBUTE_REPARSE_POINT = 0x0400;
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int GetFileAttributesW(string lpFileName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static void AssertNotReparsePoint(string path) {
            int attrs = GetFileAttributesW(path);
            if (attrs == -1) {
                return;
            }
            if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                throw new InvalidOperationException("Reparse point refused: " + path);
            }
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
                throw new InvalidOperationException("Failed safe open on path (" + err + "): " + path);
            }
            CloseHandle(handle);
        }
    }
}
'@
}

function Assert-SafeSidecarPath {
    param(
        [Parameter(Mandatory)][string]$TargetPath,
        [Parameter(Mandatory)][string]$Label,
        [switch]$RequireExistingFile
    )

    if ([string]::IsNullOrWhiteSpace($TargetPath)) {
        throw "$Label path cannot be empty."
    }
    foreach ($ch in $TargetPath.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 0x20 -or ($code -ge 0x7F -and $code -le 0x9F)) {
            throw "$Label path contains disallowed control characters."
        }
    }
    if ($TargetPath.StartsWith('\\') -or $TargetPath.StartsWith('//')) {
        throw "UNC or device paths are disallowed for ${Label}: $TargetPath"
    }
    $colonPart = if ($TargetPath -match '\A[A-Za-z]:(.*)$') { $Matches[1] } else { $TargetPath }
    if ($colonPart.Contains(':')) {
        throw "Alternate data streams or colons are disallowed for ${Label}: $TargetPath"
    }
    if ($TargetPath -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "Path traversal segment '..' is disallowed for ${Label}: $TargetPath"
    }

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
        $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
        if ($null -ne $item) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                if ($IsMacOS -and $cur -in @('/var', '/tmp')) { continue }
                throw "Refusing reparse point in $Label path: $cur"
            }
            if ($IsWindows) {
                [AvdBm.SidecarCustomDataReparseGuard]::AssertNotReparsePoint($cur)
            }
        }
    }

    if ($RequireExistingFile) {
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
            throw "$Label file not found: $full"
        }
    }
    elseif (Test-Path -LiteralPath $full -PathType Container) {
        throw "$Label output path points to an existing directory: $full"
    }

    return $full
}

function ConvertTo-LfSingleTrailingNewline {
    param(
        [Parameter(Mandatory)][string]$Text,
        [Parameter(Mandatory)][string]$Label
    )

    $lf = $Text.Replace("`r`n", "`n").Replace("`r", "`n")
    $trimmed = $lf.TrimEnd("`n")
    if ([string]::IsNullOrEmpty($trimmed)) {
        throw "$Label content cannot be empty."
    }
    return ($trimmed + "`n")
}

function Get-Utf8Sha256Hex {
    param([Parameter(Mandatory)][string]$Text)

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $bytes = $utf8NoBom.GetBytes($Text)
    $digest = [System.Security.Cryptography.SHA256]::HashData($bytes)
    return ([System.BitConverter]::ToString($digest).Replace('-', '').ToLowerInvariant())
}

function Test-SidecarCertificatePem {
    param(
        [Parameter(Mandatory)][string]$PemText,
        [Parameter(Mandatory)][string]$Label
    )

    $normalized = ConvertTo-LfSingleTrailingNewline -Text $PemText -Label $Label
    if ($normalized -match '(?i)PRIVATE\s+KEY') {
        throw "$Label must be a public certificate PEM and must not contain a PRIVATE KEY."
    }
    $m = [regex]::Match(
        $normalized,
        '(?ms)-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+)\n-----END CERTIFICATE-----\n'
    )
    if (-not $m.Success) {
        throw "$Label is not a valid PEM CERTIFICATE block."
    }
    $b64Body = $m.Groups[1].Value -replace '\s+', ''
    try {
        $null = [System.Convert]::FromBase64String($b64Body)
    }
    catch {
        throw "$Label contains invalid Base64 DER certificate data."
    }
    return $normalized
}

function Test-SidecarPrivateKeyPem {
    param(
        [Parameter(Mandatory)][string]$PemText,
        [Parameter(Mandatory)][string]$Label
    )

    $normalized = ConvertTo-LfSingleTrailingNewline -Text $PemText -Label $Label
    if ($normalized -match '(?i)-----BEGIN CERTIFICATE-----') {
        throw "$Label must be a private key PEM, not a certificate."
    }
    $m = [regex]::Match(
        $normalized,
        '(?ms)-----BEGIN (?:[A-Z0-9-]+ )?PRIVATE KEY-----\n([A-Za-z0-9+/=\n]+)\n-----END (?:[A-Z0-9-]+ )?PRIVATE KEY-----\n'
    )
    if (-not $m.Success) {
        throw "$Label must contain a valid PEM PRIVATE KEY block."
    }
    $b64Body = $m.Groups[1].Value -replace '\s+', ''
    try {
        $null = [System.Convert]::FromBase64String($b64Body)
    }
    catch {
        throw "$Label contains invalid Base64 DER private key data."
    }
    return $normalized
}

function Assert-DistinctBrowserLeafIdentity {
    param(
        [Parameter(Mandatory)][string]$SidecarCertPath,
        [Parameter(Mandatory)][string]$SidecarKeyPath,
        [Parameter(Mandatory)][string]$SidecarCertPem,
        [Parameter(Mandatory)][string]$SidecarKeyPem,
        [Parameter(Mandatory)][string]$BrowserCertPath,
        [Parameter(Mandatory)][string]$BrowserKeyPath,
        [Parameter(Mandatory)][string]$BrowserCertPem,
        [Parameter(Mandatory)][string]$BrowserKeyPem
    )

    if ($BrowserCertPath -eq $SidecarCertPath) {
        throw 'BrowserCertificatePath must be a distinct file from SidecarCertificatePath.'
    }
    if ($BrowserKeyPath -eq $SidecarKeyPath) {
        throw 'BrowserKeyPath must be a distinct file from SidecarKeyPath.'
    }
    if ($BrowserKeyPem -eq $SidecarKeyPem) {
        throw 'BrowserKeyPath must not reuse SidecarKeyPath private key material.'
    }

    $sidecarX509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($SidecarCertPem)
    $browserX509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($BrowserCertPem)
    try {
        $sidecarThumb = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData($sidecarX509.RawData))
        $browserThumb = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData($browserX509.RawData))
        if ($sidecarThumb -eq $browserThumb) {
            throw 'BrowserCertificatePath SHA-256 thumbprint must be distinct from SidecarCertificatePath.'
        }

        $sidecarSpki = [System.Convert]::ToBase64String($sidecarX509.PublicKey.ExportSubjectPublicKeyInfo())
        $browserSpki = [System.Convert]::ToBase64String($browserX509.PublicKey.ExportSubjectPublicKeyInfo())
        if ($sidecarSpki -eq $browserSpki) {
            throw 'BrowserCertificatePath public key (SPKI) must be distinct from SidecarCertificatePath.'
        }
    }
    finally {
        $sidecarX509.Dispose()
        $browserX509.Dispose()
    }
}

function Get-WriteFileContentFromCloudInit {
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string[]]$TemplateLines,

        [Parameter(Mandatory)]
        [string]$TargetPath
    )

    $entryIdx = -1
    $pathPattern = '^[ ]*-[ ]+path:[ ]+' + [regex]::Escape($TargetPath) + '[ ]*$'
    for ($i = 0; $i -lt $TemplateLines.Count; $i++) {
        if ($TemplateLines[$i] -match $pathPattern) {
            $entryIdx = $i
            break
        }
    }
    if ($entryIdx -lt 0) {
        throw "cloud-init template is missing write_files entry for $TargetPath."
    }

    $entryIndent = ($TemplateLines[$entryIdx] -replace '^([ ]*).*', '$1').Length
    $contentIdx = -1
    $contentKeyIndent = -1
    for ($i = $entryIdx + 1; $i -lt $TemplateLines.Count; $i++) {
        $line = $TemplateLines[$i]
        if ($line -match '^[ ]*$' ) { continue }
        $indent = ($line -replace '^([ ]*).*', '$1').Length
        if ($indent -le $entryIndent -and $line -match '^[ ]*-|^[A-Za-z_]') {
            break
        }
        if ($line -match '^([ ]*)content:[ ]*\|[ ]*$') {
            $contentKeyIndent = $Matches[1].Length
            $contentIdx = $i
            break
        }
        if ($line -match '^([ ]*)content:') {
            throw "$TargetPath write_files entry must use YAML clip block scalar (content: |)."
        }
    }
    if ($contentIdx -lt 0) {
        throw "$TargetPath write_files entry is missing content: | block."
    }

    $blockLines = [System.Collections.Generic.List[string]]::new()
    $blockIndent = -1
    for ($i = $contentIdx + 1; $i -lt $TemplateLines.Count; $i++) {
        $line = $TemplateLines[$i]
        if ($line -match '^[ ]*$') {
            $blockLines.Add($line)
            continue
        }
        $indent = ($line -replace '^([ ]*).*', '$1').Length
        if ($indent -le $contentKeyIndent) {
            break
        }
        if ($blockIndent -lt 0) {
            $blockIndent = $indent
        }
        elseif ($indent -lt $blockIndent) {
            throw "Invalid YAML block scalar indentation in $TargetPath at line $($i + 1)."
        }
        $blockLines.Add($line)
    }

    if ($blockIndent -lt 0 -or $blockLines.Count -eq 0) {
        throw "$TargetPath content: | block is empty."
    }

    $unindented = [System.Collections.Generic.List[string]]::new()
    foreach ($bl in $blockLines) {
        if ($bl -match '^[ ]*$') {
            if ($bl.Length -gt $blockIndent) {
                $unindented.Add($bl.Substring($blockIndent))
            }
            else {
                $unindented.Add('')
            }
        }
        else {
            $unindented.Add($bl.Substring($blockIndent))
        }
    }

    # YAML '|' clip chomping: strip trailing empty lines, preserve single trailing '\n'.
    while ($unindented.Count -gt 0 -and $unindented[$unindented.Count - 1] -eq '') {
        $unindented.RemoveAt($unindented.Count - 1)
    }
    if ($unindented.Count -eq 0) {
        throw "$TargetPath content: | block has no non-empty lines."
    }

    return (($unindented -join "`n") + "`n")
}

function Format-WriteFileYamlEntry {
    param(
        [Parameter(Mandatory)][string]$TargetPath,
        [Parameter(Mandatory)][string]$Owner,
        [Parameter(Mandatory)][string]$Permissions,
        [Parameter(Mandatory)][string]$NormalizedContent
    )

    $bodyWithoutFinalNewline = $NormalizedContent.Substring(0, $NormalizedContent.Length - 1)
    $bodyLines = $bodyWithoutFinalNewline.Split([char]"`n")
    $out = [System.Collections.Generic.List[string]]::new()
    $out.Add("  - path: $TargetPath")
    $out.Add("    owner: $Owner")
    $out.Add("    permissions: '$Permissions'")
    $out.Add('    content: |')
    foreach ($line in $bodyLines) {
        if ($line -eq '') {
            $out.Add('')
        }
        else {
            $out.Add('      ' + $line)
        }
    }
    return ($out -join "`n")
}

$resolvedTemplatePath = Assert-SafeSidecarPath -TargetPath $CloudInitTemplatePath -Label 'CloudInitTemplatePath' -RequireExistingFile
$resolvedMockResponderPath = Assert-SafeSidecarPath -TargetPath $MockResponderPath -Label 'MockResponderPath' -RequireExistingFile
$resolvedCaCertPath = Assert-SafeSidecarPath -TargetPath $CaCertificatePath -Label 'CaCertificatePath' -RequireExistingFile
$resolvedSidecarCertPath = Assert-SafeSidecarPath -TargetPath $SidecarCertificatePath -Label 'SidecarCertificatePath' -RequireExistingFile
$resolvedSidecarKeyPath = Assert-SafeSidecarPath -TargetPath $SidecarKeyPath -Label 'SidecarKeyPath' -RequireExistingFile

$resolvedBrowserCertPath = ''
$resolvedBrowserKeyPath = ''
if ($EnableBrowserMock) {
    if ($BrowserPort -lt 1 -or $BrowserPort -gt 65535) {
        throw "BrowserPort must be between 1 and 65535 (got $BrowserPort)."
    }
    if ($BrowserPort -in @(8443, 8444)) {
        throw "BrowserPort ($BrowserPort) must not collide with mTLS ports 8443 or 8444."
    }
    if ([string]::IsNullOrWhiteSpace($BrowserCertificatePath) -or [string]::IsNullOrWhiteSpace($BrowserKeyPath)) {
        throw 'BrowserCertificatePath and BrowserKeyPath are mandatory when EnableBrowserMock is set.'
    }
    $resolvedBrowserCertPath = Assert-SafeSidecarPath -TargetPath $BrowserCertificatePath -Label 'BrowserCertificatePath' -RequireExistingFile
    $resolvedBrowserKeyPath = Assert-SafeSidecarPath -TargetPath $BrowserKeyPath -Label 'BrowserKeyPath' -RequireExistingFile
}

$resolvedOutputPath = ''
if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    $resolvedOutputPath = Assert-SafeSidecarPath -TargetPath $OutputPath -Label 'OutputPath'
}

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$templateLf = ConvertTo-LfSingleTrailingNewline -Text ([System.IO.File]::ReadAllText($resolvedTemplatePath, $utf8NoBom)) -Label 'cloud-init.yaml'
$mockResponderLf = ConvertTo-LfSingleTrailingNewline -Text ([System.IO.File]::ReadAllText($resolvedMockResponderPath, $utf8NoBom)) -Label 'mock_responder.py'
$caCertPem = Test-SidecarCertificatePem -PemText ([System.IO.File]::ReadAllText($resolvedCaCertPath, $utf8NoBom)) -Label 'CaCertificatePath'
$sidecarCertPem = Test-SidecarCertificatePem -PemText ([System.IO.File]::ReadAllText($resolvedSidecarCertPath, $utf8NoBom)) -Label 'SidecarCertificatePath'
$sidecarKeyPem = Test-SidecarPrivateKeyPem -PemText ([System.IO.File]::ReadAllText($resolvedSidecarKeyPath, $utf8NoBom)) -Label 'SidecarKeyPath'

$browserCertPem = ''
$browserKeyPem = ''
if ($EnableBrowserMock) {
    $browserCertPem = Test-SidecarCertificatePem -PemText ([System.IO.File]::ReadAllText($resolvedBrowserCertPath, $utf8NoBom)) -Label 'BrowserCertificatePath'
    $browserKeyPem = Test-SidecarPrivateKeyPem -PemText ([System.IO.File]::ReadAllText($resolvedBrowserKeyPath, $utf8NoBom)) -Label 'BrowserKeyPath'
    Assert-DistinctBrowserLeafIdentity `
        -SidecarCertPath $resolvedSidecarCertPath `
        -SidecarKeyPath $resolvedSidecarKeyPath `
        -SidecarCertPem $sidecarCertPem `
        -SidecarKeyPem $sidecarKeyPem `
        -BrowserCertPath $resolvedBrowserCertPath `
        -BrowserKeyPath $resolvedBrowserKeyPath `
        -BrowserCertPem $browserCertPem `
        -BrowserKeyPem $browserKeyPem
}

$templateLines = $templateLf.Substring(0, $templateLf.Length - 1).Split([char]"`n")
if ($templateLines.Count -eq 0 -or $templateLines[0] -ne '#cloud-config') {
    throw 'cloud-init template must begin with #cloud-config.'
}

$writeFilesLineIdx = -1
$runcmdLineIdx = -1
for ($i = 0; $i -lt $templateLines.Count; $i++) {
    if ($writeFilesLineIdx -lt 0 -and $templateLines[$i] -match '^write_files:\s*$') {
        $writeFilesLineIdx = $i
    }
    if ($runcmdLineIdx -lt 0 -and $templateLines[$i] -match '^runcmd:\s*$') {
        $runcmdLineIdx = $i
    }
}
if ($writeFilesLineIdx -lt 0 -or $runcmdLineIdx -lt 0 -or $writeFilesLineIdx -ge $runcmdLineIdx) {
    throw 'cloud-init template must contain write_files: followed by runcmd: at column 0.'
}

$reservedWritePaths = @(
    '/opt/avdbm/mock_responder.py',
    '/opt/avdbm/manifest.sha256',
    '/etc/avdbm/secrets/ca.crt',
    '/etc/avdbm/secrets/sidecar.crt',
    '/etc/avdbm/secrets/sidecar.key',
    '/etc/avdbm/browser-secrets/browser.crt',
    '/etc/avdbm/browser-secrets/browser.key'
)
foreach ($rp in $reservedWritePaths) {
    if ($templateLf -match ("(?m)^[ ]*-[ ]+path:[ ]+" + [regex]::Escape($rp) + "[ ]*$")) {
        throw "cloud-init template already defines injected path: $rp"
    }
}

$verifyBootLf = Get-WriteFileContentFromCloudInit -TemplateLines $templateLines -TargetPath '/opt/avdbm/verify_offline_boot.sh'
$mtlsServiceLf = Get-WriteFileContentFromCloudInit -TemplateLines $templateLines -TargetPath '/etc/systemd/system/avdbm-mock-responder.service'
$browserServiceLf = Get-WriteFileContentFromCloudInit -TemplateLines $templateLines -TargetPath '/etc/systemd/system/avdbm-browser-mock.service'

if ($EnableBrowserMock -and $BrowserPort -ne 443) {
    $updatedExec = $false
    for ($i = 0; $i -lt $runcmdLineIdx; $i++) {
        if ($templateLines[$i] -match '--browser-port 443\b') {
            $templateLines[$i] = $templateLines[$i] -replace '--browser-port 443\b', "--browser-port $BrowserPort"
            $updatedExec = $true
        }
    }
    if (-not $updatedExec) {
        throw 'Failed to update --browser-port in avdbm-browser-mock.service.'
    }
    $browserServiceLf = $browserServiceLf -replace '--browser-port 443\b', "--browser-port $BrowserPort"
}

$payloadEntries = @(
    @{ Name = 'mock_responder.py'; Content = $mockResponderLf },
    @{ Name = 'verify_offline_boot.sh'; Content = $verifyBootLf },
    @{ Name = '/etc/systemd/system/avdbm-mock-responder.service'; Content = $mtlsServiceLf },
    @{ Name = '/etc/systemd/system/avdbm-browser-mock.service'; Content = $browserServiceLf }
) | Sort-Object -Property Name

$manifestLines = [System.Collections.Generic.List[string]]::new()
foreach ($entry in $payloadEntries) {
    $digest = Get-Utf8Sha256Hex -Text $entry.Content
    $manifestLines.Add("$digest  $($entry.Name)")
}
$manifestLf = ConvertTo-LfSingleTrailingNewline -Text ($manifestLines -join "`n") -Label 'manifest.sha256'
$manifestSha256 = Get-Utf8Sha256Hex -Text $manifestLf

$injectedList = [System.Collections.Generic.List[string]]::new()
$injectedList.Add((Format-WriteFileYamlEntry -TargetPath '/opt/avdbm/mock_responder.py' -Owner 'root:root' -Permissions '0644' -NormalizedContent $mockResponderLf))
$injectedList.Add((Format-WriteFileYamlEntry -TargetPath '/opt/avdbm/manifest.sha256' -Owner 'root:root' -Permissions '0644' -NormalizedContent $manifestLf))
$injectedList.Add((Format-WriteFileYamlEntry -TargetPath '/etc/avdbm/secrets/ca.crt' -Owner 'root:root' -Permissions '0600' -NormalizedContent $caCertPem))
$injectedList.Add((Format-WriteFileYamlEntry -TargetPath '/etc/avdbm/secrets/sidecar.crt' -Owner 'root:root' -Permissions '0600' -NormalizedContent $sidecarCertPem))
$injectedList.Add((Format-WriteFileYamlEntry -TargetPath '/etc/avdbm/secrets/sidecar.key' -Owner 'root:root' -Permissions '0600' -NormalizedContent $sidecarKeyPem))
if ($EnableBrowserMock) {
    $injectedList.Add((Format-WriteFileYamlEntry -TargetPath '/etc/avdbm/browser-secrets/browser.crt' -Owner 'root:root' -Permissions '0600' -NormalizedContent $browserCertPem))
    $injectedList.Add((Format-WriteFileYamlEntry -TargetPath '/etc/avdbm/browser-secrets/browser.key' -Owner 'root:root' -Permissions '0600' -NormalizedContent $browserKeyPem))
}
$injectedBlocks = $injectedList.ToArray()

$beforeRuncmd = ($templateLines[0..($runcmdLineIdx - 1)] -join "`n").TrimEnd("`n")
$runcmdAndAfter = ($templateLines[$runcmdLineIdx..($templateLines.Count - 1)] -join "`n").TrimEnd("`n")
if ($EnableBrowserMock) {
    $runcmdAndAfter = $runcmdAndAfter + "`n  - [systemctl, enable, --now, avdbm-browser-mock.service]"
}
$renderedYaml = $beforeRuncmd + "`n`n" + ($injectedBlocks -join "`n`n") + "`n`n" + $runcmdAndAfter + "`n"

if ($renderedYaml -match '(?i)\b(apt-get|apt\s+install|yum\s+install|dnf\s+install|pip\s+install)\b') {
    throw 'Rendered cloud-init payload must not contain package manager download commands.'
}

$rawBytes = $utf8NoBom.GetBytes($renderedYaml)
$customDataBase64 = [System.Convert]::ToBase64String($rawBytes)
$b64ByteLength = [System.Text.Encoding]::ASCII.GetByteCount($customDataBase64)
if ($b64ByteLength -ge 65536) {
    throw "Rendered customDataBase64 ($b64ByteLength bytes) meets or exceeds the 64 KiB (65536-byte) Azure customData limit."
}

$renderedSha256 = Get-Utf8Sha256Hex -Text $renderedYaml

if (-not [string]::IsNullOrEmpty($resolvedOutputPath)) {
    $outParent = Split-Path -Parent $resolvedOutputPath
    if (-not [string]::IsNullOrEmpty($outParent) -and -not (Test-Path -LiteralPath $outParent -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $outParent -Force
    }
    $null = Assert-SafeSidecarPath -TargetPath $resolvedOutputPath -Label 'OutputPath'
    [System.IO.File]::WriteAllText($resolvedOutputPath, $customDataBase64, $utf8NoBom)
}

[pscustomobject]@{
    CustomDataBase64        = $customDataBase64
    Base64ByteLength        = $b64ByteLength
    RawByteLength           = $rawBytes.Length
    ManifestSha256          = $manifestSha256
    RenderedCloudInitSha256 = $renderedSha256
    PayloadFiles            = @($payloadEntries | ForEach-Object { $_.Name })
    BrowserMockEnabled      = [bool]$EnableBrowserMock
    BrowserPort             = if ($EnableBrowserMock) { $BrowserPort } else { 0 }
    OutputPath              = $resolvedOutputPath
}
