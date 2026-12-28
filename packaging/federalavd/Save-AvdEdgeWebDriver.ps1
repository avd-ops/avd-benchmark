# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Downloads, verifies, and stages a version-matched msedgedriver.exe binary for air-gapped Twin bundles.
.DESCRIPTION
    Windows PowerShell 5.1+ and PowerShell 7.2+ compatible, strictly ASCII, zero external module dependencies.
    Resolves the target Microsoft Edge Stable major version (from -EdgeMajorVersion or local msedge.exe),
    validates LATEST_RELEASE_<MAJOR>_WINDOWS strictly against ^\d+\.\d+\.\d+\.\d+$, downloads edgedriver_win64.zip
    over TLS 1.2+ without cross-host or HTTP-downgrade redirects, safely extracts only msedgedriver.exe while
    rejecting Zip Slip, symlinks, duplicate entries, and >100 MiB decompressed streams, verifies Microsoft
    Authenticode signature and PE major version parity, and writes msedgedriver.meta.json.
.PARAMETER EdgeMajorVersion
    Target Microsoft Edge major version. When omitted (0), probes local msedge.exe via ProductMajorPart then FileMajorPart.
.PARAMETER DriverVersion
    Optional exact MAJOR.MINOR.BUILD.PATCH driver version override for reproducible or air-gapped staging.
.PARAMETER OutputDirectory
    Destination directory where verified msedgedriver.exe and msedgedriver.meta.json are written.
.PARAMETER MetadataEndpoint
    Base HTTPS endpoint hosting LATEST_RELEASE_* and driver zip archives. Locked to Microsoft Edge WebDriver blob storage unless -AllowCustomEndpointForTest is set.
.PARAMETER AllowCustomEndpointForTest
    Permits overriding -MetadataEndpoint away from the default Microsoft endpoint for offline tests only.
.PARAMETER EdgeExecutablePath
    Optional explicit path to msedge.exe used when probing the installed Edge major version.
.PARAMETER EdgeVersionProber
    Optional dependency-injected scriptblock returning the Edge major version for offline testing.
.PARAMETER HttpClient
    Optional dependency-injected System.Net.Http.HttpClient (or scriptblock) for offline HTTP testing.
.PARAMETER Downloader
    Optional dependency-injected scriptblock accepting ($Kind, $Uri, $DestinationPath) for offline testing.
.PARAMETER SignatureVerifier
    Optional dependency-injected scriptblock accepting ($FilePath) and returning boolean or { IsValid = bool } for offline testing.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateRange(0, 9999)]
    [int]$EdgeMajorVersion = 0,

    [Parameter()]
    [string]$DriverVersion = '',

    [Parameter(Mandatory)]
    [string]$OutputDirectory,

    [Parameter()]
    [string]$MetadataEndpoint = 'https://msedgewebdriverstorage.blob.core.windows.net/edgewebdriver',

    [Parameter()]
    [switch]$AllowCustomEndpointForTest,

    [Parameter()]
    [string]$EdgeExecutablePath = '',

    [Parameter()]
    [scriptblock]$EdgeVersionProber = $null,

    [Parameter()]
    [object]$HttpClient = $null,

    [Parameter()]
    [scriptblock]$Downloader = $null,

    [Parameter()]
    [scriptblock]$SignatureVerifier = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue

$script:DefaultEdgeWebDriverEndpoint = 'https://msedgewebdriverstorage.blob.core.windows.net/edgewebdriver'
$script:MaxDecompressedBytes = 104857600
$script:MaxZipDownloadBytes = 157286400

function Assert-SafeDirectoryChain {
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$Label = 'Path'
    )
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "$Label cannot be empty."
    }
    foreach ($ch in $Path.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 0x20 -or ($code -ge 0x7F -and $code -le 0x9F)) {
            throw "$Label contains disallowed control characters."
        }
    }
    if ($Path.StartsWith('\\') -or $Path.StartsWith('//')) {
        throw "$Label rejects UNC or device paths: $Path"
    }
    $colonCheck = $Path
    if ($colonCheck -match '^[A-Za-z]:(.*)$') {
        $colonCheck = $Matches[1]
    }
    if ($colonCheck.Contains(':')) {
        throw "$Label rejects alternate data streams or colons: $Path"
    }
    if ($Path -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "$Label rejects parent traversal segments: $Path"
    }

    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($full)
    $rel = if (-not [string]::IsNullOrEmpty($root) -and $full.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        $full.Substring($root.Length)
    } else {
        $full
    }
    $cur = $root
    foreach ($seg in ($rel -split '[\\/]+')) {
        if ([string]::IsNullOrEmpty($seg)) { continue }
        $cur = if ([string]::IsNullOrEmpty($cur)) { $seg } else { Join-Path $cur $seg }
        $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
        if ($null -ne $item) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing reparse point in $Label path chain: $cur"
            }
        }
    }
    return $full
}

function Resolve-EdgeMajorVersion {
    param(
        [int]$RequestedMajor,
        [string]$ExplicitEdgePath,
        [scriptblock]$Prober
    )
    if ($RequestedMajor -gt 0) {
        return $RequestedMajor
    }
    if ($null -ne $Prober) {
        $probed = & $Prober $ExplicitEdgePath
        if ($probed -is [int] -or $probed -is [long]) {
            $m = [int]$probed
            if ($m -le 0) { throw "EdgeVersionProber returned non-positive major version: $m" }
            return $m
        }
        if ($null -ne $probed -and $probed.PSObject.Properties['ProductMajorPart']) {
            $m = if ([int]$probed.ProductMajorPart -gt 0) { [int]$probed.ProductMajorPart } else { [int]$probed.FileMajorPart }
            if ($m -le 0) { throw "EdgeVersionProber returned invalid version info." }
            return $m
        }
        $str = [string]$probed
        if ($str -match '^(\d+)') {
            $m = [int]$Matches[1]
            if ($m -gt 0) { return $m }
        }
        throw "Unable to parse major version from EdgeVersionProber output: $str"
    }

    $candidates = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($ExplicitEdgePath)) {
        $safeEdge = Assert-SafeDirectoryChain -Path $ExplicitEdgePath -Label 'EdgeExecutablePath'
        if (-not (Test-Path -LiteralPath $safeEdge -PathType Leaf)) {
            throw "EdgeExecutablePath not found: $safeEdge"
        }
        $candidates.Add($safeEdge)
    } else {
        $cmd = Get-Command msedge.exe -ErrorAction SilentlyContinue
        if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
            $candidates.Add($cmd.Source)
        }
        $progX86 = [Environment]::GetFolderPath('ProgramFilesX86')
        $prog = [Environment]::GetFolderPath('ProgramFiles')
        foreach ($baseDir in @($progX86, $prog, $env:LOCALAPPDATA)) {
            if ([string]::IsNullOrWhiteSpace($baseDir)) { continue }
            $p = Join-Path $baseDir 'Microsoft\Edge\Application\msedge.exe'
            if (Test-Path -LiteralPath $p -PathType Leaf) {
                $candidates.Add($p)
            }
        }
    }

    foreach ($cand in $candidates) {
        $safeCand = Assert-SafeDirectoryChain -Path $cand -Label 'EdgeExecutablePath'
        if (Test-Path -LiteralPath $safeCand -PathType Leaf) {
            $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($safeCand)
            $major = if ($fvi.ProductMajorPart -gt 0) { [int]$fvi.ProductMajorPart } else { [int]$fvi.FileMajorPart }
            if ($major -gt 0) {
                return $major
            }
        }
    }
    throw 'Could not locate msedge.exe or determine Edge major version; supply -EdgeMajorVersion explicitly.'
}

function Test-NormalizedHttpsEndpoint {
    param(
        [Parameter(Mandatory)][string]$Endpoint,
        [Parameter(Mandatory)][bool]$AllowCustom
    )
    if ([string]::IsNullOrWhiteSpace($Endpoint)) {
        throw 'MetadataEndpoint cannot be empty.'
    }
    $trimmed = $Endpoint.Trim().TrimEnd('/')
    $defaultTrimmed = $script:DefaultEdgeWebDriverEndpoint.TrimEnd('/')
    if (($trimmed -ine $defaultTrimmed) -and (-not $AllowCustom)) {
        throw "Custom MetadataEndpoint '$trimmed' requires -AllowCustomEndpointForTest."
    }
    $parsed = $null
    if (-not [Uri]::TryCreate($trimmed, [System.UriKind]::Absolute, [ref]$parsed)) {
        throw "Invalid MetadataEndpoint URI: $trimmed"
    }
    if ($parsed.Scheme -ine 'https') {
        throw "MetadataEndpoint must use HTTPS (got '$($parsed.Scheme)')."
    }
    if (-not [string]::IsNullOrEmpty($parsed.UserInfo)) {
        throw 'MetadataEndpoint must not include userinfo.'
    }
    return [pscustomobject]@{
        BaseUri = $trimmed
        Uri     = $parsed
    }
}

function New-LockedHttpClient {
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $protocols = [System.Security.Authentication.SslProtocols]::Tls12
    $names = [Enum]::GetNames([System.Security.Authentication.SslProtocols])
    if ($names -contains 'Tls13') {
        $protocols = $protocols -bor [System.Security.Authentication.SslProtocols]::Tls13
    }
    $handler.SslProtocols = $protocols
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(120)
    return $client
}

function Invoke-SafeHttpsGet {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][Uri]$AnchorUri,
        [Parameter(Mandatory)][ValidateSet('Text', 'File')][string]$Mode,
        [string]$DestinationPath = '',
        [object]$InjectedClient = $null,
        [scriptblock]$InjectedDownloader = $null
    )

    if ($null -ne $InjectedDownloader) {
        if ($Mode -eq 'Text') {
            $res = & $InjectedDownloader 'Metadata' $Uri $null
            return [string]$res
        }
        $null = & $InjectedDownloader 'Zip' $Uri $DestinationPath
        if (-not (Test-Path -LiteralPath $DestinationPath -PathType Leaf)) {
            throw "Downloader did not write zip destination: $DestinationPath"
        }
        return $DestinationPath
    }

    if ($InjectedClient -is [scriptblock]) {
        if ($Mode -eq 'Text') {
            return [string](& $InjectedClient 'GET' $Uri $null)
        }
        $null = & $InjectedClient 'GET' $Uri $DestinationPath
        if (-not (Test-Path -LiteralPath $DestinationPath -PathType Leaf)) {
            throw "HttpClient scriptblock did not write zip destination: $DestinationPath"
        }
        return $DestinationPath
    }

    $ownsClient = $false
    $client = $null
    if ($null -ne $InjectedClient) {
        if ($InjectedClient -isnot [System.Net.Http.HttpClient]) {
            throw 'Injected -HttpClient must be a System.Net.Http.HttpClient or scriptblock.'
        }
        $client = $InjectedClient
    } else {
        $client = New-LockedHttpClient
        $ownsClient = $true
    }

    try {
        $currentUri = [Uri]$Uri
        $maxRedirects = 3
        for ($hop = 0; $hop -le $maxRedirects; $hop++) {
            if ($currentUri.Scheme -ine 'https') {
                throw "Refusing non-HTTPS URI (HTTP downgrade blocked): $currentUri"
            }
            if ($currentUri.Host -ine $AnchorUri.Host -or $currentUri.Port -ne $AnchorUri.Port) {
                throw "Refusing cross-host URI '$currentUri' (expected host '$($AnchorUri.Host)')."
            }

            $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Get, $currentUri)
            $resp = $client.SendAsync($req, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            try {
                if ($null -ne $resp.RequestMessage -and $null -ne $resp.RequestMessage.RequestUri) {
                    $finalUri = $resp.RequestMessage.RequestUri
                    if ($finalUri.Scheme -ine 'https') {
                        throw "Refusing HTTP downgrade redirect to '$finalUri'."
                    }
                    if ($finalUri.Host -ine $AnchorUri.Host -or $finalUri.Port -ne $AnchorUri.Port) {
                        throw "Refusing cross-host redirect to '$finalUri'."
                    }
                }

                $code = [int]$resp.StatusCode
                if ($code -in @(301, 302, 303, 307, 308)) {
                    if ($hop -eq $maxRedirects) {
                        throw "Exceeded maximum redirect count ($maxRedirects) for '$Uri'."
                    }
                    $loc = $resp.Headers.Location
                    if ($null -eq $loc) {
                        throw "Redirect status $code missing Location header."
                    }
                    $nextUri = if ($loc.IsAbsoluteUri) { $loc } else { [Uri]::new($currentUri, $loc) }
                    if ($nextUri.Scheme -ine 'https') {
                        throw "Refusing HTTP downgrade redirect to '$nextUri'."
                    }
                    if ($nextUri.Host -ine $AnchorUri.Host -or $nextUri.Port -ne $AnchorUri.Port) {
                        throw "Refusing cross-host redirect to '$nextUri'."
                    }
                    $currentUri = $nextUri
                    continue
                }

                if (-not $resp.IsSuccessStatusCode) {
                    throw "HTTP GET '$currentUri' failed with status $code ($($resp.ReasonPhrase))."
                }

                if ($Mode -eq 'Text') {
                    $rawBytes = $resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                    $ms = New-Object System.IO.MemoryStream(,$rawBytes)
                    try {
                        $sr = New-Object System.IO.StreamReader($ms, [System.Text.Encoding]::UTF8, $true)
                        try {
                            return $sr.ReadToEnd()
                        } finally {
                            $sr.Dispose()
                        }
                    } finally {
                        $ms.Dispose()
                    }
                } else {
                    $inStream = $resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                    try {
                        $outFs = [System.IO.File]::Open($DestinationPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                        try {
                            $buf = New-Object byte[] 65536
                            [long]$downloaded = 0
                            while (($read = $inStream.Read($buf, 0, $buf.Length)) -gt 0) {
                                $downloaded += $read
                                if ($downloaded -gt $script:MaxZipDownloadBytes) {
                                    throw "Downloaded zip stream exceeds maximum allowed size ($($script:MaxZipDownloadBytes) bytes)."
                                }
                                $outFs.Write($buf, 0, $read)
                            }
                        } finally {
                            $outFs.Dispose()
                        }
                    } finally {
                        $inStream.Dispose()
                    }
                    return $DestinationPath
                }
            } finally {
                $resp.Dispose()
                $req.Dispose()
            }
        }
    } finally {
        if ($ownsClient -and $null -ne $client) {
            $client.Dispose()
        }
    }
}

function Expand-SafeWebDriverFromZip {
    param(
        [Parameter(Mandatory)][string]$ZipPath,
        [Parameter(Mandatory)][string]$StagedDriverPath
    )

    $zipFs = [System.IO.File]::Open($ZipPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $archive = New-Object System.IO.Compression.ZipArchive($zipFs, [System.IO.Compression.ZipArchiveMode]::Read, $false)
        try {
            $targetEntry = $null
            $driverHits = 0
            foreach ($entry in $archive.Entries) {
                $name = [string]$entry.FullName
                if ([string]::IsNullOrEmpty($name)) {
                    throw 'Zip archive contains empty entry name.'
                }
                if ($name.IndexOf([char]0) -ge 0) {
                    throw 'Zip entry contains NUL byte.'
                }
                if ($name.StartsWith('/') -or $name.StartsWith('\') -or $name -match '^[A-Za-z]:') {
                    throw "Zip Slip / absolute path rejected in archive entry: $name"
                }
                if ($name -match '(^|[\\/])\.\.([\\/]|$)') {
                    throw "Zip Slip parent traversal rejected in archive entry: $name"
                }
                $extAttr = [int]$entry.ExternalAttributes
                $unixMode = ($extAttr -shr 16) -band 0xF000
                if ($unixMode -eq 0xA000) {
                    throw "Symlink entry rejected in archive: $name"
                }
                if (($extAttr -band 0x0400) -ne 0) {
                    throw "Reparse point attribute rejected in archive entry: $name"
                }
                if ($name.EndsWith('/') -or $name.EndsWith('\')) {
                    continue
                }
                $norm = $name.Replace('\', '/')
                $leaf = [System.IO.Path]::GetFileName($norm)
                if ($leaf -ieq 'msedgedriver.exe') {
                    $driverHits++
                    if ($driverHits -gt 1) {
                        throw 'Duplicate msedgedriver.exe entry rejected in archive.'
                    }
                    if ($norm -ine 'msedgedriver.exe') {
                        throw "Unexpected nested msedgedriver.exe path in archive: $name"
                    }
                    $targetEntry = $entry
                }
            }

            if ($null -eq $targetEntry) {
                throw 'msedgedriver.exe was not found in downloaded zip archive.'
            }

            $entryStream = $targetEntry.Open()
            try {
                $outFs = [System.IO.File]::Open($StagedDriverPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                try {
                    $buf = New-Object byte[] 65536
                    [long]$totalDecompressed = 0
                    while (($n = $entryStream.Read($buf, 0, $buf.Length)) -gt 0) {
                        $totalDecompressed += $n
                        if ($totalDecompressed -gt $script:MaxDecompressedBytes) {
                            throw "Decompressed msedgedriver.exe exceeds 100 MiB limit ($($script:MaxDecompressedBytes) bytes)."
                        }
                        $outFs.Write($buf, 0, $n)
                    }
                    if ($totalDecompressed -le 0) {
                        throw 'Extracted msedgedriver.exe is empty (0 bytes).'
                    }
                } finally {
                    $outFs.Dispose()
                }
            } finally {
                $entryStream.Dispose()
            }
        } finally {
            $archive.Dispose()
        }
    } finally {
        $zipFs.Dispose()
    }
}

function Assert-WebDriverAuthenticode {
    param(
        [Parameter(Mandatory)][string]$DriverPath,
        [scriptblock]$Verifier = $null
    )
    if ($null -ne $Verifier) {
        $res = & $Verifier $DriverPath
        if ($res -is [bool]) {
            if (-not $res) { throw 'Injected SignatureVerifier rejected msedgedriver.exe.' }
            return
        }
        if ($null -ne $res -and $res.PSObject.Properties['IsValid']) {
            if (-not [bool]$res.IsValid) {
                throw 'Injected SignatureVerifier reported IsValid = false for msedgedriver.exe.'
            }
            return
        }
        throw 'Injected SignatureVerifier returned an unrecognized result.'
    }

    if ($PSVersionTable.PSEdition -ne 'Desktop' -and $env:OS -ne 'Windows_NT') {
        throw 'Native Authenticode verification requires Windows; supply -SignatureVerifier on non-Windows hosts.'
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $DriverPath
    if ($null -eq $sig -or $sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        $statusText = if ($null -ne $sig) { "$($sig.Status)" } else { 'null' }
        throw "Authenticode signature verification failed for msedgedriver.exe (Status=$statusText)."
    }
    if ($null -eq $sig.SignerCertificate) {
        throw 'Authenticode signature missing SignerCertificate on msedgedriver.exe.'
    }
    $subject = [string]$sig.SignerCertificate.Subject
    if ($subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)' -and $subject -notmatch '(^|,\s*)CN=Microsoft Corporation(,|$)') {
        throw "Unexpected Authenticode signer on msedgedriver.exe: $subject"
    }
}

$endpointInfo = Test-NormalizedHttpsEndpoint -Endpoint $MetadataEndpoint -AllowCustom ([bool]$AllowCustomEndpointForTest)
$safeOutputDir = Assert-SafeDirectoryChain -Path $OutputDirectory -Label 'OutputDirectory'
if (-not (Test-Path -LiteralPath $safeOutputDir -PathType Container)) {
    New-Item -ItemType Directory -Path $safeOutputDir -Force | Out-Null
}
$safeOutputDir = Assert-SafeDirectoryChain -Path $safeOutputDir -Label 'OutputDirectory'

$resolvedMajor = 0
$resolvedVersion = ''
if (-not [string]::IsNullOrWhiteSpace($DriverVersion)) {
    $resolvedVersion = $DriverVersion.Trim()
    if ($resolvedVersion -notmatch '^\d+\.\d+\.\d+\.\d+$') {
        throw "Invalid -DriverVersion format '$resolvedVersion'; expected MAJOR.MINOR.BUILD.PATCH."
    }
    $driverMajorFromVersion = [int]($resolvedVersion.Split('.')[0])
    if ($EdgeMajorVersion -gt 0 -or -not [string]::IsNullOrWhiteSpace($EdgeExecutablePath) -or $null -ne $EdgeVersionProber) {
        $resolvedMajor = Resolve-EdgeMajorVersion -RequestedMajor $EdgeMajorVersion -ExplicitEdgePath $EdgeExecutablePath -Prober $EdgeVersionProber
        if ($driverMajorFromVersion -ne $resolvedMajor) {
            throw "DriverVersion major ($driverMajorFromVersion) does not match EdgeMajorVersion ($resolvedMajor)."
        }
    } else {
        $resolvedMajor = $driverMajorFromVersion
    }
} else {
    $resolvedMajor = Resolve-EdgeMajorVersion -RequestedMajor $EdgeMajorVersion -ExplicitEdgePath $EdgeExecutablePath -Prober $EdgeVersionProber
    $latestUrl = "$($endpointInfo.BaseUri)/LATEST_RELEASE_${resolvedMajor}_WINDOWS"
    $rawBody = Invoke-SafeHttpsGet -Uri $latestUrl -AnchorUri $endpointInfo.Uri -Mode 'Text' -InjectedClient $HttpClient -InjectedDownloader $Downloader
    $candidateVer = if ($null -eq $rawBody) { '' } else { $rawBody.Trim() }
    if ($candidateVer -notmatch '^\d+\.\d+\.\d+\.\d+$') {
        throw "Invalid LATEST_RELEASE response body '$candidateVer' from '$latestUrl'; expected ^\d+\.\d+\.\d+\.\d+$."
    }
    $returnedMajor = [int]($candidateVer.Split('.')[0])
    if ($returnedMajor -ne $resolvedMajor) {
        throw "LATEST_RELEASE returned major version $returnedMajor (expected $resolvedMajor)."
    }
    $resolvedVersion = $candidateVer
}

$zipUrl = "$($endpointInfo.BaseUri)/$resolvedVersion/edgedriver_win64.zip"
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('avd-wd-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

try {
    $zipPath = Join-Path $tempRoot 'edgedriver_win64.zip'
    $stagedExe = Join-Path $tempRoot 'msedgedriver.exe'

    $null = Invoke-SafeHttpsGet -Uri $zipUrl -AnchorUri $endpointInfo.Uri -Mode 'File' -DestinationPath $zipPath -InjectedClient $HttpClient -InjectedDownloader $Downloader
    Expand-SafeWebDriverFromZip -ZipPath $zipPath -StagedDriverPath $stagedExe

    Assert-WebDriverAuthenticode -DriverPath $stagedExe -Verifier $SignatureVerifier

    $peInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($stagedExe)
    $peMajor = if ($peInfo.ProductMajorPart -gt 0) { [int]$peInfo.ProductMajorPart } else { [int]$peInfo.FileMajorPart }
    if ($peMajor -le 0 -or $peMajor -ne $resolvedMajor) {
        throw "Extracted msedgedriver.exe PE major version ($peMajor) does not match expected Edge major version ($resolvedMajor)."
    }

    $sha256 = (Get-FileHash -LiteralPath $stagedExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $finalExe = Join-Path $safeOutputDir 'msedgedriver.exe'
    $null = Assert-SafeDirectoryChain -Path $finalExe -Label 'FinalDriverPath'
    if (Test-Path -LiteralPath $finalExe) {
        $existingItem = Get-Item -LiteralPath $finalExe -Force
        if (($existingItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to overwrite reparse point: $finalExe"
        }
    }
    Copy-Item -LiteralPath $stagedExe -Destination $finalExe -Force

    $metaObj = [ordered]@{
        driverVersion = $resolvedVersion
        majorVersion  = $resolvedMajor
        sha256        = $sha256
        fileName      = 'msedgedriver.exe'
        sourceUrl     = $zipUrl
    }
    $metaPath = Join-Path $safeOutputDir 'msedgedriver.meta.json'
    $null = Assert-SafeDirectoryChain -Path $metaPath -Label 'MetadataPath'
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($metaPath, ($metaObj | ConvertTo-Json -Depth 4), $utf8NoBom)

    [pscustomobject]@{
        DriverPath    = $finalExe
        MetadataPath  = $metaPath
        DriverVersion = $resolvedVersion
        MajorVersion  = $resolvedMajor
        Sha256        = $sha256
        SourceUrl     = $zipUrl
    }
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
