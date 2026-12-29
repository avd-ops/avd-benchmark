# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Applies, verifies, or removes Phase 2b ephemeral browser isolation on the AVD SUT guest.
.DESCRIPTION
    Windows PowerShell 5.1+ and PowerShell 7.2+ compatible, strictly ASCII, zero external module dependencies.
    Validates a short-lived (<= 24 h) NameConstraints-scoped ephemeral Root CA (permitting ONLY internal.example.com
    and .internal.example.com), records write-ahead state in %ProgramData%\AvdBenchmark\Secrets\phase2b-isolation.json
    under Administrators/SYSTEM-only ACLs, imports the Root CA, enforces batch-scoped SID (-LocalUser SDDL) and
    defense-in-depth -Program Windows Firewall outbound rules with non-overlapping complementary IPv4/IPv6 CIDRs
    and explicit TCP/UDP port splits, optionally manages a batch-scoped static hosts entry, configures ephemeral
    Microsoft Edge policy keys, runs a strictly read-only paired control-vs-treatment Verify probe, and provides
    scoped Remove + partial-Apply rollback.
.PARAMETER Action
    Operation to perform: Apply, Verify, or Remove.
.PARAMETER BatchId
    Immutable batch identifier matching ^[A-Za-z0-9-]{1,32}$.
.PARAMETER InstallRoot
    Installed guest bundle directory used for -Program firewall rules. Defaults to %ProgramFiles%\AvdBenchmark.
.PARAMETER SecretsRoot
    SYSTEM and Administrators only secrets directory where phase2b-isolation.json is stored. Defaults to %ProgramData%\AvdBenchmark\Secrets.
.PARAMETER SessionUserSid
    Windows SID of the ephemeral interactive session user used for -LocalUser SDDL scoping.
.PARAMETER SidecarPrivateIp
    Private IPv4 address of the VNet-local mock sidecar VM.
.PARAMETER CaCertPath
    Path to the public ephemeral batch Root CA certificate (PEM or DER, no private key).
.PARAMETER HostsPath
    Path to the Windows hosts file used in static hosts mode. Defaults to %SystemRoot%\System32\drivers\etc\hosts.
.PARAMETER AllowDnsPort53
    When set, opens TCP/UDP 53 to 168.63.129.16/32 for Private DNS resolution instead of static hosts mapping (qualifies DnsIsolationMode as Port53ToAzureDns).
.PARAMETER EdgeProgramPaths
    Optional explicit list of Edge and Edge helper executable paths for -Program firewall rules (auto-discovered on disk when omitted).
.PARAMETER FirewallOperator
    Optional dependency-injected scriptblock handling firewall operations ($Operation, $Payload) for offline testing.
.PARAMETER CertStoreOperator
    Optional dependency-injected scriptblock handling LocalMachine\Root certificate operations ($Operation, $Payload) for offline testing.
.PARAMETER RegistryOperator
    Optional dependency-injected scriptblock handling Edge policy registry operations ($Operation, $Payload) for offline testing.
.PARAMETER ProbeRunner
    Optional dependency-injected scriptblock executing paired connectivity probes ($ProbeSpec) for offline testing.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateSet('Apply', 'Verify', 'Remove')]
    [string]$Action = 'Verify',

    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9-]{1,32}$')]
    [string]$BatchId,

    [Parameter()]
    [string]$InstallRoot = "$env:ProgramFiles\AvdBenchmark",

    [Parameter()]
    [string]$SecretsRoot = "$env:ProgramData\AvdBenchmark\Secrets",

    [Parameter()]
    [string]$SessionUserSid = '',

    [Parameter()]
    [string]$SidecarPrivateIp = '',

    [Parameter()]
    [string]$CaCertPath = '',

    [Parameter()]
    [string]$HostsPath = $(if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) { Join-Path $env:SystemRoot 'System32\drivers\etc\hosts' } else { '/etc/hosts' }),

    [Parameter()]
    [switch]$AllowDnsPort53,

    [Parameter()]
    [string[]]$EdgeProgramPaths = @(),

    [Parameter()]
    [scriptblock]$FirewallOperator = $null,

    [Parameter()]
    [scriptblock]$CertStoreOperator = $null,

    [Parameter()]
    [scriptblock]$RegistryOperator = $null,

    [Parameter()]
    [scriptblock]$ProbeRunner = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Numerics -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue

$script:EdgePolicyRegPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$script:EdgePolicySubKey = 'SOFTWARE\Policies\Microsoft\Edge'
$script:AzureDnsIp = '168.63.129.16'
$script:ImdsIp = '169.254.169.254'
$script:MockHostName = 'mock.internal.example.com'

function Test-IsWindowsPlatform {
    return ($PSVersionTable.PSEdition -eq 'Desktop') -or ($env:OS -eq 'Windows_NT')
}

function Test-IsElevatedWindows {
    if (-not (Test-IsWindowsPlatform)) { return $true }
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($id)
    return $id.IsSystem -or $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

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

function Set-DirectoryAclCompat {
    param(
        [Parameter(Mandatory)][string]$DirectoryPath,
        [Parameter(Mandatory)][System.Security.AccessControl.DirectorySecurity]$Acl
    )
    $di = New-Object System.IO.DirectoryInfo($DirectoryPath)
    $extType = [System.Type]::GetType('System.IO.FileSystemAclExtensions, System.IO.FileSystem.AccessControl')
    if ($null -ne $extType) {
        [System.IO.FileSystemAclExtensions]::SetAccessControl($di, $Acl)
    } else {
        $di.SetAccessControl($Acl)
    }
}

function Set-AdminSystemOnlyAcl {
    param([Parameter(Mandatory)][string]$DirectoryPath)
    if (-not (Test-IsWindowsPlatform)) { return }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', $inherit, $prop, 'Allow')))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', $inherit, $prop, 'Allow')))
    if (-not (Test-IsElevatedWindows)) {
        $currentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($currentUserSid, 'FullControl', $inherit, $prop, 'Allow')))
    }
    Set-DirectoryAclCompat -DirectoryPath $DirectoryPath -Acl $acl
}

function Read-SafeUtf8Text {
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$Label = 'File'
    )
    $safePath = Assert-SafeDirectoryChain -Path $Path -Label $Label
    $item = Get-Item -LiteralPath $safePath -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing reparse point for ${Label}: $safePath"
    }
    if (($item.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
        throw "Expected file but found directory for ${Label}: $safePath"
    }
    return [System.IO.File]::ReadAllText($safePath, [System.Text.Encoding]::UTF8)
}

function Read-DerTlv {
    param(
        [Parameter(Mandatory)][byte[]]$Buffer,
        [Parameter(Mandatory)][int]$Offset
    )
    if ($Offset -ge $Buffer.Length) {
        throw 'Unexpected end of DER buffer.'
    }
    $tag = $Buffer[$Offset]
    $pos = $Offset + 1
    if ($pos -ge $Buffer.Length) {
        throw 'Truncated DER length.'
    }
    $lenByte = $Buffer[$pos]
    $pos++
    $len = 0
    if (($lenByte -band 0x80) -eq 0) {
        $len = [int]$lenByte
    } else {
        $numOctets = $lenByte -band 0x7F
        if ($numOctets -eq 0 -or $numOctets -gt 4 -or ($pos + $numOctets) -gt $Buffer.Length) {
            throw 'Invalid DER length encoding.'
        }
        for ($i = 0; $i -lt $numOctets; $i++) {
            $len = ($len -shl 8) -bor [int]$Buffer[$pos + $i]
        }
        $pos += $numOctets
    }
    if ($len -lt 0 -or ($pos + $len) -gt $Buffer.Length) {
        throw 'DER TLV extends beyond buffer.'
    }
    return [pscustomobject]@{
        Tag         = $tag
        ValueOffset = $pos
        ValueLength = $len
        TotalLength = ($pos - $Offset) + $len
        EndOffset   = $pos + $len
    }
}

function Assert-Phase2bRootCaValid {
    param(
        [Parameter(Mandatory)][string]$CertPath,
        [Parameter(Mandatory)][string]$ExpectedBatchId
    )
    $safeCertPath = Assert-SafeDirectoryChain -Path $CertPath -Label 'CaCertPath'
    if (-not (Test-Path -LiteralPath $safeCertPath -PathType Leaf)) {
        throw "CA certificate file not found: $safeCertPath"
    }
    $rawBytes = [System.IO.File]::ReadAllBytes($safeCertPath)
    if ($rawBytes.Length -eq 0) {
        throw "CA certificate file is empty: $safeCertPath"
    }

    $derBytes = $null
    $asText = [System.Text.Encoding]::ASCII.GetString($rawBytes)
    if ($asText -match '-----BEGIN ') {
        $beginMatches = [regex]::Matches($asText, '-----BEGIN CERTIFICATE-----')
        $endMatches = [regex]::Matches($asText, '-----END CERTIFICATE-----')
        if ($beginMatches.Count -ne 1 -or $endMatches.Count -ne 1) {
            throw "CA certificate PEM must contain exactly one CERTIFICATE block (found $($beginMatches.Count))."
        }
        if ($asText -match '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----') {
            throw 'CA certificate file must not contain a private key.'
        }
        $pemMatch = [regex]::Match($asText, '(?s)-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n]+?)\s*-----END CERTIFICATE-----')
        if (-not $pemMatch.Success) {
            throw 'Malformed PEM certificate block.'
        }
        $b64 = ($pemMatch.Groups[1].Value -replace '\s+', '')
        $derBytes = [System.Convert]::FromBase64String($b64)
    } else {
        $derBytes = $rawBytes
    }

    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,$derBytes)
    if ($cert.RawData.Length -ne $derBytes.Length) {
        $cert.Dispose()
        throw 'CA certificate file contains trailing bytes or multiple DER certificates.'
    }
    if ($cert.HasPrivateKey) {
        $cert.Dispose()
        throw 'Ephemeral Root CA certificate must have HasPrivateKey == false.'
    }

    $expectedCn = "CN=AvdBenchmark-Batch-$ExpectedBatchId-CA"
    if ($cert.Subject -cne $expectedCn) {
        $subj = $cert.Subject
        $cert.Dispose()
        throw "CA Subject '$subj' does not match required '$expectedCn'."
    }
    if ($cert.Issuer -cne $cert.Subject) {
        $iss = $cert.Issuer
        $cert.Dispose()
        throw "CA certificate must be self-issued (Subject == Issuer, got Issuer '$iss')."
    }
    $subjRaw = $cert.SubjectName.RawData
    $issRaw = $cert.IssuerName.RawData
    if ($subjRaw.Length -ne $issRaw.Length) {
        $cert.Dispose()
        throw 'CA SubjectName and IssuerName DER bytes differ.'
    }
    for ($i = 0; $i -lt $subjRaw.Length; $i++) {
        if ($subjRaw[$i] -ne $issRaw[$i]) {
            $cert.Dispose()
            throw 'CA SubjectName and IssuerName DER bytes differ.'
        }
    }

    $nowUtc = [DateTimeOffset]::UtcNow
    $notBeforeUtc = [DateTimeOffset]$cert.NotBefore.ToUniversalTime()
    $notAfterUtc = [DateTimeOffset]$cert.NotAfter.ToUniversalTime()
    if ($notBeforeUtc -gt $nowUtc) {
        $cert.Dispose()
        throw "CA certificate is not yet valid (NotBefore=$notBeforeUtc)."
    }
    if ($notAfterUtc -le $nowUtc) {
        $cert.Dispose()
        throw "CA certificate is expired (NotAfter=$notAfterUtc)."
    }
    $lifetime = $notAfterUtc - $notBeforeUtc
    if ($lifetime -le [TimeSpan]::Zero -or $lifetime -gt [TimeSpan]::FromHours(24)) {
        $cert.Dispose()
        throw "CA certificate validity exceeds 24 hours (duration=$($lifetime.TotalHours)h)."
    }

    $bcExt = $null
    $ncExt = $null
    foreach ($ext in $cert.Extensions) {
        if ($ext.Oid.Value -eq '2.5.29.19') { $bcExt = $ext }
        elseif ($ext.Oid.Value -eq '2.5.29.30') { $ncExt = $ext }
    }
    if ($null -eq $bcExt) {
        $cert.Dispose()
        throw 'CA certificate missing BasicConstraints (2.5.29.19) extension.'
    }
    $bcTyped = [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$bcExt
    if (-not $bcTyped.CertificateAuthority -or -not $bcTyped.HasPathLengthConstraint -or $bcTyped.PathLengthConstraint -ne 0) {
        $cert.Dispose()
        throw 'CA BasicConstraints must enforce CA:TRUE with pathlen:0.'
    }

    if ($null -eq $ncExt) {
        $cert.Dispose()
        throw 'CA certificate missing NameConstraints (2.5.29.30) extension.'
    }
    if (-not $ncExt.Critical) {
        $cert.Dispose()
        throw 'CA NameConstraints (2.5.29.30) extension must be marked Critical.'
    }

    $ncRaw = $ncExt.RawData
    $outer = Read-DerTlv -Buffer $ncRaw -Offset 0
    if ($outer.Tag -ne 0x30 -or $outer.EndOffset -ne $ncRaw.Length) {
        $cert.Dispose()
        throw 'Malformed NameConstraints DER SEQUENCE.'
    }

    $permittedDns = [System.Collections.Generic.List[string]]::new()
    $hasPermitted = $false
    $pos = $outer.ValueOffset
    while ($pos -lt $outer.EndOffset) {
        $field = Read-DerTlv -Buffer $ncRaw -Offset $pos
        if ($field.Tag -eq 0xA0) {
            if ($hasPermitted) {
                $cert.Dispose()
                throw 'Duplicate permittedSubtrees in NameConstraints.'
            }
            $hasPermitted = $true
            $subPos = $field.ValueOffset
            while ($subPos -lt $field.EndOffset) {
                $subtree = Read-DerTlv -Buffer $ncRaw -Offset $subPos
                if ($subtree.Tag -ne 0x30) {
                    $cert.Dispose()
                    throw 'Malformed GeneralSubtree in NameConstraints.'
                }
                $innerPos = $subtree.ValueOffset
                if ($innerPos -ge $subtree.EndOffset) {
                    $cert.Dispose()
                    throw 'Empty GeneralSubtree in NameConstraints.'
                }
                $baseTlv = Read-DerTlv -Buffer $ncRaw -Offset $innerPos
                if ($baseTlv.Tag -ne 0x82) {
                    $cert.Dispose()
                    throw "NameConstraints must permit DNS names only (found GeneralName tag 0x$($baseTlv.Tag.ToString('X2')))."
                }
                $dnsStr = [System.Text.Encoding]::ASCII.GetString($ncRaw, $baseTlv.ValueOffset, $baseTlv.ValueLength)
                $permittedDns.Add($dnsStr)
                $innerPos = $baseTlv.EndOffset
                while ($innerPos -lt $subtree.EndOffset) {
                    $extra = Read-DerTlv -Buffer $ncRaw -Offset $innerPos
                    if ($extra.Tag -eq 0x80) {
                        if ($extra.ValueLength -ne 1 -or $ncRaw[$extra.ValueOffset] -ne 0) {
                            $cert.Dispose()
                            throw 'NameConstraints GeneralSubtree minimum distance must be 0.'
                        }
                    } else {
                        $cert.Dispose()
                        throw "Unexpected field in NameConstraints GeneralSubtree (tag 0x$($extra.Tag.ToString('X2')))."
                    }
                    $innerPos = $extra.EndOffset
                }
                $subPos = $subtree.EndOffset
            }
        } elseif ($field.Tag -eq 0xA1) {
            $cert.Dispose()
            throw 'NameConstraints excludedSubtrees must be empty/omitted.'
        } else {
            $cert.Dispose()
            throw "Unexpected NameConstraints field tag 0x$($field.Tag.ToString('X2'))."
        }
        $pos = $field.EndOffset
    }

    if (-not $hasPermitted -or $permittedDns.Count -ne 2) {
        $cert.Dispose()
        throw "NameConstraints must permit exactly 2 DNS subtrees (got $($permittedDns.Count))."
    }
    $sortedDns = @($permittedDns.ToArray() | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object)
    if ($sortedDns[0] -cne '.internal.example.com' -or $sortedDns[1] -cne 'internal.example.com') {
        $cert.Dispose()
        throw "NameConstraints permitted DNS subtrees must be strictly {'internal.example.com', '.internal.example.com'} (got '$($sortedDns -join ',')')."
    }

    return $cert
}

function Convert-Ipv4ToUint64 {
    param([Parameter(Mandatory)][string]$IpString)
    $ipObj = $null
    if (-not [System.Net.IPAddress]::TryParse($IpString, [ref]$ipObj) -or $ipObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw "Invalid IPv4 address: $IpString"
    }
    $b = $ipObj.GetAddressBytes()
    return ([uint64]$b[0] -shl 24) -bor ([uint64]$b[1] -shl 16) -bor ([uint64]$b[2] -shl 8) -bor [uint64]$b[3]
}

function Convert-Uint64ToIpv4 {
    param([Parameter(Mandatory)][uint64]$Value)
    $bytes = [byte[]]@(
        [byte](($Value -shr 24) -band 0xFF),
        [byte](($Value -shr 16) -band 0xFF),
        [byte](($Value -shr 8) -band 0xFF),
        [byte]($Value -band 0xFF)
    )
    return ([System.Net.IPAddress]::new($bytes)).ToString()
}

function Get-ComplementaryIpv4Cidrs {
    param([Parameter(Mandatory)][string[]]$ExcludedCidrs)

    $intervals = [System.Collections.Generic.List[object]]::new()
    foreach ($cidr in $ExcludedCidrs) {
        $parts = $cidr.Split('/')
        if ($parts.Length -ne 2) { throw "Invalid IPv4 CIDR: $cidr" }
        $prefix = [int]$parts[1]
        if ($prefix -lt 0 -or $prefix -gt 32) { throw "Invalid IPv4 prefix length in $cidr" }
        $ipVal = Convert-Ipv4ToUint64 -IpString $parts[0]
        $hostBits = 32 - $prefix
        [uint64]$blockSize = [uint64]1 -shl $hostBits
        [uint64]$mask = if ($prefix -eq 0) { [uint64]0 } else { ([uint64]4294967295 -bxor ($blockSize - [uint64]1)) }
        [uint64]$start = $ipVal -band $mask
        [uint64]$end = $start + $blockSize - 1
        $intervals.Add([pscustomobject]@{ Start = $start; End = $end })
    }

    $sorted = @($intervals | Sort-Object -Property Start, End)
    $merged = [System.Collections.Generic.List[object]]::new()
    foreach ($iv in $sorted) {
        if ($merged.Count -eq 0) {
            $merged.Add([pscustomobject]@{ Start = [uint64]$iv.Start; End = [uint64]$iv.End })
        } else {
            $last = $merged[$merged.Count - 1]
            if ($iv.Start -le ($last.End + [uint64]1)) {
                if ($iv.End -gt $last.End) {
                    $last.End = [uint64]$iv.End
                }
            } else {
                $merged.Add([pscustomobject]@{ Start = [uint64]$iv.Start; End = [uint64]$iv.End })
            }
        }
    }

    $gaps = [System.Collections.Generic.List[object]]::new()
    [uint64]$cursor = 0
    [uint64]$maxIp = 4294967295
    foreach ($m in $merged) {
        if ($cursor -lt $m.Start) {
            $gaps.Add([pscustomobject]@{ Start = $cursor; End = ($m.Start - [uint64]1) })
        }
        if ($m.End -eq $maxIp) {
            $cursor = $maxIp + [uint64]1
            break
        }
        if (($m.End + [uint64]1) -gt $cursor) {
            $cursor = $m.End + [uint64]1
        }
    }
    if ($cursor -le $maxIp) {
        $gaps.Add([pscustomobject]@{ Start = $cursor; End = $maxIp })
    }

    $cidrs = [System.Collections.Generic.List[string]]::new()
    foreach ($g in $gaps) {
        [uint64]$s = $g.Start
        [uint64]$e = $g.End
        while ($s -le $e) {
            [int]$prefix = 32
            [uint64]$size = 1
            while ($prefix -gt 0) {
                [uint64]$nextSize = $size -shl 1
                if (($s % $nextSize) -ne 0) { break }
                if (($s + $nextSize - [uint64]1) -gt $e) { break }
                $size = $nextSize
                $prefix--
            }
            $ipStr = Convert-Uint64ToIpv4 -Value $s
            $cidrs.Add("$ipStr/$prefix")
            $s += $size
        }
    }
    return @($cidrs.ToArray())
}

function Convert-Ipv6ToBigInt {
    param([Parameter(Mandatory)][string]$IpString)
    $ipObj = $null
    if (-not [System.Net.IPAddress]::TryParse($IpString, [ref]$ipObj) -or $ipObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        throw "Invalid IPv6 address: $IpString"
    }
    $be = $ipObj.GetAddressBytes()
    $le = New-Object byte[] 17
    for ($i = 0; $i -lt 16; $i++) {
        $le[$i] = $be[15 - $i]
    }
    $le[16] = 0
    return [System.Numerics.BigInteger]::new($le)
}

function Convert-BigIntToIpv6 {
    param([Parameter(Mandatory)][System.Numerics.BigInteger]$Value)
    $le = $Value.ToByteArray()
    $be = New-Object byte[] 16
    $copyLen = [Math]::Min($le.Length, 16)
    for ($i = 0; $i -lt $copyLen; $i++) {
        $be[15 - $i] = $le[$i]
    }
    return ([System.Net.IPAddress]::new($be)).ToString()
}

function Get-ComplementaryIpv6Cidrs {
    param([Parameter(Mandatory)][string[]]$ExcludedCidrs)

    $one = [System.Numerics.BigInteger]::One
    $zero = [System.Numerics.BigInteger]::Zero
    $maxIpv6 = ($one -shl 128) - $one

    $intervals = [System.Collections.Generic.List[object]]::new()
    foreach ($cidr in $ExcludedCidrs) {
        $parts = $cidr.Split('/')
        if ($parts.Length -ne 2) { throw "Invalid IPv6 CIDR: $cidr" }
        $prefix = [int]$parts[1]
        if ($prefix -lt 0 -or $prefix -gt 128) { throw "Invalid IPv6 prefix length in $cidr" }
        $ipVal = Convert-Ipv6ToBigInt -IpString $parts[0]
        $hostBits = 128 - $prefix
        $blockSize = $one -shl $hostBits
        $start = ($ipVal / $blockSize) * $blockSize
        $end = $start + $blockSize - $one
        $intervals.Add([pscustomobject]@{ Start = $start; End = $end })
    }

    $sorted = @($intervals | Sort-Object -Property Start, End)
    $merged = [System.Collections.Generic.List[object]]::new()
    foreach ($iv in $sorted) {
        if ($merged.Count -eq 0) {
            $merged.Add([pscustomobject]@{ Start = $iv.Start; End = $iv.End })
        } else {
            $last = $merged[$merged.Count - 1]
            if ($iv.Start -le ($last.End + $one)) {
                if ($iv.End -gt $last.End) {
                    $last.End = $iv.End
                }
            } else {
                $merged.Add([pscustomobject]@{ Start = $iv.Start; End = $iv.End })
            }
        }
    }

    $gaps = [System.Collections.Generic.List[object]]::new()
    $cursor = $zero
    foreach ($m in $merged) {
        if ($cursor -lt $m.Start) {
            $gaps.Add([pscustomobject]@{ Start = $cursor; End = ($m.Start - $one) })
        }
        if ($m.End -eq $maxIpv6) {
            $cursor = $maxIpv6 + $one
            break
        }
        if (($m.End + $one) -gt $cursor) {
            $cursor = $m.End + $one
        }
    }
    if ($cursor -le $maxIpv6) {
        $gaps.Add([pscustomobject]@{ Start = $cursor; End = $maxIpv6 })
    }

    $cidrs = [System.Collections.Generic.List[string]]::new()
    foreach ($g in $gaps) {
        $s = $g.Start
        $e = $g.End
        while ($s -le $e) {
            [int]$prefix = 128
            $size = $one
            while ($prefix -gt 0) {
                $nextSize = $size -shl 1
                if (($s % $nextSize) -ne $zero) { break }
                if (($s + $nextSize - $one) -gt $e) { break }
                $size = $nextSize
                $prefix--
            }
            $ipStr = Convert-BigIntToIpv6 -Value $s
            $cidrs.Add("$ipStr/$prefix")
            $s += $size
        }
    }
    return @($cidrs.ToArray())
}

function Resolve-EdgeProgramTargets {
    param(
        [Parameter(Mandatory)][string]$SafeInstallRoot,
        [string[]]$ExplicitEdgePaths = @()
    )

    $targets = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($twinBin in @('ghosts.exe', 'msedgedriver.exe')) {
        $p = Join-Path (Join-Path $SafeInstallRoot 'twin') $twinBin
        $safeP = Assert-SafeDirectoryChain -Path $p -Label "TwinBinary($twinBin)"
        if ($seen.Add($safeP)) { $targets.Add($safeP) }
    }

    if ($null -ne $ExplicitEdgePaths -and $ExplicitEdgePaths.Count -gt 0) {
        foreach ($ep in $ExplicitEdgePaths) {
            if ([string]::IsNullOrWhiteSpace($ep)) { continue }
            $safeEp = Assert-SafeDirectoryChain -Path $ep -Label 'EdgeProgramPath'
            if ($seen.Add($safeEp)) { $targets.Add($safeEp) }
        }
        return @($targets.ToArray())
    }

    $searchRoots = [System.Collections.Generic.List[string]]::new()
    foreach ($base in @([Environment]::GetFolderPath('ProgramFilesX86'), [Environment]::GetFolderPath('ProgramFiles'))) {
        if ([string]::IsNullOrWhiteSpace($base)) { continue }
        foreach ($rel in @('Microsoft\Edge\Application', 'Microsoft\EdgeCore', 'Microsoft\EdgeWebView\Application', 'Microsoft\EdgeUpdate')) {
            $cand = Join-Path $base $rel
            if (Test-Path -LiteralPath $cand -PathType Container) {
                $searchRoots.Add($cand)
            }
        }
    }

    $edgeExes = @('msedge.exe', 'msedgewebview2.exe', 'MicrosoftEdgeUpdate.exe', 'elevation_service.exe', 'identity_helper.exe')
    foreach ($rootDir in $searchRoots) {
        $safeRoot = Assert-SafeDirectoryChain -Path $rootDir -Label 'EdgeSearchRoot'
        $topFiles = @(Get-ChildItem -LiteralPath $safeRoot -File -ErrorAction SilentlyContinue)
        foreach ($f in $topFiles) {
            if ($edgeExes -contains $f.Name) {
                $sf = Assert-SafeDirectoryChain -Path $f.FullName -Label "EdgeExe($($f.Name))"
                if ($seen.Add($sf)) { $targets.Add($sf) }
            }
        }
        $subDirs = @(Get-ChildItem -LiteralPath $safeRoot -Directory -ErrorAction SilentlyContinue)
        foreach ($sd in $subDirs) {
            if (($sd.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            $subFiles = @(Get-ChildItem -LiteralPath $sd.FullName -File -ErrorAction SilentlyContinue)
            foreach ($f in $subFiles) {
                if ($edgeExes -contains $f.Name) {
                    $sf = Assert-SafeDirectoryChain -Path $f.FullName -Label "EdgeExe($($f.Name))"
                    if ($seen.Add($sf)) { $targets.Add($sf) }
                }
            }
        }
    }

    return @($targets.ToArray())
}

function Get-Phase2bFirewallRules {
    param(
        [Parameter(Mandatory)][string]$TargetBatchId,
        [Parameter(Mandatory)][string]$UserSid,
        [Parameter(Mandatory)][string]$SidecarIp,
        [Parameter(Mandatory)][string]$SafeInstallRoot,
        [Parameter(Mandatory)][bool]$Dns53Allowed,
        [string[]]$ExplicitEdgePaths = @()
    )

    $prefix = "AvdBm-UserTwin-$TargetBatchId-"
    $sddl = "O:LSD:(A;;CC;;;$UserSid)"
    $sidecarCidr = "$SidecarIp/32"
    $azureDnsCidr = "$($script:AzureDnsIp)/32"

    $ipv4Excluded = @('127.0.0.0/8', $sidecarCidr, $azureDnsCidr)
    $ipv4Comp = Get-ComplementaryIpv4Cidrs -ExcludedCidrs $ipv4Excluded
    $ipv6Comp = Get-ComplementaryIpv6Cidrs -ExcludedCidrs @('::1/128')

    $rules = [System.Collections.Generic.List[hashtable]]::new()

    $rules.Add(@{
        Name          = "${prefix}SID-Allow-Sidecar-Tcp443"
        DisplayName   = "${prefix}SID-Allow-Sidecar-Tcp443"
        Direction     = 'Outbound'
        Action        = 'Allow'
        Protocol      = 'TCP'
        RemoteAddress = @($sidecarCidr)
        RemotePort    = @('443')
        LocalUser     = $sddl
        Program       = $null
        Profile       = 'Any'
        Group         = "AvdBm-UserTwin-$TargetBatchId"
    })
    $rules.Add(@{
        Name          = "${prefix}SID-Block-Sidecar-OtherTcp"
        DisplayName   = "${prefix}SID-Block-Sidecar-OtherTcp"
        Direction     = 'Outbound'
        Action        = 'Block'
        Protocol      = 'TCP'
        RemoteAddress = @($sidecarCidr)
        RemotePort    = @('1-442', '444-65535')
        LocalUser     = $sddl
        Program       = $null
        Profile       = 'Any'
        Group         = "AvdBm-UserTwin-$TargetBatchId"
    })
    $rules.Add(@{
        Name          = "${prefix}SID-Block-Sidecar-AllUdp"
        DisplayName   = "${prefix}SID-Block-Sidecar-AllUdp"
        Direction     = 'Outbound'
        Action        = 'Block'
        Protocol      = 'UDP'
        RemoteAddress = @($sidecarCidr)
        RemotePort    = @('1-65535')
        LocalUser     = $sddl
        Program       = $null
        Profile       = 'Any'
        Group         = "AvdBm-UserTwin-$TargetBatchId"
    })

    if ($Dns53Allowed) {
        $rules.Add(@{
            Name          = "${prefix}SID-Allow-AzureDns-Tcp53"
            DisplayName   = "${prefix}SID-Allow-AzureDns-Tcp53"
            Direction     = 'Outbound'
            Action        = 'Allow'
            Protocol      = 'TCP'
            RemoteAddress = @($azureDnsCidr)
            RemotePort    = @('53')
            LocalUser     = $sddl
            Program       = $null
            Profile       = 'Any'
            Group         = "AvdBm-UserTwin-$TargetBatchId"
        })
        $rules.Add(@{
            Name          = "${prefix}SID-Allow-AzureDns-Udp53"
            DisplayName   = "${prefix}SID-Allow-AzureDns-Udp53"
            Direction     = 'Outbound'
            Action        = 'Allow'
            Protocol      = 'UDP'
            RemoteAddress = @($azureDnsCidr)
            RemotePort    = @('53')
            LocalUser     = $sddl
            Program       = $null
            Profile       = 'Any'
            Group         = "AvdBm-UserTwin-$TargetBatchId"
        })
        $rules.Add(@{
            Name          = "${prefix}SID-Block-Wireserver-OtherTcp"
            DisplayName   = "${prefix}SID-Block-Wireserver-OtherTcp"
            Direction     = 'Outbound'
            Action        = 'Block'
            Protocol      = 'TCP'
            RemoteAddress = @($azureDnsCidr)
            RemotePort    = @('1-52', '54-65535')
            LocalUser     = $sddl
            Program       = $null
            Profile       = 'Any'
            Group         = "AvdBm-UserTwin-$TargetBatchId"
        })
        $rules.Add(@{
            Name          = "${prefix}SID-Block-Wireserver-OtherUdp"
            DisplayName   = "${prefix}SID-Block-Wireserver-OtherUdp"
            Direction     = 'Outbound'
            Action        = 'Block'
            Protocol      = 'UDP'
            RemoteAddress = @($azureDnsCidr)
            RemotePort    = @('1-52', '54-65535')
            LocalUser     = $sddl
            Program       = $null
            Profile       = 'Any'
            Group         = "AvdBm-UserTwin-$TargetBatchId"
        })
    } else {
        $rules.Add(@{
            Name          = "${prefix}SID-Block-Wireserver-AllTcp"
            DisplayName   = "${prefix}SID-Block-Wireserver-AllTcp"
            Direction     = 'Outbound'
            Action        = 'Block'
            Protocol      = 'TCP'
            RemoteAddress = @($azureDnsCidr)
            RemotePort    = @('1-65535')
            LocalUser     = $sddl
            Program       = $null
            Profile       = 'Any'
            Group         = "AvdBm-UserTwin-$TargetBatchId"
        })
        $rules.Add(@{
            Name          = "${prefix}SID-Block-Wireserver-AllUdp"
            DisplayName   = "${prefix}SID-Block-Wireserver-AllUdp"
            Direction     = 'Outbound'
            Action        = 'Block'
            Protocol      = 'UDP'
            RemoteAddress = @($azureDnsCidr)
            RemotePort    = @('1-65535')
            LocalUser     = $sddl
            Program       = $null
            Profile       = 'Any'
            Group         = "AvdBm-UserTwin-$TargetBatchId"
        })
    }

    $rules.Add(@{
        Name          = "${prefix}SID-Block-CompIpv4-Any"
        DisplayName   = "${prefix}SID-Block-CompIpv4-Any"
        Direction     = 'Outbound'
        Action        = 'Block'
        Protocol      = 'Any'
        RemoteAddress = $ipv4Comp
        RemotePort    = $null
        LocalUser     = $sddl
        Program       = $null
        Profile       = 'Any'
        Group         = "AvdBm-UserTwin-$TargetBatchId"
    })
    $rules.Add(@{
        Name          = "${prefix}SID-Block-CompIpv6-Any"
        DisplayName   = "${prefix}SID-Block-CompIpv6-Any"
        Direction     = 'Outbound'
        Action        = 'Block'
        Protocol      = 'Any'
        RemoteAddress = $ipv6Comp
        RemotePort    = $null
        LocalUser     = $sddl
        Program       = $null
        Profile       = 'Any'
        Group         = "AvdBm-UserTwin-$TargetBatchId"
    })

    $programTargets = Resolve-EdgeProgramTargets -SafeInstallRoot $SafeInstallRoot -ExplicitEdgePaths $ExplicitEdgePaths
    $idx = 0
    foreach ($progPath in $programTargets) {
        $idx++
        $tag = "Prog-$($idx.ToString('D2'))"
        $rules.Add(@{
            Name          = "${prefix}${tag}-Block-Sidecar-OtherTcp"
            DisplayName   = "${prefix}${tag}-Block-Sidecar-OtherTcp"
            Direction     = 'Outbound'
            Action        = 'Block'
            Protocol      = 'TCP'
            RemoteAddress = @($sidecarCidr)
            RemotePort    = @('1-442', '444-65535')
            LocalUser     = $null
            Program       = $progPath
            Profile       = 'Any'
            Group         = "AvdBm-UserTwin-$TargetBatchId"
        })
        $rules.Add(@{
            Name          = "${prefix}${tag}-Block-Sidecar-AllUdp"
            DisplayName   = "${prefix}${tag}-Block-Sidecar-AllUdp"
            Direction     = 'Outbound'
            Action        = 'Block'
            Protocol      = 'UDP'
            RemoteAddress = @($sidecarCidr)
            RemotePort    = @('1-65535')
            LocalUser     = $null
            Program       = $progPath
            Profile       = 'Any'
            Group         = "AvdBm-UserTwin-$TargetBatchId"
        })
        $rules.Add(@{
            Name          = "${prefix}${tag}-Block-Wireserver-AllTcp"
            DisplayName   = "${prefix}${tag}-Block-Wireserver-AllTcp"
            Direction     = 'Outbound'
            Action        = 'Block'
            Protocol      = 'TCP'
            RemoteAddress = @($azureDnsCidr)
            RemotePort    = @('1-65535')
            LocalUser     = $null
            Program       = $progPath
            Profile       = 'Any'
            Group         = "AvdBm-UserTwin-$TargetBatchId"
        })
        $rules.Add(@{
            Name          = "${prefix}${tag}-Block-Wireserver-AllUdp"
            DisplayName   = "${prefix}${tag}-Block-Wireserver-AllUdp"
            Direction     = 'Outbound'
            Action        = 'Block'
            Protocol      = 'UDP'
            RemoteAddress = @($azureDnsCidr)
            RemotePort    = @('1-65535')
            LocalUser     = $null
            Program       = $progPath
            Profile       = 'Any'
            Group         = "AvdBm-UserTwin-$TargetBatchId"
        })
        $rules.Add(@{
            Name          = "${prefix}${tag}-Block-CompIpv4-Any"
            DisplayName   = "${prefix}${tag}-Block-CompIpv4-Any"
            Direction     = 'Outbound'
            Action        = 'Block'
            Protocol      = 'Any'
            RemoteAddress = $ipv4Comp
            RemotePort    = $null
            LocalUser     = $null
            Program       = $progPath
            Profile       = 'Any'
            Group         = "AvdBm-UserTwin-$TargetBatchId"
        })
        $rules.Add(@{
            Name          = "${prefix}${tag}-Block-CompIpv6-Any"
            DisplayName   = "${prefix}${tag}-Block-CompIpv6-Any"
            Direction     = 'Outbound'
            Action        = 'Block'
            Protocol      = 'Any'
            RemoteAddress = $ipv6Comp
            RemotePort    = $null
            LocalUser     = $null
            Program       = $progPath
            Profile       = 'Any'
            Group         = "AvdBm-UserTwin-$TargetBatchId"
        })
    }

    return [pscustomobject]@{
        RulePrefix      = $prefix
        Sddl            = $sddl
        Ipv4Complements = $ipv4Comp
        Ipv6Complements = $ipv6Comp
        ProgramTargets  = $programTargets
        Rules           = @($rules.ToArray())
    }
}

function Invoke-FirewallOp {
    param(
        [Parameter(Mandatory)][string]$Operation,
        [AllowNull()]$Payload,
        [scriptblock]$Operator = $null
    )
    if ($null -ne $Operator) {
        return (& $Operator $Operation $Payload)
    }
    if (-not (Test-IsWindowsPlatform)) {
        throw 'Native Windows Firewall operations require Windows; supply -FirewallOperator on non-Windows hosts.'
    }
    switch ($Operation) {
        'AddRule' {
            $params = @{
                Name        = $Payload.Name
                DisplayName = $Payload.DisplayName
                Direction   = $Payload.Direction
                Action      = $Payload.Action
                Protocol    = $Payload.Protocol
                Profile     = $Payload.Profile
                Group       = $Payload.Group
                Enabled     = 'True'
            }
            if ($null -ne $Payload.RemoteAddress) { $params['RemoteAddress'] = $Payload.RemoteAddress }
            if ($null -ne $Payload.RemotePort) { $params['RemotePort'] = $Payload.RemotePort }
            if (-not [string]::IsNullOrWhiteSpace($Payload.LocalUser)) { $params['LocalUser'] = $Payload.LocalUser }
            if (-not [string]::IsNullOrWhiteSpace($Payload.Program)) { $params['Program'] = $Payload.Program }
            $null = New-NetFirewallRule @params
            return $true
        }
        'RemoveRulesByPrefix' {
            $existing = @(Get-NetFirewallRule -Name "$($Payload.Prefix)*" -ErrorAction SilentlyContinue)
            if ($existing.Count -gt 0) {
                $existing | Remove-NetFirewallRule
            }
            return $existing.Count
        }
        'GetRulesByPrefix' {
            return @(Get-NetFirewallRule -Name "$($Payload.Prefix)*" -ErrorAction SilentlyContinue)
        }
        'GetProfiles' {
            return @(Get-NetFirewallProfile -Profile Domain, Private, Public)
        }
        default { throw "Unsupported FirewallOperator operation: $Operation" }
    }
}

function Invoke-CertStoreOp {
    param(
        [Parameter(Mandatory)][string]$Operation,
        [AllowNull()]$Payload,
        [scriptblock]$Operator = $null
    )
    if ($null -ne $Operator) {
        return (& $Operator $Operation $Payload)
    }
    if (-not (Test-IsWindowsPlatform)) {
        throw 'Native Certificate Store operations require Windows; supply -CertStoreOperator on non-Windows hosts.'
    }
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store([System.Security.Cryptography.X509Certificates.StoreName]::Root, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    try {
        switch ($Operation) {
            'Add' {
                $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                $store.Add($Payload.Certificate)
                return $true
            }
            'RemoveByThumbprint' {
                $tp = ([string]$Payload.Thumbprint).ToUpperInvariant()
                $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
                $found = @($store.Certificates | Where-Object { $_.Thumbprint.ToUpperInvariant() -eq $tp })
                $store.Close()
                if ($found.Count -gt 0) {
                    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                    foreach ($c in $found) {
                        $store.Remove($c)
                    }
                }
                return $found.Count
            }
            'FindByThumbprint' {
                $tp = ([string]$Payload.Thumbprint).ToUpperInvariant()
                $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
                $found = @($store.Certificates | Where-Object { $_.Thumbprint.ToUpperInvariant() -eq $tp })
                return ($found.Count -gt 0)
            }
            default { throw "Unsupported CertStoreOperator operation: $Operation" }
        }
    } finally {
        $store.Close()
    }
}

function Invoke-RegistryOp {
    param(
        [Parameter(Mandatory)][string]$Operation,
        [AllowNull()]$Payload,
        [scriptblock]$Operator = $null
    )
    if ($null -ne $Operator) {
        return (& $Operator $Operation $Payload)
    }
    if (-not (Test-IsWindowsPlatform)) {
        throw 'Native Registry operations require Windows; supply -RegistryOperator on non-Windows hosts.'
    }
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        switch ($Operation) {
            'ReadAll' {
                $sub = $hklm.OpenSubKey($script:EdgePolicySubKey, $false)
                $keyExists = ($null -ne $sub)
                $vals = @{}
                try {
                    foreach ($name in $Payload.ValueNames) {
                        if ($null -ne $sub -and ($sub.GetValueNames() -contains $name)) {
                            $vals[$name] = @{
                                Existed = $true
                                Kind    = $sub.GetValueKind($name).ToString()
                                Value   = $sub.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                            }
                        } else {
                            $vals[$name] = @{
                                Existed = $false
                                Kind    = 'DWord'
                                Value   = $null
                            }
                        }
                    }
                } finally {
                    if ($null -ne $sub) { $sub.Dispose() }
                }
                return [pscustomobject]@{
                    KeyExists = $keyExists
                    Values    = $vals
                }
            }
            'WritePolicy' {
                $sub = $hklm.CreateSubKey($script:EdgePolicySubKey, $true)
                try {
                    foreach ($k in $Payload.Values.Keys) {
                        $sub.SetValue($k, [int]$Payload.Values[$k], [Microsoft.Win32.RegistryValueKind]::DWord)
                    }
                } finally {
                    $sub.Dispose()
                }
                return $true
            }
            'RestoreBackup' {
                $sub = $hklm.OpenSubKey($script:EdgePolicySubKey, $true)
                if ($null -eq $sub) {
                    if (-not $Payload.KeyExistedBefore) {
                        return $true
                    }
                    $sub = $hklm.CreateSubKey($script:EdgePolicySubKey, $true)
                }
                try {
                    foreach ($entry in $Payload.Values) {
                        $vName = [string]$entry.name
                        if ([bool]$entry.existed) {
                            $kind = [System.Enum]::Parse([Microsoft.Win32.RegistryValueKind], [string]$entry.kind)
                            $val = if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) { [int]$entry.value } else { $entry.value }
                            $sub.SetValue($vName, $val, $kind)
                        } else {
                            if ($sub.GetValueNames() -contains $vName) {
                                $sub.DeleteValue($vName, $false)
                            }
                        }
                    }
                    $remaining = $sub.GetValueNames().Count + $sub.GetSubKeyNames().Count
                } finally {
                    $sub.Dispose()
                }
                if (-not [bool]$Payload.KeyExistedBefore -and $remaining -eq 0) {
                    $hklm.DeleteSubKey($script:EdgePolicySubKey, $false)
                }
                return $true
            }
            default { throw "Unsupported RegistryOperator operation: $Operation" }
        }
    } finally {
        $hklm.Dispose()
    }
}

function Invoke-ConnectivityProbe {
    param(
        [Parameter(Mandatory)][hashtable]$Spec,
        [scriptblock]$Runner = $null
    )
    if ($null -ne $Runner) {
        return (& $Runner $Spec)
    }
    if ($Spec.Kind -eq 'Loopback') {
        $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        try {
            $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
            $client = New-Object System.Net.Sockets.TcpClient
            try {
                $ar = $client.BeginConnect([System.Net.IPAddress]::Loopback, $port, $null, $null)
                $ok = $ar.AsyncWaitHandle.WaitOne(2000)
                if ($ok) { $client.EndConnect($ar) }
                return @{ Reachable = $ok; StatusCode = 0; Detail = "127.0.0.1:$port" }
            } finally {
                $client.Dispose()
            }
        } finally {
            $listener.Stop()
        }
    }
    if ($Spec.Kind -eq 'Https') {
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.AllowAutoRedirect = $false
        $client = New-Object System.Net.Http.HttpClient($handler)
        $client.Timeout = [TimeSpan]::FromSeconds(5)
        try {
            $resp = $client.GetAsync($Spec.Target).GetAwaiter().GetResult()
            try {
                return @{ Reachable = $resp.IsSuccessStatusCode; StatusCode = [int]$resp.StatusCode; Detail = $Spec.Target }
            } finally {
                $resp.Dispose()
            }
        } catch {
            return @{ Reachable = $false; StatusCode = 0; Detail = $_.Exception.Message }
        } finally {
            $client.Dispose()
        }
    }
    $parts = $Spec.Target.Split(':')
    $targetHost = $parts[0]
    $targetPort = [int]$parts[1]
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $tcp.BeginConnect($targetHost, $targetPort, $null, $null)
        $ok = $ar.AsyncWaitHandle.WaitOne(2500)
        if ($ok) {
            try {
                $tcp.EndConnect($ar)
                return @{ Reachable = $true; StatusCode = 0; Detail = $Spec.Target }
            } catch {
                return @{ Reachable = $false; StatusCode = 0; Detail = $_.Exception.Message }
            }
        }
        return @{ Reachable = $false; StatusCode = 0; Detail = 'timeout' }
    } catch {
        return @{ Reachable = $false; StatusCode = 0; Detail = $_.Exception.Message }
    } finally {
        $tcp.Dispose()
    }
}

function Restore-HostsBackup {
    param([Parameter(Mandatory)]$HostsBackup)
    if ($null -eq $HostsBackup -or -not [bool]$HostsBackup.applied) {
        return
    }
    $targetHosts = Assert-SafeDirectoryChain -Path ([string]$HostsBackup.hostsPath) -Label 'HostsPath'
    if ([bool]$HostsBackup.existedBefore) {
        if ($null -ne $HostsBackup.originalContentBase64) {
            $origBytes = [System.Convert]::FromBase64String([string]$HostsBackup.originalContentBase64)
            [System.IO.File]::WriteAllBytes($targetHosts, $origBytes)
        }
    } else {
        if (Test-Path -LiteralPath $targetHosts -PathType Leaf) {
            Remove-Item -LiteralPath $targetHosts -Force
        }
    }
}

function Invoke-Phase2bRemoval {
    param(
        [Parameter(Mandatory)][string]$TargetBatchId,
        [Parameter(Mandatory)][string]$SafeSecretsRoot,
        [scriptblock]$FwOp = $null,
        [scriptblock]$CertOp = $null,
        [scriptblock]$RegOp = $null
    )
    $statePath = Assert-SafeDirectoryChain -Path (Join-Path $SafeSecretsRoot 'phase2b-isolation.json') -Label 'IsolationStatePath'
    $state = $null
    if (Test-Path -LiteralPath $statePath -PathType Leaf) {
        $rawState = Read-SafeUtf8Text -Path $statePath -Label 'IsolationState'
        if ([string]::IsNullOrWhiteSpace($rawState)) {
            throw "Malformed empty phase2b-isolation.json at $statePath"
        }
        $state = $rawState | ConvertFrom-Json
        if ([string]$state.schema -cne 'avdbm-phase2b-isolation/v1') {
            throw "Unsupported phase2b-isolation.json schema '$($state.schema)'."
        }
        if ([string]$state.batchId -cne $TargetBatchId) {
            throw "State file batchId '$($state.batchId)' does not match requested BatchId '$TargetBatchId'."
        }
    }

    $prefix = "AvdBm-UserTwin-$TargetBatchId-"
    $null = Invoke-FirewallOp -Operation 'RemoveRulesByPrefix' -Payload @{ Prefix = $prefix } -Operator $FwOp

    if ($null -ne $state) {
        if ($null -ne $state.edgePolicyBackup) {
            $null = Invoke-RegistryOp -Operation 'RestoreBackup' -Payload $state.edgePolicyBackup -Operator $RegOp
        }
        if ($null -ne $state.hostsBackup) {
            Restore-HostsBackup -HostsBackup $state.hostsBackup
        }
        if (-not [string]::IsNullOrWhiteSpace([string]$state.rootCaThumbprint)) {
            $null = Invoke-CertStoreOp -Operation 'RemoveByThumbprint' -Payload @{ Thumbprint = [string]$state.rootCaThumbprint; StoreName = 'Root'; StoreLocation = 'LocalMachine' } -Operator $CertOp
        }
    }

    $remainingRules = @(Invoke-FirewallOp -Operation 'GetRulesByPrefix' -Payload @{ Prefix = $prefix } -Operator $FwOp)
    if ($remainingRules.Count -gt 0) {
        throw "Failed to remove all firewall rules matching prefix '$prefix' ($($remainingRules.Count) remaining)."
    }
    if ($null -ne $state -and -not [string]::IsNullOrWhiteSpace([string]$state.rootCaThumbprint)) {
        $stillPresent = Invoke-CertStoreOp -Operation 'FindByThumbprint' -Payload @{ Thumbprint = [string]$state.rootCaThumbprint; StoreName = 'Root'; StoreLocation = 'LocalMachine' } -Operator $CertOp
        if ($stillPresent) {
            throw "Failed to remove Root CA thumbprint '$($state.rootCaThumbprint)' from LocalMachine\Root."
        }
    }

    if (Test-Path -LiteralPath $statePath -PathType Leaf) {
        Remove-Item -LiteralPath $statePath -Force
    }
}

$safeInstall = Assert-SafeDirectoryChain -Path $InstallRoot -Label 'InstallRoot'
$safeSecrets = Assert-SafeDirectoryChain -Path $SecretsRoot -Label 'SecretsRoot'
$stateFilePath = Assert-SafeDirectoryChain -Path (Join-Path $safeSecrets 'phase2b-isolation.json') -Label 'IsolationStatePath'
$managedEdgePolicies = [ordered]@{
    HideFirstRunExperience  = 1
    SmartScreenEnabled      = 0
    SmartScreenPuaEnabled   = 0
    BrowserSignin           = 0
    MetricsReportingEnabled = 0
    SyncDisabled            = 1
    ComponentUpdatesEnabled = 0
}
$dnsMode = if ($AllowDnsPort53) { 'Port53ToAzureDns' } else { 'StaticHostsDnsBlocked' }

switch ($Action) {
    'Apply' {
        if ($SessionUserSid -notmatch '^S-1-[0-9-]+$') {
            throw "Valid -SessionUserSid is required for -Action Apply (got '$SessionUserSid')."
        }
        $sidecarIpObj = $null
        if (-not [System.Net.IPAddress]::TryParse($SidecarPrivateIp, [ref]$sidecarIpObj) -or $sidecarIpObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
            throw "Valid IPv4 -SidecarPrivateIp is required for -Action Apply (got '$SidecarPrivateIp')."
        }
        if ($SidecarPrivateIp -eq '0.0.0.0' -or $SidecarPrivateIp -eq '255.255.255.255') {
            throw "Disallowed -SidecarPrivateIp: $SidecarPrivateIp"
        }
        if ([string]::IsNullOrWhiteSpace($CaCertPath)) {
            throw '-CaCertPath is required for -Action Apply.'
        }

        $caCert = Assert-Phase2bRootCaValid -CertPath $CaCertPath -ExpectedBatchId $BatchId
        try {
            $thumbprint = $caCert.Thumbprint.ToUpperInvariant()
            $caSubject = $caCert.Subject

            $fwPlan = Get-Phase2bFirewallRules `
                -TargetBatchId $BatchId `
                -UserSid $SessionUserSid `
                -SidecarIp $SidecarPrivateIp `
                -SafeInstallRoot $safeInstall `
                -Dns53Allowed ([bool]$AllowDnsPort53) `
                -ExplicitEdgePaths $EdgeProgramPaths

            $safeHosts = Assert-SafeDirectoryChain -Path $HostsPath -Label 'HostsPath'
            $hostsExisted = Test-Path -LiteralPath $safeHosts -PathType Leaf
            $origHostsB64 = ''
            if ($hostsExisted) {
                $item = Get-Item -LiteralPath $safeHosts -Force
                if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Refusing reparse point in HostsPath: $safeHosts"
                }
                $origHostsB64 = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($safeHosts))
            }
            $hostsBackup = [ordered]@{
                applied               = (-not [bool]$AllowDnsPort53)
                hostsPath             = $safeHosts
                existedBefore         = $hostsExisted
                originalContentBase64 = $origHostsB64
                marker                = "# AvdBenchmark-Phase2b:$BatchId"
            }

            $priorReg = Invoke-RegistryOp -Operation 'ReadAll' -Payload @{
                Path       = $script:EdgePolicyRegPath
                ValueNames = @($managedEdgePolicies.Keys)
            } -Operator $RegistryOperator
            $regValuesBackup = [System.Collections.Generic.List[hashtable]]::new()
            foreach ($name in $managedEdgePolicies.Keys) {
                $vInfo = $priorReg.Values[$name]
                $regValuesBackup.Add(@{
                    name    = $name
                    existed = [bool]$vInfo.Existed
                    kind    = [string]$vInfo.Kind
                    value   = $vInfo.Value
                })
            }
            $edgePolicyBackup = [ordered]@{
                registryPath     = $script:EdgePolicyRegPath
                keyExistedBefore = [bool]$priorReg.KeyExists
                values           = $regValuesBackup.ToArray()
            }

            if (-not (Test-Path -LiteralPath $safeSecrets -PathType Container)) {
                New-Item -ItemType Directory -Path $safeSecrets -Force | Out-Null
            }
            $safeSecrets = Assert-SafeDirectoryChain -Path $safeSecrets -Label 'SecretsRoot'
            Set-AdminSystemOnlyAcl -DirectoryPath $safeSecrets

            $stateObj = [ordered]@{
                schema           = 'avdbm-phase2b-isolation/v1'
                batchId          = $BatchId
                installRoot      = $safeInstall
                secretsRoot      = $safeSecrets
                sessionUserSid   = $SessionUserSid
                sidecarPrivateIp = $SidecarPrivateIp
                dnsIsolationMode = $dnsMode
                rulePrefix       = $fwPlan.RulePrefix
                ruleNames        = @($fwPlan.Rules | ForEach-Object { $_.Name })
                rootCaThumbprint = $thumbprint
                rootCaSubject    = $caSubject
                hostsBackup      = $hostsBackup
                edgePolicyBackup = $edgePolicyBackup
                appliedAtUtc     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            }

            $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
            [System.IO.File]::WriteAllText($stateFilePath, ($stateObj | ConvertTo-Json -Depth 8), $utf8NoBom)

            try {
                $null = Invoke-CertStoreOp -Operation 'Add' -Payload @{
                    Certificate   = $caCert
                    Thumbprint    = $thumbprint
                    StoreName     = 'Root'
                    StoreLocation = 'LocalMachine'
                } -Operator $CertStoreOperator

                foreach ($rule in $fwPlan.Rules) {
                    $null = Invoke-FirewallOp -Operation 'AddRule' -Payload $rule -Operator $FirewallOperator
                }

                if (-not $AllowDnsPort53) {
                    $hostsParent = Split-Path -Parent $safeHosts
                    if (-not (Test-Path -LiteralPath $hostsParent -PathType Container)) {
                        New-Item -ItemType Directory -Path $hostsParent -Force | Out-Null
                    }
                    $existingLines = if ($hostsExisted) {
                        [System.IO.File]::ReadAllLines($safeHosts, [System.Text.Encoding]::UTF8)
                    } else {
                        @()
                    }
                    $marker = "# AvdBenchmark-Phase2b:$BatchId"
                    $filtered = @($existingLines | Where-Object { $_ -notmatch [regex]::Escape($marker) })
                    $newLines = [System.Collections.Generic.List[string]]::new()
                    foreach ($l in $filtered) { $newLines.Add($l) }
                    $newLines.Add("$SidecarPrivateIp $($script:MockHostName) $marker")
                    [System.IO.File]::WriteAllLines($safeHosts, $newLines.ToArray(), $utf8NoBom)
                }

                $null = Invoke-RegistryOp -Operation 'WritePolicy' -Payload @{
                    Path   = $script:EdgePolicyRegPath
                    Values = $managedEdgePolicies
                } -Operator $RegistryOperator
            } catch {
                $applyErr = $_
                try {
                    Invoke-Phase2bRemoval -TargetBatchId $BatchId -SafeSecretsRoot $safeSecrets -FwOp $FirewallOperator -CertOp $CertStoreOperator -RegOp $RegistryOperator
                } catch {
                    throw "Apply failed ($($applyErr.Exception.Message)) and rollback also failed ($($_.Exception.Message))."
                }
                throw
            }

            [pscustomobject]@{
                Action           = 'Apply'
                BatchId          = $BatchId
                StatePath        = $stateFilePath
                RootCaThumbprint = $thumbprint
                DnsIsolationMode = $dnsMode
                RuleCount        = $fwPlan.Rules.Count
                Ipv4Complements  = $fwPlan.Ipv4Complements
                Ipv6Complements  = $fwPlan.Ipv6Complements
                ProgramTargets   = $fwPlan.ProgramTargets
                HostsUpdated     = (-not [bool]$AllowDnsPort53)
            }
        } finally {
            $caCert.Dispose()
        }
    }

    'Verify' {
        if (-not (Test-Path -LiteralPath $stateFilePath -PathType Leaf)) {
            throw "Isolation state file not found: $stateFilePath"
        }
        $stateRaw = Read-SafeUtf8Text -Path $stateFilePath -Label 'IsolationState'
        $state = $stateRaw | ConvertFrom-Json
        if ([string]$state.schema -cne 'avdbm-phase2b-isolation/v1' -or [string]$state.batchId -cne $BatchId) {
            throw "Isolation state file does not match expected schema or BatchId '$BatchId'."
        }

        $verifySidecarIp = if (-not [string]::IsNullOrWhiteSpace($SidecarPrivateIp)) { $SidecarPrivateIp } else { [string]$state.sidecarPrivateIp }
        if ([string]::IsNullOrWhiteSpace($verifySidecarIp)) {
            throw 'SidecarPrivateIp is required for -Action Verify.'
        }
        $verifyDnsMode = [string]$state.dnsIsolationMode

        $caTrusted = Invoke-CertStoreOp -Operation 'FindByThumbprint' -Payload @{
            Thumbprint    = [string]$state.rootCaThumbprint
            StoreName     = 'Root'
            StoreLocation = 'LocalMachine'
        } -Operator $CertStoreOperator
        if (-not $caTrusted) {
            throw "Ephemeral Root CA thumbprint '$($state.rootCaThumbprint)' is not present in LocalMachine\Root."
        }

        $profiles = @(Invoke-FirewallOp -Operation 'GetProfiles' -Payload $null -Operator $FirewallOperator)
        foreach ($profName in @('Domain', 'Private', 'Public')) {
            $pObj = @($profiles | Where-Object { [string]$_.Name -ieq $profName })
            if ($pObj.Count -eq 0 -or (($pObj[0].Enabled -ne $true) -and ("$($pObj[0].Enabled)" -ine 'True'))) {
                throw "Windows Firewall profile '$profName' must be enabled."
            }
        }

        $activeRules = @(Invoke-FirewallOp -Operation 'GetRulesByPrefix' -Payload @{ Prefix = [string]$state.rulePrefix } -Operator $FirewallOperator)
        $activeNames = @($activeRules | Where-Object {
            ($_.Enabled -eq $true) -or ("$($_.Enabled)" -ieq 'True')
        } | ForEach-Object { [string]$_.Name })
        foreach ($reqName in @($state.ruleNames)) {
            if ($activeNames -notcontains [string]$reqName) {
                throw "Expected active firewall rule missing or disabled: $reqName"
            }
        }

        $probes = @(
            @{ Phase = 'Control';      Kind = 'Tcp';      Target = "$($script:AzureDnsIp):80";                          ExpectedReachable = $true;  RequireStatus = 0 },
            @{ Phase = 'Control';      Kind = 'Tcp';      Target = "${verifySidecarIp}:8443";                            ExpectedReachable = $true;  RequireStatus = 0 },
            @{ Phase = 'Treatment';    Kind = 'Tcp';      Target = "$($script:AzureDnsIp):80";                          ExpectedReachable = $false; RequireStatus = 0 },
            @{ Phase = 'Treatment';    Kind = 'Tcp';      Target = "${verifySidecarIp}:8443";                            ExpectedReachable = $false; RequireStatus = 0 },
            @{ Phase = 'Treatment';    Kind = 'Tcp';      Target = "$($script:ImdsIp):80";                              ExpectedReachable = $false; RequireStatus = 0 },
            @{ Phase = 'Treatment';    Kind = 'Https';    Target = "https://$($script:MockHostName)/healthz";           ExpectedReachable = $true;  RequireStatus = 200 },
            @{ Phase = 'Treatment';    Kind = 'Loopback'; Target = '127.0.0.1:0';                                       ExpectedReachable = $true;  RequireStatus = 0 },
            @{ Phase = 'SecondaryNsg'; Kind = 'Tcp';      Target = 'example.com:443';                                   ExpectedReachable = $false; RequireStatus = 0 }
        )

        $probeResults = [System.Collections.Generic.List[object]]::new()
        foreach ($pr in $probes) {
            $res = Invoke-ConnectivityProbe -Spec $pr -Runner $ProbeRunner
            $actual = [bool]$res.Reachable
            $code = if ($null -ne $res.StatusCode) { [int]$res.StatusCode } else { 0 }
            if ($actual -ne [bool]$pr.ExpectedReachable) {
                throw "Verify probe failed [$($pr.Phase) $($pr.Target)]: expected Reachable=$($pr.ExpectedReachable), got $actual."
            }
            if ($pr.RequireStatus -gt 0 -and $code -ne $pr.RequireStatus) {
                throw "Verify HTTPS probe failed [$($pr.Target)]: expected HTTP $($pr.RequireStatus), got $code."
            }
            $probeResults.Add([pscustomobject]@{
                Phase             = $pr.Phase
                Target            = $pr.Target
                ExpectedReachable = $pr.ExpectedReachable
                ActualReachable   = $actual
                StatusCode        = $code
            })
        }

        $dnsQual = if ($verifyDnsMode -eq 'StaticHostsDnsBlocked') {
            'StaticHostsDnsBlocked: static hosts entry active and session-user port 53 blocked.'
        } else {
            'Port53ToAzureDns: direct TCP/UDP workload egress blocked; port 53 open to 168.63.129.16/32 (not zero DNS-query egress).'
        }

        [pscustomobject]@{
            Action           = 'Verify'
            BatchId          = $BatchId
            Verified         = $true
            ReadOnly         = $true
            DnsIsolationMode = $verifyDnsMode
            DnsQualification = $dnsQual
            ActiveRuleCount  = $activeRules.Count
            ProbeResults     = $probeResults.ToArray()
        }
    }

    'Remove' {
        Invoke-Phase2bRemoval -TargetBatchId $BatchId -SafeSecretsRoot $safeSecrets -FwOp $FirewallOperator -CertOp $CertStoreOperator -RegOp $RegistryOperator
        [pscustomobject]@{
            Action  = 'Remove'
            BatchId = $BatchId
            Removed = $true
        }
    }
}
