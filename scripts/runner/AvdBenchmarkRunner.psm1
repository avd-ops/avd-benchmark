#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

#region Internal Constants & Helpers

$script:MaxJsonBytesDefault = 524288
$script:MaxJsonDepthDefault = 12
$script:RegexTimeout = [timespan]::FromMilliseconds(100)

$script:ReservedJsonKeys = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@('__proto__', 'constructor', 'prototype', 'psobject', 'psbase', 'psadapted', 'psextended', 'pstypenames'),
    [System.StringComparer]::OrdinalIgnoreCase
)

$script:ReservedWindowsNames = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@(
        'CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$',
        'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
        'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9'
    ),
    [System.StringComparer]::OrdinalIgnoreCase
)

$script:SupportedSchemaKeywords = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@(
        'type', 'const', 'enum', 'required', 'properties', 'propertyNames',
        'items', 'uniqueItems', 'minItems', 'maxItems', 'maxProperties',
        'minLength', 'maxLength', 'minimum', 'exclusiveMinimum', 'maximum',
        'pattern', 'format', 'additionalProperties', 'not', '$defs', '$ref',
        'allOf', 'if', 'then', 'else',
        '$schema', '$id', 'title', 'description', 'default', '$comment'
    ),
    [System.StringComparer]::Ordinal
)

$script:DefaultAzureDnsSuffixes = @(
    'windows.net',
    'azure.net',
    'usgovcloudapi.net',
    'microsoft.scloud',
    'eaglex.ic.gov',
    'azurewebsites.net',
    'azurewebsites.us',
    'database.windows.net',
    'servicebus.windows.net',
    'wvd.microsoft.com',
    'wvd.azure.us',
    'azurecr.io',
    'cloudapp.azure.com',
    'cloudapp.usgovcloudapi.net',
    'opinsights.azure.com',
    'opinsights.azure.us',
    'opinsights.azure.microsoft.scloud',
    'opinsights.azure.eaglex.ic.gov',
    'monitor.azure.com',
    'monitor.azure.us',
    'monitor.azure.microsoft.scloud',
    'monitor.azure.eaglex.ic.gov',
    'blob.core.windows.net',
    'blob.core.usgovcloudapi.net',
    'blob.core.microsoft.scloud',
    'blob.core.eaglex.ic.gov',
    'file.core.windows.net',
    'file.core.usgovcloudapi.net',
    'file.core.microsoft.scloud',
    'file.core.eaglex.ic.gov',
    'vault.azure.net',
    'vault.usgovcloudapi.net',
    'vault.microsoft.scloud',
    'vault.eaglex.ic.gov'
)

$script:AllowedTextExtensions = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@('.json', '.jsonl', '.txt', '.log', '.md', '.csv', '.kql'),
    [System.StringComparer]::OrdinalIgnoreCase
)

function Get-RunnerRepoRootInternal {
    param([string]$RepoRoot)
    if (-not [string]::IsNullOrWhiteSpace($RepoRoot)) {
        return [System.IO.Path]::GetFullPath($RepoRoot)
    }
    return [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
}

function Remove-RunnerControlAndAnsiInternal {
    param([AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $noAnsi = [regex]::Replace($Text, '\x1b\[[0-9;?]*[A-Za-z]|\x1b.', '', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, $script:RegexTimeout)
    $noCtrl = [regex]::Replace($noAnsi, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]', '', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, $script:RegexTimeout)
    return [regex]::Replace($noCtrl, '[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]|\uDB40[\uDC00-\uDC7F]', '', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, $script:RegexTimeout)
}

function Assert-RunnerSafeLocalPathInternal {
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Path,
        [string]$Purpose = 'Path'
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "$Purpose path cannot be empty."
    }

    foreach ($ch in $Path.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 0x20 -or ($code -ge 0x7F -and $code -le 0x9F)) {
            throw "$Purpose path contains disallowed control characters."
        }
    }

    if ($Path.StartsWith('\\') -or $Path.StartsWith('//')) {
        throw "$Purpose rejects UNC and Windows device paths: '$Path'."
    }
    if ($Path -match '\A\\\?\?\\' -or $Path -match '\A/dev(?:/|\z)' -or $Path -match '\A/proc(?:/|\z)') {
        throw "$Purpose rejects device or pseudo-filesystem paths: '$Path'."
    }

    $checkColonTarget = $Path
    if ($checkColonTarget -match '\A[A-Za-z]:(.*)$') {
        $checkColonTarget = $Matches[1]
    }
    if ($checkColonTarget.Contains(':')) {
        throw "$Purpose rejects NTFS alternate data streams or embedded colons: '$Path'."
    }

    $segments = $Path -split '[\\/]+'
    for ($i = 0; $i -lt $segments.Length; $i++) {
        $seg = $segments[$i]
        if ([string]::IsNullOrEmpty($seg)) { continue }
        if ($i -eq 0 -and $seg -match '\A[A-Za-z]:\z') { continue }
        if ($seg -eq '.' -or $seg -eq '..') { continue }
        if ($seg -match '[ .]\z') {
            throw "$Purpose rejects path segment with trailing dot or space: '$seg'."
        }
        $baseName = ($seg -split '\.')[0]
        if ($script:ReservedWindowsNames.Contains($baseName)) {
            throw "$Purpose rejects reserved Windows device name '$baseName' in path '$Path'."
        }
    }

    try {
        return [System.IO.Path]::GetFullPath($Path)
    }
    catch {
        throw "$Purpose is not a valid local filesystem path: '$Path'."
    }
}

function Assert-RunnerNoReparsePointInSubtreeInternal {
    param(
        [string]$BasePath,
        [Parameter(Mandatory)]
        [string]$TargetPath
    )

    $targetFull = [System.IO.Path]::GetFullPath($TargetPath)
    if (-not [string]::IsNullOrWhiteSpace($BasePath)) {
        $baseFull = [System.IO.Path]::GetFullPath($BasePath).TrimEnd('\', '/')
        $cur = $baseFull
        if (Test-Path -LiteralPath $cur) {
            $item = Get-Item -LiteralPath $cur -Force
            if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                throw "Refusing symlink/reparse point directory: $cur"
            }
        }
        if ($targetFull.Length -gt $baseFull.Length -and $targetFull.StartsWith($baseFull, [System.StringComparison]::OrdinalIgnoreCase)) {
            $rel = $targetFull.Substring($baseFull.Length).TrimStart('\', '/')
            foreach ($part in ($rel -split '[\\/]+')) {
                if ([string]::IsNullOrEmpty($part)) { continue }
                $cur = Join-Path $cur $part
                if (Test-Path -LiteralPath $cur) {
                    $it = Get-Item -LiteralPath $cur -Force
                    if ($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                        throw "Refusing symlink/reparse point in path: $cur"
                    }
                }
            }
            return
        }
    }

    $root = [System.IO.Path]::GetPathRoot($targetFull)
    $relFromRoot = if (-not [string]::IsNullOrEmpty($root) -and $targetFull.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        $targetFull.Substring($root.Length)
    }
    else {
        $targetFull
    }
    $curPath = $root
    foreach ($seg in ($relFromRoot -split '[\\/]+')) {
        if ([string]::IsNullOrEmpty($seg)) { continue }
        $curPath = if ([string]::IsNullOrEmpty($curPath)) { $seg } else { Join-Path $curPath $seg }
        if (Test-Path -LiteralPath $curPath) {
            $it = Get-Item -LiteralPath $curPath -Force
            if ($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                if ($IsMacOS -and $curPath -in @('/var', '/tmp')) { continue }
                throw "Refusing symlink/reparse point in path: $curPath"
            }
        }
    }
}

function ConvertFrom-RunnerJsonElementInternal {
    param(
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement]$Element,
        [int]$Depth = 1,
        [int]$MaxDepth = 12
    )

    if ($Depth -gt $MaxDepth) {
        throw "JSON nesting depth exceeds maximum ($MaxDepth)."
    }

    switch ($Element.ValueKind) {
        ([System.Text.Json.JsonValueKind]::Object) {
            $dict = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            $seenCaseInsensitive = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($prop in $Element.EnumerateObject()) {
                $key = $prop.Name
                if (-not $seenCaseInsensitive.Add($key)) {
                    throw "Duplicate JSON key detected (case-insensitive): '$key'."
                }
                if ($script:ReservedJsonKeys.Contains($key)) {
                    throw "Disallowed reserved JSON key detected: '$key'."
                }
                foreach ($ch in $key.ToCharArray()) {
                    $code = [int]$ch
                    if ($code -gt 127 -or $code -lt 0x20 -or ($code -ge 0x7F -and $code -le 0x9F)) {
                        throw 'JSON key contains disallowed non-ASCII or control character.'
                    }
                }
                $dict[$key] = ConvertFrom-RunnerJsonElementInternal -Element $prop.Value -Depth ($Depth + 1) -MaxDepth $MaxDepth
            }
            return $dict
        }
        ([System.Text.Json.JsonValueKind]::Array) {
            $list = [System.Collections.Generic.List[object]]::new()
            foreach ($item in $Element.EnumerateArray()) {
                $list.Add((ConvertFrom-RunnerJsonElementInternal -Element $item -Depth ($Depth + 1) -MaxDepth $MaxDepth))
            }
            return ,$list.ToArray()
        }
        ([System.Text.Json.JsonValueKind]::String) {
            return $Element.GetString()
        }
        ([System.Text.Json.JsonValueKind]::Number) {
            $longVal = [long]0
            if ($Element.TryGetInt64([ref]$longVal)) {
                return $longVal
            }
            $dblVal = $Element.GetDouble()
            if ([double]::IsNaN($dblVal) -or [double]::IsInfinity($dblVal)) {
                throw 'Non-finite JSON number rejected.'
            }
            return $dblVal
        }
        ([System.Text.Json.JsonValueKind]::True) {
            return $true
        }
        ([System.Text.Json.JsonValueKind]::False) {
            return $false
        }
        ([System.Text.Json.JsonValueKind]::Null) {
            return $null
        }
        default {
            throw "Unsupported JSON value kind: $($Element.ValueKind)"
        }
    }
}

function Test-RunnerIsoUtcTimestampInternal {
    param([AllowEmptyString()][string]$Value)

    $rx = [regex]::new('\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z\z', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, $script:RegexTimeout)
    if (-not $rx.IsMatch($Value)) {
        return [pscustomobject]@{
            Valid     = $false
            ParsedUtc = $null
            Reason    = "Timestamp '$Value' does not match strict ISO-8601 UTC Z format."
        }
    }

    [string[]]$formats = @(
        'yyyy-MM-ddTHH:mm:ssZ',
        'yyyy-MM-ddTHH:mm:ss.fZ',
        'yyyy-MM-ddTHH:mm:ss.ffZ',
        'yyyy-MM-ddTHH:mm:ss.fffZ',
        'yyyy-MM-ddTHH:mm:ss.ffffZ',
        'yyyy-MM-ddTHH:mm:ss.fffffZ',
        'yyyy-MM-ddTHH:mm:ss.ffffffZ',
        'yyyy-MM-ddTHH:mm:ss.fffffffZ'
    )
    $dto = [DateTimeOffset]::MinValue
    $ok = [DateTimeOffset]::TryParseExact(
        $Value,
        $formats,
        [System.Globalization.CultureInfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal,
        [ref]$dto
    )
    if (-not $ok) {
        return [pscustomobject]@{
            Valid     = $false
            ParsedUtc = $null
            Reason    = "Timestamp '$Value' is not a valid calendar UTC date/time."
        }
    }
    return [pscustomobject]@{
        Valid     = $true
        ParsedUtc = $dto
        Reason    = ''
    }
}

function Format-RunnerEcmaStringInternal {
    param([AllowEmptyString()][string]$Text)
    $sb = [System.Text.StringBuilder]::new($Text.Length + 8)
    [void]$sb.Append('"')
    foreach ($ch in $Text.ToCharArray()) {
        $code = [int]$ch
        switch ($code) {
            0x22 { [void]$sb.Append('\"') }
            0x5C { [void]$sb.Append('\\') }
            0x08 { [void]$sb.Append('\b') }
            0x0C { [void]$sb.Append('\f') }
            0x0A { [void]$sb.Append('\n') }
            0x0D { [void]$sb.Append('\r') }
            0x09 { [void]$sb.Append('\t') }
            default {
                if ($code -lt 0x20) {
                    [void]$sb.Append('\u')
                    [void]$sb.Append($code.ToString('x4', [System.Globalization.CultureInfo]::InvariantCulture))
                }
                else {
                    [void]$sb.Append($ch)
                }
            }
        }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Format-RunnerEcmaNumberInternal {
    param($Value)

    if ($Value -is [sbyte] -or $Value -is [byte] -or $Value -is [int16] -or $Value -is [uint16] -or
        $Value -is [int32] -or $Value -is [uint32] -or $Value -is [int64] -or $Value -is [uint64]) {
        $dCheck = [double]$Value
        if ([Math]::Abs($dCheck) -lt 1e21) {
            return [System.Convert]::ToString($Value, [System.Globalization.CultureInfo]::InvariantCulture)
        }
    }

    $d = [double]$Value
    if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) {
        throw 'Non-finite JSON number cannot be serialized.'
    }
    if ($d -eq 0.0) {
        return '0'
    }

    $neg = ($d -lt 0.0)
    $abs = if ($neg) { -$d } else { $d }
    $raw = [System.Text.Json.JsonSerializer]::Serialize($abs, [object])

    $eIdx = $raw.IndexOfAny([char[]]@('e', 'E'))
    $mant = if ($eIdx -ge 0) { $raw.Substring(0, $eIdx) } else { $raw }
    $expPart = if ($eIdx -ge 0) { [int]::Parse($raw.Substring($eIdx + 1), [System.Globalization.CultureInfo]::InvariantCulture) } else { 0 }
    $dotIdx = $mant.IndexOf('.')
    $rawDigits = if ($dotIdx -ge 0) { $mant.Remove($dotIdx, 1) } else { $mant }
    $fracLen = if ($dotIdx -ge 0) { $mant.Length - $dotIdx - 1 } else { 0 }

    $leadZeros = 0
    while ($leadZeros -lt $rawDigits.Length -and $rawDigits[$leadZeros] -eq '0') {
        $leadZeros++
    }
    $trimmedLead = $rawDigits.Substring($leadZeros)
    $s = $trimmedLead.TrimEnd('0')
    if ([string]::IsNullOrEmpty($s)) {
        return '0'
    }
    $trailingTrimmed = $trimmedLead.Length - $s.Length
    $pow10 = $expPart - $fracLen + $trailingTrimmed
    $k = $s.Length
    $n = $k + $pow10

    $body = if ($k -le $n -and $n -le 21) {
        $s + ('0' * ($n - $k))
    }
    elseif (0 -lt $n -and $n -le 21) {
        $s.Substring(0, $n) + '.' + $s.Substring($n)
    }
    elseif (-6 -lt $n -and $n -le 0) {
        '0.' + ('0' * (-$n)) + $s
    }
    else {
        $mStr = if ($k -eq 1) { $s } else { $s.Substring(0, 1) + '.' + $s.Substring(1) }
        $eVal = $n - 1
        $eSign = if ($eVal -ge 0) { '+' } else { '-' }
        "${mStr}e${eSign}$([Math]::Abs($eVal).ToString([System.Globalization.CultureInfo]::InvariantCulture))"
    }

    if ($neg) {
        return '-' + $body
    }
    return $body
}

function ConvertTo-RunnerDecimalInternal {
    param($Value)

    if ($null -eq $Value) {
        throw 'Cannot convert null to decimal.'
    }
    if ($Value -is [decimal]) {
        return [decimal]::Parse($Value.ToString('G15', [System.Globalization.CultureInfo]::InvariantCulture), [System.Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [double] -or $Value -is [float]) {
        return [decimal]::Parse(([double]$Value).ToString('G15', [System.Globalization.CultureInfo]::InvariantCulture), [System.Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [sbyte] -or $Value -is [byte] -or
        $Value -is [int16] -or $Value -is [uint16] -or $Value -is [uint32] -or $Value -is [uint64]) {
        return [decimal]$Value
    }
    return [decimal]::Parse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture)
}

function ConvertTo-RunnerCanonicalInternal {
    param([AllowNull()]$Value)

    if ($null -eq $Value) { return 'null' }
    if ($Value -is [psobject] -and $null -ne $Value.PSObject -and $null -ne $Value.PSObject.BaseObject -and -not ($Value.PSObject.BaseObject -is [System.Management.Automation.PSCustomObject])) {
        $Value = $Value.PSObject.BaseObject
    }
    if ($Value -is [bool]) {
        return $(if ($Value) { 'true' } else { 'false' })
    }
    if ($Value -is [string]) {
        return Format-RunnerEcmaStringInternal -Text $Value
    }
    if ($Value -is [sbyte] -or $Value -is [byte] -or $Value -is [int16] -or $Value -is [uint16] -or
        $Value -is [int32] -or $Value -is [uint32] -or $Value -is [int64] -or $Value -is [uint64] -or
        $Value -is [single] -or $Value -is [double] -or $Value -is [decimal]) {
        return Format-RunnerEcmaNumberInternal -Value $Value
    }
    if ($Value -is [System.Collections.IDictionary]) {
        [string[]]$keys = @($Value.Keys | ForEach-Object { [string]$_ })
        [Array]::Sort($keys, [System.StringComparer]::Ordinal)
        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.Append('{')
        for ($i = 0; $i -lt $keys.Length; $i++) {
            if ($i -gt 0) { [void]$sb.Append(',') }
            $k = $keys[$i]
            [void]$sb.Append((Format-RunnerEcmaStringInternal -Text $k))
            [void]$sb.Append(':')
            [void]$sb.Append((ConvertTo-RunnerCanonicalInternal -Value $Value[$k]))
        }
        [void]$sb.Append('}')
        return $sb.ToString()
    }
    if ($Value -is [System.Collections.IList]) {
        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.Append('[')
        for ($i = 0; $i -lt $Value.Count; $i++) {
            if ($i -gt 0) { [void]$sb.Append(',') }
            [void]$sb.Append((ConvertTo-RunnerCanonicalInternal -Value $Value[$i]))
        }
        [void]$sb.Append(']')
        return $sb.ToString()
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $dict = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        foreach ($prop in $Value.PSObject.Properties) {
            if ($prop.MemberType -eq [System.Management.Automation.PSMemberTypes]::NoteProperty -or
                $prop.MemberType -eq [System.Management.Automation.PSMemberTypes]::Property) {
                $dict[$prop.Name] = $prop.Value
            }
        }
        return ConvertTo-RunnerCanonicalInternal -Value $dict
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.Append('[')
        $first = $true
        foreach ($item in $Value) {
            if (-not $first) { [void]$sb.Append(',') }
            $first = $false
            [void]$sb.Append((ConvertTo-RunnerCanonicalInternal -Value $item))
        }
        [void]$sb.Append(']')
        return $sb.ToString()
    }

    throw "Unsupported type for canonical JSON serialization: $($Value.GetType().FullName)"
}

function Copy-RunnerJsonValueInternal {
    param([AllowNull()]$Value)

    if ($null -eq $Value) { return $null }
    if ($Value -is [psobject] -and $null -ne $Value.PSObject -and $null -ne $Value.PSObject.BaseObject -and -not ($Value.PSObject.BaseObject -is [System.Management.Automation.PSCustomObject])) {
        $Value = $Value.PSObject.BaseObject
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $copy = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        foreach ($k in $Value.Keys) {
            $copy[[string]$k] = Copy-RunnerJsonValueInternal -Value $Value[$k]
        }
        return $copy
    }
    if ($Value -is [System.Collections.IList]) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) {
            $list.Add((Copy-RunnerJsonValueInternal -Value $item))
        }
        return ,$list.ToArray()
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $copy = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        foreach ($prop in $Value.PSObject.Properties) {
            if ($prop.MemberType -eq [System.Management.Automation.PSMemberTypes]::NoteProperty -or
                $prop.MemberType -eq [System.Management.Automation.PSMemberTypes]::Property) {
                $copy[$prop.Name] = Copy-RunnerJsonValueInternal -Value $prop.Value
            }
        }
        return $copy
    }
    return $Value
}

function Assert-RunnerSupportedSchemaInternal {
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Schema,
        [string]$Path = '#'
    )

    foreach ($key in $Schema.Keys) {
        if (-not $script:SupportedSchemaKeywords.Contains([string]$key)) {
            throw "Unsupported JSON Schema keyword '$key' at '$Path' (fail-closed)."
        }
    }

    if ($Schema.Contains('$ref')) {
        $refVal = [string]$Schema['$ref']
        if ($refVal -notmatch '\A#/\$defs/[A-Za-z0-9._-]+\z') {
            throw "Unsupported `$ref target '$refVal' at '$Path' (only local #/`$defs/... supported)."
        }
    }

    if ($Schema.Contains('format')) {
        $fmt = [string]$Schema['format']
        if ($fmt -ne 'date-time') {
            throw "Unsupported JSON Schema format '$fmt' at '$Path'."
        }
    }

    if ($Schema.Contains('$defs') -and $Schema['$defs'] -is [System.Collections.IDictionary]) {
        foreach ($dKey in $Schema['$defs'].Keys) {
            Assert-RunnerSupportedSchemaInternal -Schema $Schema['$defs'][$dKey] -Path "$Path/`$defs/$dKey"
        }
    }
    if ($Schema.Contains('properties') -and $Schema['properties'] -is [System.Collections.IDictionary]) {
        foreach ($pKey in $Schema['properties'].Keys) {
            Assert-RunnerSupportedSchemaInternal -Schema $Schema['properties'][$pKey] -Path "$Path/properties/$pKey"
        }
    }
    foreach ($subKey in @('items', 'propertyNames', 'not', 'if', 'then', 'else')) {
        if ($Schema.Contains($subKey) -and $Schema[$subKey] -is [System.Collections.IDictionary]) {
            Assert-RunnerSupportedSchemaInternal -Schema $Schema[$subKey] -Path "$Path/$subKey"
        }
    }
    if ($Schema.Contains('additionalProperties') -and $Schema['additionalProperties'] -is [System.Collections.IDictionary]) {
        Assert-RunnerSupportedSchemaInternal -Schema $Schema['additionalProperties'] -Path "$Path/additionalProperties"
    }
    if ($Schema.Contains('allOf') -and $Schema['allOf'] -is [System.Collections.IList]) {
        $idx = 0
        foreach ($sub in $Schema['allOf']) {
            Assert-RunnerSupportedSchemaInternal -Schema $sub -Path "$Path/allOf[$idx]"
            $idx++
        }
    }
}

function Test-RunnerJsonValueEqualInternal {
    param($A, $B)
    if ($null -eq $A -and $null -eq $B) { return $true }
    if ($null -eq $A -or $null -eq $B) { return $false }
    if ($A -is [bool] -or $B -is [bool]) {
        return ($A -is [bool]) -and ($B -is [bool]) -and ($A -eq $B)
    }
    if (($A -is [int] -or $A -is [long] -or $A -is [decimal] -or $A -is [double] -or $A -is [float]) -and
        ($B -is [int] -or $B -is [long] -or $B -is [decimal] -or $B -is [double] -or $B -is [float])) {
        return ([double]$A -eq [double]$B)
    }
    if ($A -is [string] -or $B -is [string]) {
        return ($A -is [string]) -and ($B -is [string]) -and ($A -ceq $B)
    }
    if ($A -is [System.Collections.IList] -and $B -is [System.Collections.IList]) {
        if ($A.Count -ne $B.Count) { return $false }
        for ($i = 0; $i -lt $A.Count; $i++) {
            if (-not (Test-RunnerJsonValueEqualInternal -A $A[$i] -B $B[$i])) { return $false }
        }
        return $true
    }
    if ($A -is [System.Collections.IDictionary] -and $B -is [System.Collections.IDictionary]) {
        if ($A.Count -ne $B.Count) { return $false }
        foreach ($k in $A.Keys) {
            if (-not $B.Contains($k)) { return $false }
            if (-not (Test-RunnerJsonValueEqualInternal -A $A[$k] -B $B[$k])) { return $false }
        }
        return $true
    }
    return $false
}

function Test-RunnerSchemaTypeMatchInternal {
    param($Value, [string]$ExpectedType)
    switch ($ExpectedType) {
        'null' { return ($null -eq $Value) }
        'boolean' { return ($Value -is [bool]) }
        'string' { return ($Value -is [string]) }
        'array' { return ($Value -is [System.Collections.IList]) }
        'object' { return ($Value -is [System.Collections.IDictionary]) }
        'integer' {
            if ($Value -is [bool]) { return $false }
            if ($Value -is [int] -or $Value -is [long]) { return $true }
            if ($Value -is [decimal] -or $Value -is [double] -or $Value -is [float]) {
                $d = [double]$Value
                if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { return $false }
                return ($d -eq [Math]::Truncate($d))
            }
            return $false
        }
        'number' {
            if ($Value -is [bool]) { return $false }
            return ($Value -is [int] -or $Value -is [long] -or $Value -is [decimal] -or $Value -is [double] -or $Value -is [float])
        }
        default { return $false }
    }
}

function Convert-RunnerEcmaPatternToDotNetInternal {
    param([Parameter(Mandatory)][string]$Pattern)
    $out = $Pattern
    if ($out.StartsWith('^')) {
        $out = '\A' + $out.Substring(1)
    }
    if ($out.EndsWith('$')) {
        $slashCount = 0
        for ($i = $out.Length - 2; $i -ge 0 -and $out[$i] -eq '\'; $i--) {
            $slashCount++
        }
        if (($slashCount % 2) -eq 0) {
            $out = $out.Substring(0, $out.Length - 1) + '\z'
        }
    }
    return $out
}

function Test-RunnerSchemaNodeInternal {
    param(
        $Value,
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Schema,
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$RootSchema,
        [string]$InstancePath = '$',
        [int]$Depth = 0,
        [System.Collections.Generic.List[string]]$Errors
    )

    if ($Depth -gt 64) {
        $Errors.Add("${InstancePath}: schema recursion limit exceeded.")
        return $false
    }

    $startErrCount = $Errors.Count

    if ($Schema.Contains('$ref')) {
        $refName = ([string]$Schema['$ref']).Substring('#/$defs/'.Length)
        if (-not $RootSchema.Contains('$defs') -or -not $RootSchema['$defs'].Contains($refName)) {
            $Errors.Add("${InstancePath}: unresolved `$ref '#/`$defs/$refName'.")
            return $false
        }
        [void](Test-RunnerSchemaNodeInternal -Value $Value -Schema $RootSchema['$defs'][$refName] -RootSchema $RootSchema -InstancePath $InstancePath -Depth ($Depth + 1) -Errors $Errors)
    }

    if ($Schema.Contains('type')) {
        $types = if ($Schema['type'] -is [System.Collections.IList]) { @($Schema['type']) } else { @([string]$Schema['type']) }
        $matchedType = $false
        foreach ($t in $types) {
            if (Test-RunnerSchemaTypeMatchInternal -Value $Value -ExpectedType ([string]$t)) {
                $matchedType = $true
                break
            }
        }
        if (-not $matchedType) {
            $Errors.Add("${InstancePath}: expected type $($types -join '|').")
        }
    }

    if ($Schema.Contains('const')) {
        if (-not (Test-RunnerJsonValueEqualInternal -A $Value -B $Schema['const'])) {
            $Errors.Add("${InstancePath}: value does not equal const '$($Schema['const'])'.")
        }
    }

    if ($Schema.Contains('enum')) {
        $inEnum = $false
        foreach ($opt in $Schema['enum']) {
            if (Test-RunnerJsonValueEqualInternal -A $Value -B $opt) {
                $inEnum = $true
                break
            }
        }
        if (-not $inEnum) {
            $Errors.Add("${InstancePath}: value is not in enum.")
        }
    }

    if ($Value -is [string]) {
        $runeLen = @($Value.EnumerateRunes()).Count
        if ($Schema.Contains('minLength') -and $runeLen -lt [int]$Schema['minLength']) {
            $Errors.Add("${InstancePath}: string length $runeLen < minLength $($Schema['minLength']).")
        }
        if ($Schema.Contains('maxLength') -and $runeLen -gt [int]$Schema['maxLength']) {
            $Errors.Add("${InstancePath}: string length $runeLen > maxLength $($Schema['maxLength']).")
        }
        if ($Schema.Contains('pattern')) {
            $dnPat = Convert-RunnerEcmaPatternToDotNetInternal -Pattern ([string]$Schema['pattern'])
            $rx = [regex]::new($dnPat, [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, $script:RegexTimeout)
            if (-not $rx.IsMatch($Value)) {
                $Errors.Add("${InstancePath}: string does not match pattern.")
            }
        }
        if ($Schema.Contains('format') -and [string]$Schema['format'] -eq 'date-time') {
            $tsCheck = Test-RunnerIsoUtcTimestampInternal -Value $Value
            if (-not $tsCheck.Valid) {
                $Errors.Add("${InstancePath}: $($tsCheck.Reason)")
            }
        }
    }

    if (-not ($Value -is [bool]) -and ($Value -is [int] -or $Value -is [long] -or $Value -is [decimal] -or $Value -is [double] -or $Value -is [float])) {
        $num = [double]$Value
        if ([double]::IsNaN($num) -or [double]::IsInfinity($num)) {
            $Errors.Add("${InstancePath}: non-finite number rejected.")
        }
        else {
            if ($Schema.Contains('minimum') -and $num -lt [double]$Schema['minimum']) {
                $Errors.Add("${InstancePath}: $num < minimum $($Schema['minimum']).")
            }
            if ($Schema.Contains('exclusiveMinimum') -and $num -le [double]$Schema['exclusiveMinimum']) {
                $Errors.Add("${InstancePath}: $num <= exclusiveMinimum $($Schema['exclusiveMinimum']).")
            }
            if ($Schema.Contains('maximum') -and $num -gt [double]$Schema['maximum']) {
                $Errors.Add("${InstancePath}: $num > maximum $($Schema['maximum']).")
            }
        }
    }

    if ($Value -is [System.Collections.IList]) {
        if ($Schema.Contains('minItems') -and $Value.Count -lt [int]$Schema['minItems']) {
            $Errors.Add("${InstancePath}: array count $($Value.Count) < minItems $($Schema['minItems']).")
        }
        if ($Schema.Contains('maxItems') -and $Value.Count -gt [int]$Schema['maxItems']) {
            $Errors.Add("${InstancePath}: array count $($Value.Count) > maxItems $($Schema['maxItems']).")
        }
        if ($Schema.Contains('uniqueItems') -and [bool]$Schema['uniqueItems']) {
            $seenJson = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            for ($i = 0; $i -lt $Value.Count; $i++) {
                $canon = ConvertTo-RunnerCanonicalJson -InputObject $Value[$i]
                if (-not $seenJson.Add($canon)) {
                    $Errors.Add("${InstancePath}[$i]: duplicate item violates uniqueItems.")
                }
            }
        }
        if ($Schema.Contains('items') -and $Schema['items'] -is [System.Collections.IDictionary]) {
            for ($i = 0; $i -lt $Value.Count; $i++) {
                [void](Test-RunnerSchemaNodeInternal -Value $Value[$i] -Schema $Schema['items'] -RootSchema $RootSchema -InstancePath "${InstancePath}[$i]" -Depth ($Depth + 1) -Errors $Errors)
            }
        }
    }

    if ($Value -is [System.Collections.IDictionary]) {
        if ($Schema.Contains('maxProperties') -and $Value.Count -gt [int]$Schema['maxProperties']) {
            $Errors.Add("${InstancePath}: object property count $($Value.Count) > maxProperties $($Schema['maxProperties']).")
        }
        if ($Schema.Contains('required')) {
            foreach ($req in $Schema['required']) {
                if (-not $Value.Contains([string]$req)) {
                    $Errors.Add("${InstancePath}: missing required property '$req'.")
                }
            }
        }
        if ($Schema.Contains('propertyNames') -and $Schema['propertyNames'] -is [System.Collections.IDictionary]) {
            foreach ($k in $Value.Keys) {
                [void](Test-RunnerSchemaNodeInternal -Value ([string]$k) -Schema $Schema['propertyNames'] -RootSchema $RootSchema -InstancePath "${InstancePath}.<key:$k>" -Depth ($Depth + 1) -Errors $Errors)
            }
        }
        $propsSchema = if ($Schema.Contains('properties') -and $Schema['properties'] -is [System.Collections.IDictionary]) { $Schema['properties'] } else { $null }
        foreach ($k in $Value.Keys) {
            if ($null -ne $propsSchema -and $propsSchema.Contains($k)) {
                [void](Test-RunnerSchemaNodeInternal -Value $Value[$k] -Schema $propsSchema[$k] -RootSchema $RootSchema -InstancePath "${InstancePath}.$k" -Depth ($Depth + 1) -Errors $Errors)
            }
            elseif ($Schema.Contains('additionalProperties')) {
                $ap = $Schema['additionalProperties']
                if ($ap -is [bool] -and -not $ap) {
                    $Errors.Add("${InstancePath}.${k}: additionalProperties is false (unexpected property '$k').")
                }
                elseif ($ap -is [System.Collections.IDictionary]) {
                    [void](Test-RunnerSchemaNodeInternal -Value $Value[$k] -Schema $ap -RootSchema $RootSchema -InstancePath "${InstancePath}.$k" -Depth ($Depth + 1) -Errors $Errors)
                }
            }
        }
    }

    if ($Schema.Contains('not') -and $Schema['not'] -is [System.Collections.IDictionary]) {
        $notErrs = [System.Collections.Generic.List[string]]::new()
        $notPassed = Test-RunnerSchemaNodeInternal -Value $Value -Schema $Schema['not'] -RootSchema $RootSchema -InstancePath $InstancePath -Depth ($Depth + 1) -Errors $notErrs
        if ($notPassed) {
            $Errors.Add("${InstancePath}: value matched disallowed 'not' subschema.")
        }
    }

    if ($Schema.Contains('if') -and $Schema['if'] -is [System.Collections.IDictionary]) {
        $ifErrs = [System.Collections.Generic.List[string]]::new()
        $ifPassed = Test-RunnerSchemaNodeInternal -Value $Value -Schema $Schema['if'] -RootSchema $RootSchema -InstancePath $InstancePath -Depth ($Depth + 1) -Errors $ifErrs
        if ($ifPassed -and $Schema.Contains('then') -and $Schema['then'] -is [System.Collections.IDictionary]) {
            [void](Test-RunnerSchemaNodeInternal -Value $Value -Schema $Schema['then'] -RootSchema $RootSchema -InstancePath $InstancePath -Depth ($Depth + 1) -Errors $Errors)
        }
        elseif (-not $ifPassed -and $Schema.Contains('else') -and $Schema['else'] -is [System.Collections.IDictionary]) {
            [void](Test-RunnerSchemaNodeInternal -Value $Value -Schema $Schema['else'] -RootSchema $RootSchema -InstancePath $InstancePath -Depth ($Depth + 1) -Errors $Errors)
        }
    }

    if ($Schema.Contains('allOf') -and $Schema['allOf'] -is [System.Collections.IList]) {
        foreach ($subSchema in $Schema['allOf']) {
            [void](Test-RunnerSchemaNodeInternal -Value $Value -Schema $subSchema -RootSchema $RootSchema -InstancePath $InstancePath -Depth ($Depth + 1) -Errors $Errors)
        }
    }

    return ($Errors.Count -eq $startErrCount)
}

function Get-RunnerAzureDnsSuffixesInternal {
    param([string]$RepoRoot)

    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($suf in $script:DefaultAzureDnsSuffixes) {
        [void]$set.Add($suf)
    }

    if (-not [string]::IsNullOrWhiteSpace($RepoRoot)) {
        $deployContract = Join-Path (Get-RunnerRepoRootInternal -RepoRoot $RepoRoot) 'site/deploy/deploy-contract.json'
        if (Test-Path -LiteralPath $deployContract -PathType Leaf) {
            try {
                $parsed = Read-RunnerJsonSafe -Path $deployContract
                if ($parsed.Contains('azureDnsSuffixes') -and $parsed['azureDnsSuffixes'] -is [System.Collections.IList]) {
                    foreach ($s in $parsed['azureDnsSuffixes']) {
                        if (-not [string]::IsNullOrWhiteSpace([string]$s)) {
                            [void]$set.Add([string]$s)
                        }
                    }
                }
            }
            catch {
                # Fall back cleanly to embedded suffix set
            }
        }
    }

    return @($set | Sort-Object Length -Descending)
}

function Decode-RunnerTextBytesInternal {
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]]$Bytes,
        [string]$ContextLabel = 'bytes'
    )

    if ($Bytes.Length -eq 0) {
        return ''
    }

    # Explicit BOM detection
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) {
        $enc = [System.Text.UnicodeEncoding]::new($false, $true, $true)
        return $enc.GetString($Bytes, 2, $Bytes.Length - 2)
    }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) {
        $enc = [System.Text.UnicodeEncoding]::new($true, $true, $true)
        return $enc.GetString($Bytes, 2, $Bytes.Length - 2)
    }
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        $enc = [System.Text.UTF8Encoding]::new($false, $true)
        return $enc.GetString($Bytes, 3, $Bytes.Length - 3)
    }

    # BOM-less UTF-16LE / UTF-16BE heuristic on even-length payloads
    if (($Bytes.Length % 2) -eq 0 -and $Bytes.Length -ge 2) {
        $pairCount = $Bytes.Length / 2
        $evenZeros = 0
        $oddZeros = 0
        for ($i = 0; $i -lt $Bytes.Length; $i += 2) {
            if ($Bytes[$i] -eq 0) { $evenZeros++ }
            if ($Bytes[$i + 1] -eq 0) { $oddZeros++ }
        }
        if ($oddZeros -gt 0 -and ($oddZeros * 4) -ge $pairCount -and $evenZeros -lt ($oddZeros / 2)) {
            $enc = [System.Text.UnicodeEncoding]::new($false, $true, $true)
            return $enc.GetString($Bytes)
        }
        if ($evenZeros -gt 0 -and ($evenZeros * 4) -ge $pairCount -and $oddZeros -lt ($evenZeros / 2)) {
            $enc = [System.Text.UnicodeEncoding]::new($true, $true, $true)
            return $enc.GetString($Bytes)
        }
    }

    # Strict UTF-8 decoding; reject stray NUL bytes
    $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
    try {
        $decoded = $utf8.GetString($Bytes)
    }
    catch {
        throw "Invalid UTF-8/UTF-16 encoding in '$ContextLabel': $($_.Exception.Message)"
    }
    if ($decoded.IndexOf([char]0) -ge 0) {
        throw "Unexpected NUL byte in UTF-8 payload '$ContextLabel'."
    }
    return $decoded
}

#endregion

#region Exported Functions

function Read-RunnerJsonSafe {

<#
.SYNOPSIS
Reads and strictly parses untrusted JSON from a single bounded FileStream or raw string.

.DESCRIPTION
Enforces reparse-point checks on the target file and ancestor directories, bounded reads
up to MaxBytes, optional UTF-8 BOM rejection, strict UTF-8 decoding, JsonDocument depth
and comment/trailing-comma restrictions, duplicate case-insensitive key rejection,
non-ASCII/control key rejection, reserved key blocking, and finite number checks.

.PARAMETER Path
Path to the JSON file to read.

.PARAMETER RawText
Raw JSON string to parse directly.

.PARAMETER MaxBytes
Maximum allowed UTF-8 byte length (default 524288 bytes / 512 KiB).

.PARAMETER MaxDepth
Maximum allowed JSON nesting depth (default 12).

.PARAMETER AllowBom
Allow a leading UTF-8 BOM if present instead of rejecting it.
#>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [string]$Path,

        [Parameter(Mandatory, ParameterSetName = 'Raw')]
        [AllowEmptyString()]
        [string]$RawText,

        [int]$MaxBytes = 524288,

        [int]$MaxDepth = 12,

        [switch]$AllowBom
    )

    [byte[]]$bytes = $null
    $sourceLabel = 'raw-input'

    if ($PSCmdlet.ParameterSetName -eq 'Path') {
        $fullPath = Assert-RunnerSafeLocalPathInternal -Path $Path -Purpose 'JsonFile'
        $sourceLabel = $fullPath
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            throw "JSON file does not exist or is not a regular file: $fullPath"
        }
        Assert-RunnerNoReparsePointInSubtreeInternal -TargetPath $fullPath

        $limit = $MaxBytes + 1
        $buffer = [byte[]]::new([Math]::Min(65536, $limit))
        $ms = [System.IO.MemoryStream]::new()
        $fs = $null
        try {
            $fs = [System.IO.FileStream]::new(
                $fullPath,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::Read
            )
            $totalRead = 0
            while ($true) {
                $remaining = $limit - $totalRead
                if ($remaining -le 0) { break }
                $toRead = [Math]::Min($buffer.Length, $remaining)
                $read = $fs.Read($buffer, 0, $toRead)
                if ($read -le 0) { break }
                $totalRead += $read
                if ($totalRead -gt $MaxBytes) {
                    throw "JSON input '$sourceLabel' exceeds maximum allowed size ($MaxBytes bytes)."
                }
                $ms.Write($buffer, 0, $read)
            }
            $bytes = $ms.ToArray()
        }
        finally {
            if ($null -ne $fs) { $fs.Dispose() }
            $ms.Dispose()
        }
    }
    else {
        $utf8Strict = [System.Text.UTF8Encoding]::new($false, $true)
        $bytes = $utf8Strict.GetBytes($RawText)
        if ($bytes.Length -gt $MaxBytes) {
            throw "JSON input exceeds maximum allowed size ($MaxBytes bytes)."
        }
    }

    $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
    if ($hasBom -and -not $AllowBom) {
        throw "Disallowed UTF-8 BOM in JSON input '$sourceLabel'."
    }

    $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
    try {
        $offset = if ($hasBom) { 3 } else { 0 }
        $decoded = $utf8.GetString($bytes, $offset, $bytes.Length - $offset)
    }
    catch {
        throw "Invalid UTF-8 byte sequence in JSON input '$sourceLabel'."
    }

    if ([string]::IsNullOrWhiteSpace($decoded)) {
        throw "JSON input '$sourceLabel' is empty."
    }

    $docOpts = [System.Text.Json.JsonDocumentOptions]::new()
    $docOpts.MaxDepth = $MaxDepth
    $docOpts.CommentHandling = [System.Text.Json.JsonCommentHandling]::Disallow
    $docOpts.AllowTrailingCommas = $false

    $doc = $null
    try {
        $doc = [System.Text.Json.JsonDocument]::Parse($decoded, $docOpts)
        return ConvertFrom-RunnerJsonElementInternal -Element $doc.RootElement -Depth 1 -MaxDepth $MaxDepth
    }
    catch {
        $safeMsg = Remove-RunnerControlAndAnsiInternal -Text $_.Exception.Message
        throw "Invalid JSON in '$sourceLabel': $safeMsg"
    }
    finally {
        if ($null -ne $doc) { $doc.Dispose() }
    }
}

function Test-RunnerJsonSchema {

<#
.SYNOPSIS
Validates parsed data against a fail-closed Draft 2020-12 JSON Schema subset.

.DESCRIPTION
Rejects unsupported JSON Schema keywords at schema load time, converts ECMA-262
patterns (^ -> \A, $ -> \z) with CultureInvariant and 100ms timeout, validates
strict ISO-8601 UTC Z date-time strings, enforces additionalProperties: false,
and returns a validation result object or throws when -ThrowOnError is set.

.PARAMETER Data
Parsed JSON value (dictionary, array, or scalar) to validate.

.PARAMETER Schema
Schema node dictionary to validate Data against.

.PARAMETER RootSchema
Optional root schema dictionary containing $defs for local $ref resolution.

.PARAMETER ThrowOnError
Throw an exception if schema validation fails.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        $Data,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Schema,

        [System.Collections.IDictionary]$RootSchema,

        [switch]$ThrowOnError
    )

    $root = if ($null -ne $RootSchema) { $RootSchema } else { $Schema }
    Assert-RunnerSupportedSchemaInternal -Schema $Schema -Path '#'
    if ($null -ne $RootSchema) {
        Assert-RunnerSupportedSchemaInternal -Schema $RootSchema -Path '#'
    }
    $errors = [System.Collections.Generic.List[string]]::new()
    $valid = Test-RunnerSchemaNodeInternal -Value $Data -Schema $Schema -RootSchema $root -InstancePath '$' -Depth 0 -Errors $errors
    $result = [pscustomobject]@{
        Valid  = ($valid -and $errors.Count -eq 0)
        Errors = @($errors.ToArray())
    }
    if (-not $result.Valid -and $ThrowOnError) {
        throw "Schema validation failed: $($result.Errors -join '; ')"
    }
    return $result
}

function ConvertTo-RunnerCanonicalJson {

<#
.SYNOPSIS
Serializes an object to deterministic canonical JSON matching ECMA-262 JSON.stringify.

.DESCRIPTION
Sorts all object keys lexicographically using ordinal comparison, omits
insignificant whitespace, formats numbers using exact ECMA-262 Number::toString
normalization (12.50 -> 12.5, 10.00 -> 10, -0 -> 0), and uses ECMA-262 string
escaping so PowerShell and Node.js produce byte-identical UTF-8 JSON and SHA-256 digests.

.PARAMETER InputObject
Input dictionary, array, custom object, or primitive to serialize canonically.
#>
    [CmdletBinding()]
    param(
        [AllowNull()]
        $InputObject
    )

    return ConvertTo-RunnerCanonicalInternal -Value $InputObject
}

function Get-RunnerSha256Hex {

<#
.SYNOPSIS
Computes a lowercase 64-character SHA-256 hex digest for text, bytes, or a file.

.DESCRIPTION
Computes SHA-256 using UTF-8 (no BOM) encoding for strings, raw bytes for byte
arrays, or bounded reparse-point-checked file streaming for file paths.

.PARAMETER Text
String input to hash as UTF-8 bytes without BOM.

.PARAMETER Bytes
Raw byte array to hash.

.PARAMETER Path
Path to a local regular file (no reparse points) to hash.
#>
    [CmdletBinding(DefaultParameterSetName = 'Text')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Text')]
        [AllowEmptyString()]
        [string]$Text,

        [Parameter(Mandatory, ParameterSetName = 'Bytes')]
        [AllowEmptyCollection()]
        [byte[]]$Bytes,

        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [string]$Path
    )

    if ($PSCmdlet.ParameterSetName -eq 'Text') {
        $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
        $hash = [System.Security.Cryptography.SHA256]::HashData($utf8.GetBytes($Text))
        return [System.Convert]::ToHexString($hash).ToLowerInvariant()
    }
    elseif ($PSCmdlet.ParameterSetName -eq 'Bytes') {
        $hash = [System.Security.Cryptography.SHA256]::HashData($Bytes)
        return [System.Convert]::ToHexString($hash).ToLowerInvariant()
    }
    else {
        $fullPath = Assert-RunnerSafeLocalPathInternal -Path $Path -Purpose 'Sha256File'
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            throw "File not found for SHA-256 calculation: $fullPath"
        }
        Assert-RunnerNoReparsePointInSubtreeInternal -TargetPath $fullPath
        $fs = [System.IO.FileStream]::new(
            $fullPath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read
        )
        try {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $hash = $sha.ComputeHash($fs)
                return [System.Convert]::ToHexString($hash).ToLowerInvariant()
            }
            finally {
                $sha.Dispose()
            }
        }
        finally {
            $fs.Dispose()
        }
    }
}

function Get-RunnerBatchDigests {

<#
.SYNOPSIS
Computes separated BatchHash, BatchEstimateDigest, and SutEstimateDigest values.

.DESCRIPTION
Produces canonical SHA-256 digests while keeping batchEstimateDigest and
sutEstimateDigest strictly separated, omitting derived digest/approval keys and
volatile pricedAtUtc timestamps, and omitting runnerMaxUsd for local groups.

.PARAMETER BatchObject
Batch configuration dictionary conforming to benchmark-batch/v1.

.PARAMETER SutConfigObject
Optional FederalAVD deploy-config/v1 dictionary used to compute SutEstimateDigest.

.PARAMETER SutWrittenCostEstimate
Optional FederalAVD written-cost-estimate/v2 dictionary used to compute SutEstimateDigest.

.PARAMETER PreferEmbeddedSutEstimateDigest
When set and SutWrittenCostEstimate contains a valid lowercase 64-character hex estimateDigest, preserves that exact digest instead of recomputing over RFC 8785 JSON.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$BatchObject,

        [System.Collections.IDictionary]$SutConfigObject,

        [System.Collections.IDictionary]$SutWrittenCostEstimate,

        [Parameter()]
        [switch]$PreferEmbeddedSutEstimateDigest
    )

    $cleanBatch = Copy-RunnerJsonValueInternal -Value $BatchObject
    foreach ($derivedKey in @('batchHash', 'batchEstimateDigest', 'approval', 'signature')) {
        if ($cleanBatch.Contains($derivedKey)) {
            $cleanBatch.Remove($derivedKey)
        }
    }
    if ($cleanBatch.Contains('writtenCostEstimate') -and $cleanBatch['writtenCostEstimate'] -is [System.Collections.IDictionary]) {
        if ($cleanBatch['writtenCostEstimate'].Contains('pricedAtUtc')) {
            $cleanBatch['writtenCostEstimate'].Remove('pricedAtUtc')
        }
    }
    $batchHash = Get-RunnerSha256Hex -Text (ConvertTo-RunnerCanonicalJson -InputObject $cleanBatch)

    $execMode = [string]$BatchObject['executionMode']
    $estGroups = [System.Collections.Generic.List[object]]::new()
    if ($BatchObject.Contains('groups') -and $null -ne $BatchObject['groups']) {
        foreach ($g in @($BatchObject['groups'])) {
            if ($null -eq $g) { continue }
            $gObj = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            $gObj['groupId'] = [string]$g['groupId']
            $gObj['region'] = [string]$g['region']
            $gObj['estimatedHours'] = $g['estimatedHours']
            $gObj['trialParams'] = Copy-RunnerJsonValueInternal -Value $g['trialParams']
            if ($execMode -ceq 'detached-aci' -and $g.Contains('runnerMaxUsd') -and $null -ne $g['runnerMaxUsd']) {
                $gObj['runnerMaxUsd'] = $g['runnerMaxUsd']
            }
            $estGroups.Add($gObj)
        }
    }

    $cleanEst = if ($BatchObject.Contains('writtenCostEstimate') -and $null -ne $BatchObject['writtenCostEstimate']) {
        $ce = Copy-RunnerJsonValueInternal -Value $BatchObject['writtenCostEstimate']
        if ($ce.Contains('pricedAtUtc')) { $ce.Remove('pricedAtUtc') }
        if ($ce.Contains('sutEstimateDigest')) { $ce.Remove('sutEstimateDigest') }
        $ce
    }
    else {
        [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    }

    $estInput = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $estInput['schema'] = [string]$BatchObject['schema']
    $estInput['batchId'] = [string]$BatchObject['batchId']
    $estInput['executionMode'] = $execMode
    $estInput['cloudProfile'] = [string]$BatchObject['cloudProfile']
    $estInput['groups'] = $estGroups.ToArray()
    $estInput['writtenCostEstimate'] = $cleanEst

    $batchEstimateDigest = Get-RunnerSha256Hex -Text (ConvertTo-RunnerCanonicalJson -InputObject $estInput)

    $sutEstimateDigest = $null
    if ($null -ne $SutConfigObject -and $null -ne $SutWrittenCostEstimate) {
        if ($PreferEmbeddedSutEstimateDigest -and $SutWrittenCostEstimate.Contains('estimateDigest')) {
            $embeddedDigest = [string]$SutWrittenCostEstimate['estimateDigest']
            if ($embeddedDigest -cmatch '^[0-9a-f]{64}$') {
                $sutEstimateDigest = $embeddedDigest
            }
        }
        if ($null -eq $sutEstimateDigest) {
            $cleanSutConfig = Copy-RunnerJsonValueInternal -Value $SutConfigObject
            $cleanSutEst = Copy-RunnerJsonValueInternal -Value $SutWrittenCostEstimate
            foreach ($volatileKey in @('pricedAtUtc', 'estimateDigest', 'goBatchRef')) {
                if ($cleanSutEst.Contains($volatileKey)) {
                    $cleanSutEst.Remove($volatileKey)
                }
            }
            $sutInput = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            $sutInput['resolvedConfig'] = $cleanSutConfig
            $sutInput['writtenCostEstimate'] = $cleanSutEst
            $sutEstimateDigest = Get-RunnerSha256Hex -Text (ConvertTo-RunnerCanonicalJson -InputObject $sutInput)
        }
    }
    elseif ($BatchObject.Contains('lifecycleChain') -and $BatchObject['lifecycleChain'] -is [System.Collections.IDictionary] -and $BatchObject['lifecycleChain'].Contains('sutEstimateDigest')) {
        $sutEstimateDigest = [string]$BatchObject['lifecycleChain']['sutEstimateDigest']
    }

    return [pscustomobject]@{
        BatchHash           = $batchHash
        BatchEstimateDigest = $batchEstimateDigest
        SutEstimateDigest   = $sutEstimateDigest
    }
}

function Get-RunnerCascadeSchedule {

<#
.SYNOPSIS
Computes the 4-layer hour-unit runtime and crash-TTL cascade schedule.

.DESCRIPTION
Anchors timestamps at LaunchTimeUtc using S=0.25h startup cap, deadlineHours,
teardownBudgetHours, sigkillGraceHours=5/60h, and schedulerJitterHours=0.25h,
and asserts strict ordering: InternalDeadline < T_kill < D_fire < T_stop < L + H_planned_ceiling.

.PARAMETER LaunchTimeUtc
UTC timestamp anchoring the start of the run (L). Defaults to current UTC time.

.PARAMETER EstimatedHours
Estimated workload execution duration in hours (> 0).
#>
    [CmdletBinding()]
    param(
        [DateTimeOffset]$LaunchTimeUtc = [DateTimeOffset]::UtcNow,

        [Parameter(Mandatory)]
        [double]$EstimatedHours
    )

    if ([double]::IsNaN($EstimatedHours) -or [double]::IsInfinity($EstimatedHours) -or $EstimatedHours -le 0.0) {
        throw "EstimatedHours must be a finite number > 0 (got $EstimatedHours)."
    }

    $launch = $LaunchTimeUtc.ToUniversalTime()
    $startupCapHours = 0.25
    $deadlineHours = [Math]::Round(1.5 * $EstimatedHours, 2, [MidpointRounding]::AwayFromZero)
    $teardownBudgetHours = [Math]::Max(1.0, [Math]::Round(0.5 * $EstimatedHours, 2, [MidpointRounding]::AwayFromZero))
    $sigkillGraceHours = 5.0 / 60.0
    $schedulerJitterHours = 0.25

    $internalDeadlineUtc = $launch.AddHours($startupCapHours + $deadlineHours)
    $entrypointKillUtc = $launch.AddHours($startupCapHours + $deadlineHours + $teardownBudgetHours + 0.5)
    $layer3FireUtc = $entrypointKillUtc.AddHours($sigkillGraceHours + $schedulerJitterHours)
    $layer4StopUtc = $layer3FireUtc.AddHours($schedulerJitterHours)
    $plannedCeilingHours = [Math]::Round(($layer4StopUtc - $launch).TotalHours + $schedulerJitterHours, 6)
    $plannedCeilingUtc = $launch.AddHours($plannedCeilingHours)

    if (-not ($internalDeadlineUtc -lt $entrypointKillUtc -and
            $entrypointKillUtc -lt $layer3FireUtc -and
            $layer3FireUtc -lt $layer4StopUtc -and
            $layer4StopUtc -lt $plannedCeilingUtc)) {
        throw 'Cascade schedule invariant violated: strict monotonic layer ordering failed.'
    }

    return [pscustomobject]@{
        LaunchTimeUtc        = $launch
        StartupCapHours      = $startupCapHours
        DeadlineHours        = $deadlineHours
        TeardownBudgetHours  = $teardownBudgetHours
        SigkillGraceHours    = $sigkillGraceHours
        SchedulerJitterHours = $schedulerJitterHours
        InternalDeadlineUtc  = $internalDeadlineUtc
        EntrypointKillUtc    = $entrypointKillUtc
        Layer3FireUtc        = $layer3FireUtc
        Layer4StopUtc        = $layer4StopUtc
        PlannedCeilingHours  = $plannedCeilingHours
    }
}

$script:RunnerLinuxSidecarSkus = @('Standard_B2s', 'Standard_B2ats_v2', 'Standard_D2s_v5', 'Standard_D2as_v6')

function Select-RunnerLiveVmPriceItem {
<#
.SYNOPSIS
Selects the matching primary-region USD Consumption retail price item for a VM SKU by OS.

.PARAMETER Items
Array of item dictionaries returned by the Azure Retail Prices API.

.PARAMETER IsLinux
When set, selects a non-Windows (Linux) PAYG meter; otherwise selects a Windows PAYG meter.
#>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [object[]]$Items = @(),

        [switch]$IsLinux
    )

    if ($null -eq $Items -or $Items.Count -eq 0) {
        return $null
    }

    return @($Items | Where-Object {
        if ($null -eq $_) { return $false }
        $currency = [string]$_['currencyCode']
        $isPrimary = [bool]$_['isPrimaryMeterRegion']
        $skuName = [string]$_['skuName']
        $productName = [string]$_['productName']
        $osMatch = if ($IsLinux) {
            $productName -notmatch '(?i)\bWindows\b'
        }
        else {
            $productName -match '(?i)\bWindows\b'
        }
        return ($currency -ceq 'USD' -and $isPrimary -and $skuName -notmatch '(?i)\b(?:Spot|Low Priority)\b' -and $osMatch)
    }) | Select-Object -First 1
}

function Get-RunnerPrices {

<#
.SYNOPSIS
Loads runner and fleet retail meter prices from snapshot, operator overrides, or commercial live API.

.DESCRIPTION
Reads contracts/runner-retail-prices.snapshot.json safely, permits -LivePricing
strictly on commercial cloud (failing closed on usgov/ussec/usnat unless explicit
-OperatorOverrides are supplied), and fails closed on any missing or unknown meter.

.PARAMETER CloudProfile
Target Azure cloud profile (commercial, usgov, ussec, or usnat).

.PARAMETER Region
Target Azure region name (e.g. eastus2, centralus, usgovvirginia).

.PARAMETER RequiredMeters
List of meter keys required for the batch estimate.

.PARAMETER LivePricing
Opt-in live Commercial Retail Prices API query (rejected on non-commercial clouds without overrides).

.PARAMETER SnapshotPath
Optional path to a custom retail-prices snapshot JSON file.

.PARAMETER OperatorOverrides
Optional dictionary of explicit operator meter price overrides.

.PARAMETER HttpRequester
Optional scriptblock hook used to perform HTTP GET requests for live pricing tests.

.PARAMETER NowUtc
Reference UTC timestamp used to evaluate snapshot staleness warnings.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$CloudProfile,

        [Parameter(Mandatory)]
        [ValidatePattern('^[a-z0-9]{2,32}$')]
        [string]$Region,

        [string[]]$RequiredMeters = @(),

        [switch]$LivePricing,

        [string]$SnapshotPath,

        [System.Collections.IDictionary]$OperatorOverrides,

        [scriptblock]$HttpRequester,

        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )

    if ($LivePricing -and $CloudProfile -cne 'commercial' -and ($null -eq $OperatorOverrides -or $OperatorOverrides.Count -eq 0)) {
        throw "LivePricing is permitted only on commercial cloud (got '$CloudProfile' without OperatorOverrides)."
    }

    $snapFile = if (-not [string]::IsNullOrWhiteSpace($SnapshotPath)) {
        $SnapshotPath
    }
    else {
        Join-Path (Get-RunnerRepoRootInternal) 'contracts/runner-retail-prices.snapshot.json'
    }

    $snapshot = Read-RunnerJsonSafe -Path $snapFile
    $snapTs = Test-RunnerIsoUtcTimestampInternal -Value ([string]$snapshot['pricedAtUtc'])
    $warnDays = if ($snapshot.Contains('snapshotWarnDays')) { [int]$snapshot['snapshotWarnDays'] } else { 30 }
    $ageDays = if ($snapTs.Valid) { [int][Math]::Floor(($NowUtc.ToUniversalTime() - $snapTs.ParsedUtc).TotalDays) } else { [int]::MaxValue }
    $staleWarning = ($ageDays -gt $warnDays)

    $snapLookup = @{}
    foreach ($item in @($snapshot['items'])) {
        $k = "$($item['cloud'])|$($item['region'])|$($item['meterKey'])"
        $snapLookup[$k] = $item
    }

    $liveLookup = @{}
    $usedLive = $false
    $liveFallbackReason = $null
    $priceSource = [string]$snapshot['priceSource']
    $pricedAtUtc = [string]$snapshot['pricedAtUtc']

    if ($LivePricing -and $CloudProfile -ceq 'commercial') {
        $metersToQuery = if ($RequiredMeters.Count -gt 0) { @($RequiredMeters) } else { @($snapshot['items'] | Where-Object { $_['cloud'] -ceq 'commercial' } | ForEach-Object { [string]$_['meterKey'] } | Select-Object -Unique) }
        if ($null -ne $HttpRequester) {
            $resp = & $HttpRequester $CloudProfile $Region $metersToQuery
            if ($null -ne $resp) {
                $respItems = if ($resp -is [System.Collections.IDictionary] -and $resp.Contains('Items')) { @($resp['Items']) } elseif ($resp -is [System.Collections.IDictionary] -and $resp.Contains('items')) { @($resp['items']) } else { @($resp) }
                foreach ($li in $respItems) {
                    $mk = [string]$li['meterKey']
                    if (-not [string]::IsNullOrWhiteSpace($mk)) {
                        $liveLookup[$mk] = $li
                    }
                }
                if ($liveLookup.Count -gt 0) {
                    $usedLive = $true
                    $priceSource = 'azure-retail-prices-live'
                    $pricedAtUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
                }
            }
        }
        else {
            $handler = [System.Net.Http.SocketsHttpHandler]::new()
            $handler.SslOptions.EnabledSslProtocols = [System.Security.Authentication.SslProtocols]::Tls12 -bor [System.Security.Authentication.SslProtocols]::Tls13
            $handler.AllowAutoRedirect = $false
            $handler.UseCookies = $false
            $client = [System.Net.Http.HttpClient]::new($handler, $true)
            $client.Timeout = [timespan]::FromSeconds(10)
            try {
                foreach ($mk in $metersToQuery) {
                    if ($liveLookup.ContainsKey($mk)) { continue }
                    if ($mk -match '\Avm:(Standard_[A-Za-z0-9_]{2,40})\z') {
                        $sku = $Matches[1]
                        $safeRegion = $Region.Replace("'", "''")
                        $filter = "priceType eq 'Consumption' and serviceName eq 'Virtual Machines' and armSkuName eq '$sku' and armRegionName eq '$safeRegion'"
                        $url = "https://prices.azure.com/api/retail/prices?api-version=2023-01-01-preview&currencyCode='USD'&meterRegion='primary'&`$filter=$([Uri]::EscapeDataString($filter))"
                        $respMsg = $client.GetAsync($url).GetAwaiter().GetResult()
                        if ([int]$respMsg.StatusCode -eq 200) {
                            $body = $respMsg.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                            $parsed = Read-RunnerJsonSafe -RawText $body
                            $isLinuxSku = ($sku -in $script:RunnerLinuxSidecarSkus)
                            $hit = Select-RunnerLiveVmPriceItem -Items @($parsed['Items']) -IsLinux:$isLinuxSku
                            if ($null -ne $hit) {
                                $liveLookup[$mk] = [ordered]@{
                                    meterKey    = $mk
                                    unit        = [string]$hit['unitOfMeasure']
                                    retailPrice = ConvertTo-RunnerDecimalInternal $hit['retailPrice']
                                    region      = $Region
                                }
                                $usedLive = $true
                            }
                            else {
                                $liveFallbackReason = "No matching live price item returned for '$mk' (os=$(if ($isLinuxSku) { 'linux' } else { 'windows' }))."
                                Write-Warning "Get-RunnerPrices: $liveFallbackReason Falling back to snapshot."
                            }
                        }
                        else {
                            $liveFallbackReason = "Live retail pricing returned HTTP $([int]$respMsg.StatusCode) for '$mk'."
                            Write-Warning "Get-RunnerPrices: $liveFallbackReason Falling back to snapshot."
                        }
                    }
                }
                if ($usedLive) {
                    $priceSource = 'azure-retail-prices-live'
                    $pricedAtUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
                }
            }
            catch {
                # Fail over to snapshot only on commercial if live query unavailable
                $liveLookup.Clear()
                $usedLive = $false
                $liveFallbackReason = "Live retail pricing request failed: $($_.Exception.Message)"
                Write-Warning "Get-RunnerPrices: $liveFallbackReason Falling back to snapshot."
            }
            finally {
                $client.Dispose()
            }
        }
    }

    $resolved = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $metersToResolve = if ($RequiredMeters.Count -gt 0) {
        @($RequiredMeters | Select-Object -Unique)
    }
    else {
        @($snapshot['items'] | Where-Object { [string]$_['cloud'] -ceq $CloudProfile -and ([string]$_['region'] -ceq $Region -or ($CloudProfile -ceq 'commercial' -and [string]$_['region'] -ceq 'Global')) } | ForEach-Object { [string]$_['meterKey'] } | Select-Object -Unique)
    }

    if ($null -ne $OperatorOverrides) {
        foreach ($ok in $OperatorOverrides.Keys) {
            if ($metersToResolve -notcontains [string]$ok) {
                $metersToResolve += [string]$ok
            }
        }
    }

    $missingMeters = [System.Collections.Generic.List[string]]::new()
    foreach ($mk in $metersToResolve) {
        if ($null -ne $OperatorOverrides -and $OperatorOverrides.Contains($mk)) {
            $ov = $OperatorOverrides[$mk]
            $ovPrice = if ($ov -is [System.Collections.IDictionary]) { ConvertTo-RunnerDecimalInternal $ov['retailPrice'] } else { ConvertTo-RunnerDecimalInternal $ov }
            $ovUnit = if ($ov -is [System.Collections.IDictionary] -and $ov.Contains('unit')) { [string]$ov['unit'] } else { '1 Unit' }
            if ($ovPrice -lt 0 -or $ovPrice -gt 100000) {
                throw "Operator override price for '$mk' out of bounds: $ovPrice"
            }
            $resolved[$mk] = [ordered]@{
                meterKey    = $mk
                unit        = $ovUnit
                retailPrice = $ovPrice
                region      = $Region
                source      = 'operator-override'
            }
            continue
        }

        if ($liveLookup.ContainsKey($mk)) {
            $li = $liveLookup[$mk]
            $lp = ConvertTo-RunnerDecimalInternal $li['retailPrice']
            if ($lp -lt 0 -or $lp -gt 100000) {
                throw "Live price for '$mk' out of bounds: $lp"
            }
            $resolved[$mk] = [ordered]@{
                meterKey    = $mk
                unit        = [string]$li['unit']
                retailPrice = $lp
                region      = if ($li.Contains('region')) { [string]$li['region'] } else { $Region }
                source      = 'azure-retail-prices-live'
            }
            continue
        }

        $exactKey = "$CloudProfile|$Region|$mk"
        $globalKey = "$CloudProfile|Global|$mk"
        $hit = if ($snapLookup.ContainsKey($exactKey)) {
            $snapLookup[$exactKey]
        }
        elseif ($CloudProfile -ceq 'commercial' -and $snapLookup.ContainsKey($globalKey)) {
            $snapLookup[$globalKey]
        }
        else {
            $null
        }

        if ($null -eq $hit) {
            $missingMeters.Add($mk)
            continue
        }

        $rp = [decimal]::Parse([string]$hit['retailPrice'], [System.Globalization.CultureInfo]::InvariantCulture)
        if ($rp -lt 0 -or $rp -gt 100000) {
            throw "Snapshot price for '$mk' out of bounds: $rp"
        }
        $resolved[$mk] = [ordered]@{
            meterKey    = $mk
            unit        = [string]$hit['unit']
            retailPrice = $rp
            region      = [string]$hit['region']
            source      = [string]$snapshot['priceSource']
        }
    }

    if ($missingMeters.Count -gt 0) {
        throw "Unknown or unpriced meter(s) for cloud '$CloudProfile' region '$Region' (fail-closed): $($missingMeters -join ', ')"
    }

    return [pscustomobject]@{
        CloudProfile       = $CloudProfile
        Region             = $Region
        PriceSource        = $priceSource
        PricedAtUtc        = $pricedAtUtc
        AgeDays            = $ageDays
        StaleWarning       = $staleWarning
        UsedLive           = $usedLive
        LiveFallbackReason = $liveFallbackReason
        Items              = $resolved
    }
}

function Get-RunnerBatchCostEstimate {

<#
.SYNOPSIS
Computes a complete 7-category written-batch-cost-estimate/v1 ceiling for a batch.

.DESCRIPTION
Prices driver fleet, sidecar VM, detached ACI runner, networking and registry,
automation and standing guard storage, monitoring and overrun buffers (using the
D_fire overrun tail, Log Analytics ingestion, and 72-hour preserve-and-alert disk
contingency), and optional SUT estimate. Sets runnerMaxUsd on detached-aci groups
only and fails closed on any unknown or unpriced meter.

.PARAMETER BatchConfig
Batch configuration dictionary containing executionMode, cloudProfile, and groups.

.PARAMETER PriceData
Price data returned by Get-RunnerPrices (or a dictionary of meter definitions).

.PARAMETER ExternalPricingSidecar
Optional additive external pricing sidecar audit metadata dictionary.

.PARAMETER SutEstimateUsd
Optional separate SUT ceiling estimate in USD from FederalAVD deploy cost estimation.

.PARAMETER EstimatedLogGb
Estimated Log Analytics ingestion volume in GB (defaults to 1.55 GB).
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$BatchConfig,

        [Parameter(Mandatory)]
        $PriceData,

        [System.Collections.IDictionary]$ExternalPricingSidecar,

        [decimal]$SutEstimateUsd = 0,

        [decimal]$EstimatedLogGb = 1.55
    )

    $SutEstimateUsd = ConvertTo-RunnerDecimalInternal $SutEstimateUsd
    $EstimatedLogGb = ConvertTo-RunnerDecimalInternal $EstimatedLogGb
    if ($SutEstimateUsd -lt 0 -or $EstimatedLogGb -lt 0) {
        throw 'SutEstimateUsd and EstimatedLogGb must be non-negative.'
    }

    $priceSource = if ($PriceData -is [System.Collections.IDictionary] -and $PriceData.Contains('PriceSource')) {
        [string]$PriceData['PriceSource']
    }
    elseif ($null -ne $PriceData.PSObject.Properties['PriceSource']) {
        [string]$PriceData.PriceSource
    }
    else {
        'azure-retail-prices-snapshot'
    }

    $pricedAtUtc = if ($PriceData -is [System.Collections.IDictionary] -and $PriceData.Contains('PricedAtUtc')) {
        [string]$PriceData['PricedAtUtc']
    }
    elseif ($null -ne $PriceData.PSObject.Properties['PricedAtUtc']) {
        [string]$PriceData.PricedAtUtc
    }
    else {
        [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    }

    $isRegionPriceMap = $false
    $singlePriceRegion = ''
    $itemsMap = $null

    if ($PriceData -is [System.Collections.IDictionary]) {
        if ($PriceData.Contains('Items')) {
            $itemsMap = $PriceData['Items']
            if ($PriceData.Contains('Region')) {
                $singlePriceRegion = [string]$PriceData['Region']
            }
        }
        else {
            $hasMeterLikeKeys = $false
            $hasNestedRegionEntries = $false
            foreach ($k in $PriceData.Keys) {
                $ks = [string]$k
                if ($ks.Contains(':')) {
                    $hasMeterLikeKeys = $true
                    break
                }
                $v = $PriceData[$k]
                if ($v -is [System.Collections.IDictionary] -or ($null -ne $v -and $null -ne $v.PSObject.Properties['Items'])) {
                    $hasNestedRegionEntries = $true
                }
            }
            if (-not $hasMeterLikeKeys -and $hasNestedRegionEntries) {
                $isRegionPriceMap = $true
            }
            else {
                $itemsMap = $PriceData
            }
        }
    }
    elseif ($null -ne $PriceData.PSObject.Properties['Items']) {
        $itemsMap = $PriceData.Items
        if ($null -ne $PriceData.PSObject.Properties['Region']) {
            $singlePriceRegion = [string]$PriceData.Region
        }
    }
    else {
        throw 'Invalid PriceData supplied to Get-RunnerBatchCostEstimate.'
    }

    $resolveItemsForRegion = {
        param([string]$TargetRegion)
        if ($isRegionPriceMap) {
            $matchedKey = $null
            foreach ($rk in $PriceData.Keys) {
                if ([string]$rk -ieq $TargetRegion) {
                    $matchedKey = $rk
                    break
                }
            }
            if ($null -eq $matchedKey) {
                throw "PriceData does not contain pricing for group region '$TargetRegion' (fail-closed)."
            }
            $regEntry = $PriceData[$matchedKey]
            if ($regEntry -is [System.Collections.IDictionary] -and $regEntry.Contains('Items')) {
                if ($regEntry.Contains('Region') -and -not [string]::IsNullOrWhiteSpace([string]$regEntry['Region']) -and ([string]$regEntry['Region'] -ine $TargetRegion)) {
                    throw "PriceData entry region '$($regEntry['Region'])' mismatches group region '$TargetRegion' (fail-closed)."
                }
                return $regEntry['Items']
            }
            elseif ($null -ne $regEntry -and $null -ne $regEntry.PSObject.Properties['Items']) {
                if ($null -ne $regEntry.PSObject.Properties['Region'] -and -not [string]::IsNullOrWhiteSpace([string]$regEntry.Region) -and ([string]$regEntry.Region -ine $TargetRegion)) {
                    throw "PriceData entry region '$($regEntry.Region)' mismatches group region '$TargetRegion' (fail-closed)."
                }
                return $regEntry.Items
            }
            elseif ($regEntry -is [System.Collections.IDictionary]) {
                return $regEntry
            }
            throw "Invalid region PriceData entry for '$TargetRegion'."
        }
        if (-not [string]::IsNullOrWhiteSpace($singlePriceRegion) -and ($singlePriceRegion -ine $TargetRegion)) {
            throw "Group region '$TargetRegion' does not match PriceData region '$singlePriceRegion' (fail-closed)."
        }
        return $itemsMap
    }

    $getMeter = {
        param([string]$MeterKey, [string]$TargetRegion = '', $RegionItems = $null)
        $mapToUse = if ($null -ne $RegionItems) { $RegionItems } else { $itemsMap }
        if ($null -eq $mapToUse -or -not $mapToUse.Contains($MeterKey)) {
            throw "Unknown or unpriced meter '$MeterKey' (fail-closed)."
        }
        $entry = $mapToUse[$MeterKey]
        if ($entry -is [System.Collections.IDictionary]) {
            $entryRegion = if ($entry.Contains('region')) { [string]$entry['region'] } else { 'Global' }
            if (-not [string]::IsNullOrWhiteSpace($TargetRegion) -and -not [string]::IsNullOrWhiteSpace($entryRegion) -and ($entryRegion -ine 'Global') -and ($entryRegion -ine $TargetRegion)) {
                throw "Meter '$MeterKey' region '$entryRegion' does not match group region '$TargetRegion' (fail-closed)."
            }
            return [pscustomobject]@{
                MeterKey    = $MeterKey
                Unit        = [string]$entry['unit']
                RetailPrice = ConvertTo-RunnerDecimalInternal $entry['retailPrice']
                Region      = $entryRegion
                Source      = if ($entry.Contains('source')) { [string]$entry['source'] } else { $priceSource }
            }
        }
        return [pscustomobject]@{
            MeterKey    = $MeterKey
            Unit        = '1 Unit'
            RetailPrice = ConvertTo-RunnerDecimalInternal $entry
            Region      = 'Global'
            Source      = $priceSource
        }
    }

    $execMode = [string]$BatchConfig['executionMode']
    $hasLifecycleChain = ($BatchConfig.Contains('lifecycleChain') -and $null -ne $BatchConfig['lifecycleChain'])
    $groups = @($BatchConfig['groups'])
    if ($groups.Count -eq 0) {
        throw 'BatchConfig must contain at least one group.'
    }

    $lines = [System.Collections.Generic.List[object]]::new()
    $driverFleetRaw = [decimal]0
    $sidecarRaw = [decimal]0
    $detachedRunnerRaw = [decimal]0
    $networkingRaw = [decimal]0
    $automationGuardRaw = [decimal]0
    $monitoringOverrunRaw = [decimal]0
    $totalPlannedHours = [decimal]0
    $totalDriverVms = [decimal]0
    $totalSidecarVms = [decimal]0
    $firstRegion = [string]$groups[0]['region']
    $firstRegionItems = & $resolveItemsForRegion $firstRegion

    foreach ($g in $groups) {
        $region = [string]$g['region']
        $regItems = & $resolveItemsForRegion $region
        $sched = Get-RunnerCascadeSchedule -EstimatedHours ([double]$g['estimatedHours'])
        $plannedHours = ConvertTo-RunnerDecimalInternal $sched.PlannedCeilingHours
        $totalPlannedHours += $plannedHours

        $tp = $g['trialParams']
        $driverSku = [string]$tp['driverVmSku']
        $driverCount = ConvertTo-RunnerDecimalInternal $tp['driverCount']
        $totalDriverVms += $driverCount

        $drvVmMeter = & $getMeter "vm:$driverSku" $region $regItems
        $drvVmSub = [Math]::Round($driverCount * $plannedHours * $drvVmMeter.RetailPrice, 4)
        $driverFleetRaw += $drvVmSub
        $lines.Add([ordered]@{
            meterKey    = $drvVmMeter.MeterKey
            category    = 'driver-fleet'
            region      = $region
            quantity    = $driverCount
            hours       = [double]$plannedHours
            unit        = $drvVmMeter.Unit
            unitPrice   = [double]$drvVmMeter.RetailPrice
            subtotalUsd = [double][Math]::Round($drvVmSub, 2)
            source      = $drvVmMeter.Source
        })

        $p10Meter = & $getMeter 'disk:P10_LRS' $region $regItems
        $p10Hourly = $p10Meter.RetailPrice / [decimal]744
        $p10Sub = [Math]::Round($driverCount * $plannedHours * $p10Hourly, 4)
        $driverFleetRaw += $p10Sub
        $lines.Add([ordered]@{
            meterKey    = $p10Meter.MeterKey
            category    = 'driver-fleet'
            region      = $region
            quantity    = $driverCount
            hours       = [double]$plannedHours
            unit        = $p10Meter.Unit
            unitPrice   = [double]$p10Meter.RetailPrice
            subtotalUsd = [double][Math]::Round($p10Sub, 2)
            source      = $p10Meter.Source
        })

        $sidecarHourly = [decimal]0
        if ([bool]$tp['requiresSidecar']) {
            $totalSidecarVms += [decimal]1
            $sidecarSku = if ($tp.Contains('sidecarVmSku') -and -not [string]::IsNullOrWhiteSpace([string]$tp['sidecarVmSku'])) {
                [string]$tp['sidecarVmSku']
            }
            else {
                'Standard_B2s'
            }
            $scVmMeter = & $getMeter "vm:$sidecarSku" $region $regItems
            $sidecarHourly = $scVmMeter.RetailPrice
            $scVmSub = [Math]::Round($plannedHours * $scVmMeter.RetailPrice, 4)
            $sidecarRaw += $scVmSub
            $lines.Add([ordered]@{
                meterKey    = $scVmMeter.MeterKey
                category    = 'sidecar'
                region      = $region
                quantity    = 1
                hours       = [double]$plannedHours
                unit        = $scVmMeter.Unit
                unitPrice   = [double]$scVmMeter.RetailPrice
                subtotalUsd = [double][Math]::Round($scVmSub, 2)
                source      = $scVmMeter.Source
            })

            $e10Meter = & $getMeter 'disk:E10_LRS' $region $regItems
            $e10Hourly = $e10Meter.RetailPrice / [decimal]744
            $e10Sub = [Math]::Round($plannedHours * $e10Hourly, 4)
            $sidecarRaw += $e10Sub
            $lines.Add([ordered]@{
                meterKey    = $e10Meter.MeterKey
                category    = 'sidecar'
                region      = $region
                quantity    = 1
                hours       = [double]$plannedHours
                unit        = $e10Meter.Unit
                unitPrice   = [double]$e10Meter.RetailPrice
                subtotalUsd = [double][Math]::Round($e10Sub, 2)
                source      = $e10Meter.Source
            })
        }

        $aciHourly = [decimal]0
        if ($execMode -ceq 'detached-aci') {
            $aciCpuMeter = & $getMeter 'aci:vCpuHour' $region $regItems
            $aciMemMeter = & $getMeter 'aci:MemoryGiBHour' $region $regItems
            $aciHourly = $aciCpuMeter.RetailPrice + ([decimal]2 * $aciMemMeter.RetailPrice)
            $aciCpuSub = [Math]::Round($plannedHours * $aciCpuMeter.RetailPrice, 4)
            $aciMemSub = [Math]::Round(([decimal]2 * $plannedHours) * $aciMemMeter.RetailPrice, 4)
            $groupRunnerMax = [Math]::Round($aciCpuSub + $aciMemSub, 2, [System.MidpointRounding]::AwayFromZero)
            $detachedRunnerRaw += ($aciCpuSub + $aciMemSub)

            if ($g -is [System.Collections.IDictionary]) {
                $g['runnerMaxUsd'] = [double]$groupRunnerMax
            }
            else {
                $g | Add-Member -NotePropertyName 'runnerMaxUsd' -NotePropertyValue ([double]$groupRunnerMax) -Force
            }

            $lines.Add([ordered]@{
                meterKey    = $aciCpuMeter.MeterKey
                category    = 'detached-runner'
                region      = $region
                quantity    = 1
                hours       = [double]$plannedHours
                unit        = $aciCpuMeter.Unit
                unitPrice   = [double]$aciCpuMeter.RetailPrice
                subtotalUsd = [double][Math]::Round($aciCpuSub, 2)
                source      = $aciCpuMeter.Source
            })
            $lines.Add([ordered]@{
                meterKey    = $aciMemMeter.MeterKey
                category    = 'detached-runner'
                region      = $region
                quantity    = 2
                hours       = [double]$plannedHours
                unit        = $aciMemMeter.Unit
                unitPrice   = [double]$aciMemMeter.RetailPrice
                subtotalUsd = [double][Math]::Round($aciMemSub, 2)
                source      = $aciMemMeter.Source
            })
        }

        $overrunHours = ConvertTo-RunnerDecimalInternal ([Math]::Max(0.25, [Math]::Round($sched.PlannedCeilingHours - ($sched.Layer3FireUtc - $sched.LaunchTimeUtc).TotalHours, 4)))
        $groupActiveHourly = ($driverCount * $drvVmMeter.RetailPrice) + $sidecarHourly + $aciHourly
        $monitoringOverrunRaw += ($overrunHours * $groupActiveHourly)
    }

    # DetachedAci-only networking, registry, and automation meters
    $natMeter = $null
    $peMeter = $null
    $peCount = [decimal]2
    if ($execMode -ceq 'detached-aci') {
        $natMeter = & $getMeter 'natGateway:Standard' $firstRegion $firstRegionItems
        $natSub = [Math]::Round($totalPlannedHours * $natMeter.RetailPrice, 4)
        $networkingRaw += $natSub
        $lines.Add([ordered]@{
            meterKey    = $natMeter.MeterKey
            category    = 'networking-registry'
            region      = $natMeter.Region
            quantity    = 1
            hours       = [double]$totalPlannedHours
            unit        = $natMeter.Unit
            unitPrice   = [double]$natMeter.RetailPrice
            subtotalUsd = [double][Math]::Round($natSub, 2, [System.MidpointRounding]::AwayFromZero)
            source      = $natMeter.Source
        })

        $natDataMeter = & $getMeter 'natGateway:DataProcessed' $firstRegion $firstRegionItems
        $natDataGb = if ($hasLifecycleChain) { [decimal](4 * $groups.Count) } else { [decimal](2 * $groups.Count) }
        $natDataSub = [Math]::Round($natDataGb * $natDataMeter.RetailPrice, 4)
        $networkingRaw += $natDataSub
        $lines.Add([ordered]@{
            meterKey    = $natDataMeter.MeterKey
            category    = 'networking-registry'
            region      = $natDataMeter.Region
            quantity    = [double]$natDataGb
            hours       = [double]$totalPlannedHours
            unit        = $natDataMeter.Unit
            unitPrice   = [double]$natDataMeter.RetailPrice
            subtotalUsd = [double][Math]::Round($natDataSub, 2, [System.MidpointRounding]::AwayFromZero)
            source      = $natDataMeter.Source
        })

        $peMeter = & $getMeter 'privateEndpoint:Standard' $firstRegion $firstRegionItems
        $peCount = if ($hasLifecycleChain) { [decimal]4 } else { [decimal]2 }
        $peSub = [Math]::Round(($peCount * $totalPlannedHours) * $peMeter.RetailPrice, 4)
        $networkingRaw += $peSub
        $lines.Add([ordered]@{
            meterKey    = $peMeter.MeterKey
            category    = 'networking-registry'
            region      = $peMeter.Region
            quantity    = [double]$peCount
            hours       = [double]$totalPlannedHours
            unit        = $peMeter.Unit
            unitPrice   = [double]$peMeter.RetailPrice
            subtotalUsd = [double][Math]::Round($peSub, 2, [System.MidpointRounding]::AwayFromZero)
            source      = $peMeter.Source
        })

        $peDataMeter = & $getMeter 'privateEndpoint:DataProcessed' $firstRegion $firstRegionItems
        $peDataGb = if ($hasLifecycleChain) { [decimal](2 * $groups.Count) } else { [decimal](1 * $groups.Count) }
        $peDataSub = [Math]::Round($peDataGb * $peDataMeter.RetailPrice, 4)
        $networkingRaw += $peDataSub
        $lines.Add([ordered]@{
            meterKey    = $peDataMeter.MeterKey
            category    = 'networking-registry'
            region      = $peDataMeter.Region
            quantity    = [double]$peDataGb
            hours       = [double]$totalPlannedHours
            unit        = $peDataMeter.Unit
            unitPrice   = [double]$peDataMeter.RetailPrice
            subtotalUsd = [double][Math]::Round($peDataSub, 2, [System.MidpointRounding]::AwayFromZero)
            source      = $peDataMeter.Source
        })

        $dnsZoneMeter = & $getMeter 'privateDnsZone:Zone' $firstRegion $firstRegionItems
        $dnsZoneSub = [Math]::Round(([Math]::Max([decimal]1, $totalPlannedHours / [decimal]24) / [decimal]31) * $dnsZoneMeter.RetailPrice, 4)
        $networkingRaw += $dnsZoneSub
        $lines.Add([ordered]@{
            meterKey    = $dnsZoneMeter.MeterKey
            category    = 'networking-registry'
            region      = $dnsZoneMeter.Region
            quantity    = 1
            hours       = [double]$totalPlannedHours
            unit        = $dnsZoneMeter.Unit
            unitPrice   = [double]$dnsZoneMeter.RetailPrice
            subtotalUsd = [double][Math]::Round($dnsZoneSub, 2, [System.MidpointRounding]::AwayFromZero)
            source      = $dnsZoneMeter.Source
        })

        $dnsQueryMeter = & $getMeter 'privateDns:Queries' $firstRegion $firstRegionItems
        $dnsQueryM = [decimal]0.1 * [decimal]$groups.Count
        $dnsQuerySub = [Math]::Round($dnsQueryM * $dnsQueryMeter.RetailPrice, 4)
        $networkingRaw += $dnsQuerySub
        $lines.Add([ordered]@{
            meterKey    = $dnsQueryMeter.MeterKey
            category    = 'networking-registry'
            region      = $dnsQueryMeter.Region
            quantity    = [double]$dnsQueryM
            hours       = [double]$totalPlannedHours
            unit        = $dnsQueryMeter.Unit
            unitPrice   = [double]$dnsQueryMeter.RetailPrice
            subtotalUsd = [double][Math]::Round($dnsQuerySub, 2, [System.MidpointRounding]::AwayFromZero)
            source      = $dnsQueryMeter.Source
        })

        $acrDailyMeter = & $getMeter 'acr:StandardDaily' $firstRegion $firstRegionItems
        $acrDays = [decimal][Math]::Max(1, [Math]::Ceiling([double]$totalPlannedHours / 24.0))
        $acrDailySub = [Math]::Round($acrDays * $acrDailyMeter.RetailPrice, 4)
        $networkingRaw += $acrDailySub
        $lines.Add([ordered]@{
            meterKey    = $acrDailyMeter.MeterKey
            category    = 'networking-registry'
            region      = $acrDailyMeter.Region
            quantity    = [double]$acrDays
            hours       = [double]$totalPlannedHours
            unit        = $acrDailyMeter.Unit
            unitPrice   = [double]$acrDailyMeter.RetailPrice
            subtotalUsd = [double][Math]::Round($acrDailySub, 2)
            source      = $acrDailyMeter.Source
        })

        $acrXferMeter = & $getMeter 'acr:DataTransferGb' $firstRegion $firstRegionItems
        $acrGb = [decimal](1 * $groups.Count)
        $acrXferSub = [Math]::Round($acrGb * $acrXferMeter.RetailPrice, 4)
        $networkingRaw += $acrXferSub
        $lines.Add([ordered]@{
            meterKey    = $acrXferMeter.MeterKey
            category    = 'networking-registry'
            region      = $acrXferMeter.Region
            quantity    = [double]$acrGb
            hours       = [double]$totalPlannedHours
            unit        = $acrXferMeter.Unit
            unitPrice   = [double]$acrXferMeter.RetailPrice
            subtotalUsd = [double][Math]::Round($acrXferSub, 2)
            source      = $acrXferMeter.Source
        })

        $autoMeter = & $getMeter 'automation:JobMinuteOverage' $firstRegion $firstRegionItems
        $autoMins = [decimal](10 * $groups.Count)
        $autoSub = [Math]::Round($autoMins * $autoMeter.RetailPrice, 4)
        $automationGuardRaw += $autoSub
        $lines.Add([ordered]@{
            meterKey    = $autoMeter.MeterKey
            category    = 'automation-guard'
            region      = $autoMeter.Region
            quantity    = [double]$autoMins
            hours       = [double]$totalPlannedHours
            unit        = $autoMeter.Unit
            unitPrice   = [double]$autoMeter.RetailPrice
            subtotalUsd = [double][Math]::Round($autoSub, 2)
            source      = $autoMeter.Source
        })
    }

    # Guard Storage priced for 30d soft-delete/versioning overhead + 90d lifecycle retention horizon
    $guardStorageMeter = & $getMeter 'storage:StandardLrsGbMonth' $firstRegion $firstRegionItems
    $guardBaseGb = if ($hasLifecycleChain) { [decimal]12 } else { [decimal]10 }
    $guardSoftDeleteGb = [decimal]2
    $guardGb = $guardBaseGb + $guardSoftDeleteGb
    $guardRetentionHours = [Math]::Max($totalPlannedHours, [decimal]2160)
    $guardStorageSub = [Math]::Round($guardGb * ($guardRetentionHours / [decimal]744) * $guardStorageMeter.RetailPrice, 4)
    $automationGuardRaw += $guardStorageSub
    $lines.Add([ordered]@{
        meterKey    = $guardStorageMeter.MeterKey
        category    = 'automation-guard'
        region      = $firstRegion
        quantity    = [double]$guardGb
        hours       = [double]$guardRetentionHours
        unit        = $guardStorageMeter.Unit
        unitPrice   = [double]$guardStorageMeter.RetailPrice
        subtotalUsd = [double][Math]::Round($guardStorageSub, 2)
        source      = $guardStorageMeter.Source
    })

    $blobOpsMeter = & $getMeter 'storage:BlobWriteOps10k' $firstRegion $firstRegionItems
    $blobOpsQty = if ($hasLifecycleChain) { [decimal](3 * $groups.Count) } else { [decimal](2 * $groups.Count) }
    $blobOpsSub = [Math]::Round($blobOpsQty * $blobOpsMeter.RetailPrice, 4)
    $automationGuardRaw += $blobOpsSub
    $lines.Add([ordered]@{
        meterKey    = $blobOpsMeter.MeterKey
        category    = 'automation-guard'
        region      = $firstRegion
        quantity    = [double]$blobOpsQty
        hours       = [double]$totalPlannedHours
        unit        = $blobOpsMeter.Unit
        unitPrice   = [double]$blobOpsMeter.RetailPrice
        subtotalUsd = [double][Math]::Round($blobOpsSub, 2)
        source      = $blobOpsMeter.Source
    })

    # Monitoring ingestion + preserve-and-alert standing disk/resource contingency (72h)
    $laMeter = & $getMeter 'logAnalytics:PerGB2018' $firstRegion $firstRegionItems
    $laSub = [Math]::Round($EstimatedLogGb * $laMeter.RetailPrice, 4)
    $monitoringOverrunRaw += $laSub
    $lines.Add([ordered]@{
        meterKey    = $laMeter.MeterKey
        category    = 'monitoring-overrun'
        region      = $firstRegion
        quantity    = [double]$EstimatedLogGb
        hours       = [double]$totalPlannedHours
        unit        = $laMeter.Unit
        unitPrice   = [double]$laMeter.RetailPrice
        subtotalUsd = [double][Math]::Round($laSub, 2)
        source      = $laMeter.Source
    })

    $p10Base = & $getMeter 'disk:P10_LRS' $firstRegion $firstRegionItems
    $contingencyRatio = [decimal]72 / [decimal]744
    $preserveContingency = ($totalDriverVms * $p10Base.RetailPrice * $contingencyRatio) + ($guardGb * $guardStorageMeter.RetailPrice * $contingencyRatio)
    if ($totalSidecarVms -gt 0) {
        $e10Base = & $getMeter 'disk:E10_LRS' $firstRegion $firstRegionItems
        $preserveContingency += ($totalSidecarVms * $e10Base.RetailPrice * $contingencyRatio)
    }
    if ($hasLifecycleChain) {
        $chainedSutDisks = [decimal]3
        $preserveContingency += ($chainedSutDisks * $p10Base.RetailPrice * $contingencyRatio)
        if ($execMode -ceq 'detached-aci' -and $null -ne $natMeter -and $null -ne $peMeter) {
            $preserveContingency += ([decimal]72 * ($natMeter.RetailPrice + ($peCount * $peMeter.RetailPrice)))
        }
    }
    $monitoringOverrunRaw += $preserveContingency

    $driverFleetUsd = [Math]::Round($driverFleetRaw, 2, [System.MidpointRounding]::AwayFromZero)
    $sidecarUsd = [Math]::Round($sidecarRaw, 2, [System.MidpointRounding]::AwayFromZero)
    $detachedRunnerUsd = [Math]::Round($detachedRunnerRaw, 2, [System.MidpointRounding]::AwayFromZero)
    $networkingAndRegistryUsd = [Math]::Round($networkingRaw, 2, [System.MidpointRounding]::AwayFromZero)
    $automationAndStandingGuardUsd = [Math]::Round($automationGuardRaw, 2, [System.MidpointRounding]::AwayFromZero)
    $monitoringAndOverrunUsd = [Math]::Round($monitoringOverrunRaw, 2, [System.MidpointRounding]::AwayFromZero)
    $sutRounded = [Math]::Round($SutEstimateUsd, 2, [System.MidpointRounding]::AwayFromZero)

    if ($sutRounded -gt 0) {
        $lines.Add([ordered]@{
            meterKey    = 'sut:writtenCostEstimate'
            category    = 'sut'
            region      = $firstRegion
            quantity    = 1
            hours       = [double]$totalPlannedHours
            unit        = '1 Batch'
            unitPrice   = [double]$sutRounded
            subtotalUsd = [double]$sutRounded
            source      = 'federalavd-sut-estimate'
        })
    }

    $totalCeilingUsd = [Math]::Round(
        $driverFleetUsd +
        $sidecarUsd +
        $detachedRunnerUsd +
        $networkingAndRegistryUsd +
        $automationAndStandingGuardUsd +
        $monitoringAndOverrunUsd +
        $sutRounded,
        2,
        [System.MidpointRounding]::AwayFromZero
    )
    if ($totalCeilingUsd -le 0) {
        $totalCeilingUsd = [decimal]0.01
    }

    $written = [ordered]@{
        schema                        = 'written-batch-cost-estimate/v1'
        currency                      = 'USD'
        pricedAtUtc                   = $pricedAtUtc
        priceSource                   = $priceSource
        driverFleetUsd                = [double]$driverFleetUsd
        sidecarUsd                    = [double]$sidecarUsd
        detachedRunnerUsd             = [double]$detachedRunnerUsd
        networkingAndRegistryUsd      = [double]$networkingAndRegistryUsd
        automationAndStandingGuardUsd = [double]$automationAndStandingGuardUsd
        monitoringAndOverrunUsd       = [double]$monitoringAndOverrunUsd
        sutEstimateUsd                = [double]$sutRounded
        totalCeilingUsd               = [double]$totalCeilingUsd
        lines                         = $lines.ToArray()
    }

    if ($BatchConfig.Contains('lifecycleChain') -and $BatchConfig['lifecycleChain'] -is [System.Collections.IDictionary] -and $BatchConfig['lifecycleChain'].Contains('sutEstimateDigest')) {
        $written['sutEstimateDigest'] = [string]$BatchConfig['lifecycleChain']['sutEstimateDigest']
    }

    if ($null -ne $ExternalPricingSidecar) {
        foreach ($reqSidecar in @('tool', 'digest', 'estimatedUsd', 'currency')) {
            if (-not $ExternalPricingSidecar.Contains($reqSidecar)) {
                throw "ExternalPricingSidecar missing required property '$reqSidecar'."
            }
        }
        $BatchConfig['externalPricingSidecar'] = Copy-RunnerJsonValueInternal -Value $ExternalPricingSidecar
    }

    $BatchConfig['writtenCostEstimate'] = $written
    return $written
}

function New-RunnerApprovalRecord {

<#
.SYNOPSIS
Creates and validates a single-use, operator-bound avd-benchmark-approval/v1 record.

.DESCRIPTION
Validates operator GUID, exact go batch phrase (rejecting bare 'go'), approved
USD ceiling coverage, computes canonical BatchHash and BatchEstimateDigest, emits
a 32-byte cryptographic hex nonce, and schema-validates against approval.schema.json.

.PARAMETER BatchConfig
Batch configuration dictionary conforming to benchmark-batch/v1.

.PARAMETER OperatorObjectId
Entra ID object GUID of the approving operator.

.PARAMETER GoBatchRef
Exact approval phrase matching 'go batch <batchId> $<amount>'.

.PARAMETER ApprovedUsd
Approved spend ceiling in USD (>= writtenCostEstimate.totalCeilingUsd).

.PARAMETER ExpiresInHours
Approval validity window in hours (default 24).

.PARAMETER NowUtc
Reference UTC timestamp for issuedAtUtc and expiresAtUtc calculation.

.PARAMETER ManifestSchema
Optional manifest schema identifier (benchmark-batch/v1 or sandbox-queue-batch/v1). Defaults to BatchConfig.schema when present, or benchmark-batch/v1.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$BatchConfig,

        [Parameter(Mandatory)]
        [string]$OperatorObjectId,

        [Parameter(Mandatory)]
        [string]$GoBatchRef,

        [Parameter(Mandatory)]
        [decimal]$ApprovedUsd,

        [int]$ExpiresInHours = 24,

        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow,

        [ValidateSet('', 'benchmark-batch/v1', 'sandbox-queue-batch/v1')]
        [string]$ManifestSchema = ''
    )

    $guidRx = [regex]::new('\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, $script:RegexTimeout)
    if (-not $guidRx.IsMatch($OperatorObjectId)) {
        throw "OperatorObjectId must be a valid GUID (got '$OperatorObjectId')."
    }
    if ($ExpiresInHours -lt 1 -or $ExpiresInHours -gt 720) {
        throw "ExpiresInHours must be between 1 and 720 (got $ExpiresInHours)."
    }

    $batchSchemaVal = if ($BatchConfig.Contains('schema') -and -not [string]::IsNullOrWhiteSpace([string]$BatchConfig['schema'])) {
        [string]$BatchConfig['schema']
    }
    else {
        ''
    }
    $effectiveManifestSchema = if (-not [string]::IsNullOrWhiteSpace($ManifestSchema)) {
        $ManifestSchema
    }
    elseif (-not [string]::IsNullOrWhiteSpace($batchSchemaVal)) {
        $batchSchemaVal
    }
    else {
        'benchmark-batch/v1'
    }
    if (-not [string]::IsNullOrWhiteSpace($batchSchemaVal) -and ($batchSchemaVal -cne $effectiveManifestSchema)) {
        throw "ManifestSchema '$effectiveManifestSchema' does not match BatchConfig.schema '$batchSchemaVal'."
    }
    if ($effectiveManifestSchema -cnotin @('benchmark-batch/v1', 'sandbox-queue-batch/v1')) {
        throw "Unsupported ManifestSchema '$effectiveManifestSchema'."
    }

    $batchId = [string]$BatchConfig['batchId']
    $approvedNorm = [Math]::Round((ConvertTo-RunnerDecimalInternal $ApprovedUsd), 2, [System.MidpointRounding]::AwayFromZero)
    if ($effectiveManifestSchema -ceq 'sandbox-queue-batch/v1') {
        if (-not $BatchConfig.Contains('totalCeilingUsd') -or $null -eq $BatchConfig['totalCeilingUsd']) {
            throw 'QueueBatchConfig must contain totalCeilingUsd before approval creation.'
        }
        $totalCeilingUsd = [Math]::Round((ConvertTo-RunnerDecimalInternal $BatchConfig['totalCeilingUsd']), 2, [MidpointRounding]::AwayFromZero)
        if ($totalCeilingUsd -le 0) {
            throw 'QueueBatchConfig.totalCeilingUsd must be > 0.'
        }
    }
    else {
        if (-not $BatchConfig.Contains('writtenCostEstimate') -or $null -eq $BatchConfig['writtenCostEstimate']) {
            throw 'BatchConfig must contain writtenCostEstimate before approval creation.'
        }
        $totalCeilingUsd = [Math]::Round((ConvertTo-RunnerDecimalInternal $BatchConfig['writtenCostEstimate']['totalCeilingUsd']), 2, [MidpointRounding]::AwayFromZero)
        if ($totalCeilingUsd -le 0) {
            throw 'BatchConfig.writtenCostEstimate.totalCeilingUsd must be > 0.'
        }
    }

    $goRx = [regex]::new('\Ago batch ([A-Za-z0-9._-]+) \$([0-9]+(?:\.[0-9]{1,2})?)\z', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, $script:RegexTimeout)
    if (-not $goRx.IsMatch($GoBatchRef)) {
        throw "GoBatchRef must match 'go batch <batchId> `$<amount>' (bare 'go' is rejected)."
    }
    $m = $goRx.Match($GoBatchRef)
    $refBatchId = $m.Groups[1].Value
    $refUsd = [Math]::Round([decimal]::Parse($m.Groups[2].Value, [System.Globalization.CultureInfo]::InvariantCulture), 2, [System.MidpointRounding]::AwayFromZero)
    if ($refBatchId -cne $batchId) {
        throw "GoBatchRef batchId '$refBatchId' does not match BatchConfig.batchId '$batchId'."
    }
    if ($approvedNorm -lt $totalCeilingUsd) {
        throw "ApprovedUsd ($approvedNorm USD) is below totalCeilingUsd ($totalCeilingUsd USD)."
    }
    if ($refUsd -lt $approvedNorm) {
        throw "GoBatchRef amount ($refUsd USD) is below ApprovedUsd ($approvedNorm USD)."
    }

    $digests = if ($effectiveManifestSchema -ceq 'sandbox-queue-batch/v1') {
        Get-RunnerQueueBatchDigests -QueueBatchObject $BatchConfig
    }
    else {
        Get-RunnerBatchDigests -BatchObject $BatchConfig
    }
    $nonceBytes = [System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
    $nonceHex = [System.Convert]::ToHexString($nonceBytes).ToLowerInvariant()
    $issued = $NowUtc.ToUniversalTime()
    $expires = $issued.AddHours($ExpiresInHours)

    $schemaPath = Join-Path (Get-RunnerRepoRootInternal) 'contracts/approval.schema.json'
    $schema = Read-RunnerJsonSafe -Path $schemaPath

    $approval = [ordered]@{
        schema              = 'avd-benchmark-approval/v1'
        batchId             = $batchId
        operatorObjectId    = $OperatorObjectId.ToLowerInvariant()
        goBatchRef          = $GoBatchRef
        approvedUsd         = [double]$approvedNorm
        currency            = 'USD'
        batchHash           = $digests.BatchHash
        batchEstimateDigest = $digests.BatchEstimateDigest
        issuedAtUtc         = $issued.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        expiresAtUtc        = $expires.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        nonce               = $nonceHex
    }
    if ($effectiveManifestSchema -ceq 'sandbox-queue-batch/v1' -or ($schema.Contains('properties') -and $schema['properties'].Contains('manifestSchema'))) {
        $approval['manifestSchema'] = $effectiveManifestSchema
    }

    [void](Test-RunnerJsonSchema -Data $approval -Schema $schema -RootSchema $schema -ThrowOnError)

    return $approval
}

function Test-RunnerApprovalRecord {

<#
.SYNOPSIS
Verifies an approval record against batch digests, expiry, replay nonces, and spend bounds.

.DESCRIPTION
Fails closed on schema errors, consumedAtUtc or batchClaim presence, replayed nonces,
expired timestamps, invalid operator GUID, mismatched manifestSchema, mismatched
batchId/batchHash/batchEstimateDigest, or insufficient go batch / approvedUsd coverage.

.PARAMETER Approval
Approval dictionary conforming to avd-benchmark-approval/v1.

.PARAMETER BatchConfig
Batch configuration dictionary to match against the approval record.

.PARAMETER ConsumedNonces
List of previously consumed approval nonces rejected to prevent replay.

.PARAMETER NowUtc
Reference UTC timestamp used for expiry validation.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Approval,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$BatchConfig,

        [string[]]$ConsumedNonces = @(),

        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )

    $schemaPath = Join-Path (Get-RunnerRepoRootInternal) 'contracts/approval.schema.json'
    $schema = Read-RunnerJsonSafe -Path $schemaPath
    [void](Test-RunnerJsonSchema -Data $Approval -Schema $schema -RootSchema $schema -ThrowOnError)

    if ($Approval.Contains('consumedAtUtc') -and $null -ne $Approval['consumedAtUtc']) {
        throw "Approval record has already been consumed at '$($Approval['consumedAtUtc'])'."
    }
    if ($Approval.Contains('batchClaim') -and $null -ne $Approval['batchClaim']) {
        throw 'Approval record has already been claimed (batchClaim present).'
    }

    $nonce = [string]$Approval['nonce']
    foreach ($used in @($ConsumedNonces)) {
        if ($used -ieq $nonce) {
            throw "Approval nonce '$nonce' has already been consumed (replay rejected)."
        }
    }

    $issuedTs = Test-RunnerIsoUtcTimestampInternal -Value ([string]$Approval['issuedAtUtc'])
    $expiresTs = Test-RunnerIsoUtcTimestampInternal -Value ([string]$Approval['expiresAtUtc'])
    if (-not $issuedTs.Valid -or -not $expiresTs.Valid) {
        throw 'Approval issuedAtUtc or expiresAtUtc timestamp is invalid.'
    }
    $now = $NowUtc.ToUniversalTime()
    if ($expiresTs.ParsedUtc -le $now) {
        throw "Approval record expired at '$($Approval['expiresAtUtc'])'."
    }
    if ($issuedTs.ParsedUtc -ge $expiresTs.ParsedUtc) {
        throw 'Approval issuedAtUtc must precede expiresAtUtc.'
    }

    $batchId = [string]$BatchConfig['batchId']
    if ([string]$Approval['batchId'] -cne $batchId) {
        throw "Approval batchId '$($Approval['batchId'])' does not match batch '$batchId'."
    }
    if ([string]$Approval['currency'] -cne 'USD') {
        throw "Approval currency must be USD (got '$($Approval['currency'])')."
    }

    $approvalManifestSchema = if ($Approval.Contains('manifestSchema') -and -not [string]::IsNullOrWhiteSpace([string]$Approval['manifestSchema'])) {
        [string]$Approval['manifestSchema']
    }
    else {
        'benchmark-batch/v1'
    }
    $batchSchemaVal = if ($BatchConfig.Contains('schema') -and -not [string]::IsNullOrWhiteSpace([string]$BatchConfig['schema'])) {
        [string]$BatchConfig['schema']
    }
    else {
        'benchmark-batch/v1'
    }
    if ($approvalManifestSchema -cne $batchSchemaVal) {
        throw "Approval manifestSchema '$approvalManifestSchema' does not match BatchConfig.schema '$batchSchemaVal'."
    }

    $digests = if ($approvalManifestSchema -ceq 'sandbox-queue-batch/v1') {
        Get-RunnerQueueBatchDigests -QueueBatchObject $BatchConfig
    }
    elseif ($approvalManifestSchema -ceq 'benchmark-batch/v1') {
        Get-RunnerBatchDigests -BatchObject $BatchConfig
    }
    else {
        throw "Unsupported approval manifestSchema '$approvalManifestSchema'."
    }

    if ($BatchConfig.Contains('batchHash') -and -not [string]::IsNullOrWhiteSpace([string]$BatchConfig['batchHash']) -and ([string]$BatchConfig['batchHash'] -cne $digests.BatchHash)) {
        throw "BatchConfig embedded batchHash mismatch: expected '$($digests.BatchHash)', got '$($BatchConfig['batchHash'])'."
    }
    if ($BatchConfig.Contains('batchEstimateDigest') -and -not [string]::IsNullOrWhiteSpace([string]$BatchConfig['batchEstimateDigest']) -and ([string]$BatchConfig['batchEstimateDigest'] -cne $digests.BatchEstimateDigest)) {
        throw "BatchConfig embedded batchEstimateDigest mismatch: expected '$($digests.BatchEstimateDigest)', got '$($BatchConfig['batchEstimateDigest'])'."
    }
    if ([string]$Approval['batchHash'] -cne $digests.BatchHash) {
        throw "Approval batchHash mismatch: expected '$($digests.BatchHash)', got '$($Approval['batchHash'])'."
    }
    if ([string]$Approval['batchEstimateDigest'] -cne $digests.BatchEstimateDigest) {
        throw "Approval batchEstimateDigest mismatch: expected '$($digests.BatchEstimateDigest)', got '$($Approval['batchEstimateDigest'])'."
    }

    $totalCeilingUsd = if ($approvalManifestSchema -ceq 'sandbox-queue-batch/v1') {
        [Math]::Round((ConvertTo-RunnerDecimalInternal $BatchConfig['totalCeilingUsd']), 2, [System.MidpointRounding]::AwayFromZero)
    }
    else {
        [Math]::Round((ConvertTo-RunnerDecimalInternal $BatchConfig['writtenCostEstimate']['totalCeilingUsd']), 2, [System.MidpointRounding]::AwayFromZero)
    }
    $approvedUsd = [Math]::Round((ConvertTo-RunnerDecimalInternal $Approval['approvedUsd']), 2, [System.MidpointRounding]::AwayFromZero)
    if ($approvedUsd -lt $totalCeilingUsd) {
        throw "Approval approvedUsd ($approvedUsd USD) is below totalCeilingUsd ($totalCeilingUsd USD)."
    }

    $goBatchRef = [string]$Approval['goBatchRef']
    $goRx = [regex]::new('\Ago batch ([A-Za-z0-9._-]+) \$([0-9]+(?:\.[0-9]{1,2})?)\z', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, $script:RegexTimeout)
    if (-not $goRx.IsMatch($goBatchRef)) {
        throw "Approval goBatchRef '$goBatchRef' is invalid."
    }
    $m = $goRx.Match($goBatchRef)
    if ($m.Groups[1].Value -cne $batchId) {
        throw "Approval goBatchRef batchId '$($m.Groups[1].Value)' does not match '$batchId'."
    }
    $goUsd = [Math]::Round([decimal]::Parse($m.Groups[2].Value, [System.Globalization.CultureInfo]::InvariantCulture), 2, [System.MidpointRounding]::AwayFromZero)
    if ($goUsd -lt $approvedUsd) {
        throw "Approval goBatchRef amount ($goUsd USD) is below approvedUsd ($approvedUsd USD)."
    }

    return [pscustomobject]@{
        Valid               = $true
        BatchId             = $batchId
        OperatorObjectId    = [string]$Approval['operatorObjectId']
        ApprovedUsd         = $approvedUsd
        BatchHash           = $digests.BatchHash
        BatchEstimateDigest = $digests.BatchEstimateDigest
        Nonce               = $nonce
        ManifestSchema      = $approvalManifestSchema
    }
}

function Protect-RunnerRedactedText {

<#
.SYNOPSIS
Redacts secrets, identifiers, hostnames, IPs, paths, and cloud DNS suffixes from text.

.DESCRIPTION
Scrubs C0/C1 control characters and ANSI escapes, caller-supplied known values,
PEM private keys, Bearer/JWT tokens, SAS parameters, connection strings, UPNs/emails,
all commercial and sovereign Azure DNS suffixes, UNC/FSLogix mounts, workstation
user paths, ARM resource segments, Windows SIDs, GUIDs, IPv4/CIDR, and IPv6
addresses while optionally preserving explicit non-secret hex digests.

.PARAMETER Text
Input text to sanitize before leaving the batch boundary.

.PARAMETER ExtraKnownValues
Additional literal identifiers (e.g. VM names, resource group names, usernames) to mask.

.PARAMETER PreserveHexTokens
Optional 64-character hex digest tokens to preserve across hex scrubbing.

.PARAMETER RepoRoot
Optional repository root path used to augment suffix definitions when available.
#>
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [string]$Text = '',

        [string[]]$ExtraKnownValues = @(),

        [string[]]$PreserveHexTokens = @(),

        [string]$RepoRoot
    )

    if ([string]::IsNullOrEmpty($Text)) { return '' }

    $out = $Text
    $preservedMap = @{}
    $pIdx = 0
    foreach ($hex in @($PreserveHexTokens)) {
        if (-not [string]::IsNullOrWhiteSpace($hex) -and $out.Contains($hex)) {
            $marker = "__AVDBM_PRESERVE_HEX_${pIdx}__"
            $preservedMap[$marker] = $hex
            $out = $out.Replace($hex, $marker)
            $pIdx++
        }
    }

    $rxCulture = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    $rxIgnoreCase = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor $rxCulture

    $out = Remove-RunnerControlAndAnsiInternal -Text $out
    $out = [regex]::Replace($out, '\\u200[b-fB-F]|\\u202[a-eA-E]|\\u206[6-9]|\\u[fF][eE][fF][fF]|\\u[dD][bB]40\\u[dD][cC][0-7][0-9a-fA-F]', '', $rxCulture, $script:RegexTimeout)

    $maps = @{}
    $getToken = {
        param([string]$kind, [string]$rawVal)
        if (-not $maps.ContainsKey($kind)) {
            $maps[$kind] = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        }
        $m = $maps[$kind]
        if (-not $m.ContainsKey($rawVal)) {
            $m[$rawVal] = "<${kind}-$($m.Count + 1)>"
        }
        return $m[$rawVal]
    }

    # Extra known sensitive strings (longest first)
    $knownSorted = @($ExtraKnownValues | Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and $_.Trim().Length -ge 3 } | ForEach-Object { $_.Trim() } | Sort-Object Length -Descending -Unique)
    foreach ($kv in $knownSorted) {
        $esc = [regex]::Escape($kv)
        if ($kv.Length -lt 5) {
            $out = [regex]::Replace($out, "(^|[^A-Za-z0-9])($esc)(?![A-Za-z0-9])", {
                param($m)
                return $m.Groups[1].Value + '<secret>'
            }, $rxIgnoreCase, $script:RegexTimeout)
        }
        else {
            $out = [regex]::Replace($out, $esc, '<secret>', $rxIgnoreCase, $script:RegexTimeout)
        }
    }

    # PEM private keys
    $out = [regex]::Replace($out, '-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----[\s\S]{0,16384}?-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----', '<secret>', $rxIgnoreCase, $script:RegexTimeout)
    # JWTs & provider tokens
    $out = [regex]::Replace($out, '\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*', '<token>', $rxCulture, $script:RegexTimeout)
    $out = [regex]::Replace($out, '\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,})\b', '<token>', $rxCulture, $script:RegexTimeout)
    # Bearer & Authorization headers
    $out = [regex]::Replace($out, '\b(Bearer\s+)(?!<)[A-Za-z0-9._~+/=-]{16,}', '$1<token>', $rxIgnoreCase, $script:RegexTimeout)
    $out = [regex]::Replace($out, '(Authorization["'']?\s*[:=]\s*["'']?(?:Basic|Token|SAS|Digest)\s+)[^\s"'',;\}]+', '$1<token>', $rxIgnoreCase, $script:RegexTimeout)
    # SAS query params (literal &/= and URL-encoded %26/%3D) & SharedAccessSignature
    $out = [regex]::Replace($out, '((?:[?&]|%26)(?:sig|se|sv|st|sp|spr|srt|ss)(?:=|%3[dD]))(?!<secret>)(?:(?!%26)[^&\s"''`])+', '$1<secret>', $rxIgnoreCase, $script:RegexTimeout)
    $out = [regex]::Replace($out, '(SharedAccessSignature(?:\s*=\s*|%3[dD]))(?!<secret>)(?:(?!%26)[^\s"'';\}])+', '$1<secret>', $rxIgnoreCase, $script:RegexTimeout)
    # Key/secret assignments & connection strings
    $out = [regex]::Replace($out, '((?:SharedAccessKey|AccountKey|InstrumentationKey|clientSecret|client_secret|sasToken|sas_token|password|passwd|pwd|secret|apiKey|api_key|virtualMachineAdminUserName|virtualMachineAdminPassword|domainJoinUserPrincipalName|domainJoinUserPassword)\\?["'']?\s*[=:]\s*\\?["''])([^"''\r\n\\]+)(\\?["''])', '$1<secret>$3', $rxIgnoreCase, $script:RegexTimeout)
    $out = [regex]::Replace($out, '((?:SharedAccessKey|AccountKey|InstrumentationKey|clientSecret|client_secret|sasToken|sas_token|password|passwd|pwd|secret|apiKey|api_key|virtualMachineAdminUserName|virtualMachineAdminPassword|domainJoinUserPrincipalName|domainJoinUserPassword)["'']?\s*[=:]\s*)"([^"\r\n]+)"', '$1"<secret>"', $rxIgnoreCase, $script:RegexTimeout)
    $out = [regex]::Replace($out, '((?:SharedAccessKey|AccountKey|InstrumentationKey|clientSecret|client_secret|sasToken|sas_token|password|passwd|pwd|secret|apiKey|api_key|virtualMachineAdminUserName|virtualMachineAdminPassword|domainJoinUserPrincipalName|domainJoinUserPassword)["'']?\s*[=:]\s*)''([^''\r\n]+)''', '$1''<secret>''', $rxIgnoreCase, $script:RegexTimeout)
    $out = [regex]::Replace($out, '((?:connectionString|connection_string)["'']?\s*[=:]\s*)["'']?[^"''\r\n]+["'']?', '$1<secret>', $rxIgnoreCase, $script:RegexTimeout)
    $out = [regex]::Replace($out, '((?:SharedAccessKey|AccountKey|InstrumentationKey|clientSecret|client_secret|sasToken|sas_token|password|passwd|pwd|secret|apiKey|api_key|virtualMachineAdminUserName|virtualMachineAdminPassword|domainJoinUserPrincipalName|domainJoinUserPassword)["'']?\s*[=:]\s*)(?!<|(?-i:true|false|null)(?=[\s,;\}\]]|$))[^\s"'',;\}]+', '$1<secret>', $rxIgnoreCase, $script:RegexTimeout)

    # Long mixed-case base64 keys & 64+ hex secrets
    $out = [regex]::Replace($out, '[A-Za-z0-9+/_-]{40,}={0,2}', {
        param($m)
        $s = $m.Value
        if ($s -match '[0-9]' -and $s -match '[a-z]' -and $s -match '[A-Z]' -and ($s.EndsWith('=') -or -not $s.Contains('/'))) {
            return '<secret>'
        }
        return $s
    }, $rxCulture, $script:RegexTimeout)
    $out = [regex]::Replace($out, '\b[0-9a-f]{64,}\b', '<secret>', $rxIgnoreCase, $script:RegexTimeout)

    # UNC / FSLogix mounts BEFORE *.onmicrosoft.* and Azure DNS suffix masking (quoted with spaces, unquoted multi-segment with spaces + extension, and fallback)
    $out = [regex]::Replace($out, '"(?:\\\\){1,2}[^"\\\r\n<>|]+\\[^"\r\n<>|]+"', {
        param($m)
        $inner = $m.Value.Substring(1, $m.Value.Length - 2)
        return '"' + (& $getToken 'mount' $inner) + '"'
    }, $rxCulture, $script:RegexTimeout)
    $out = [regex]::Replace($out, '''(?:\\\\){1,2}[^''\\\r\n<>|]+\\[^''\r\n<>|]+''', {
        param($m)
        $inner = $m.Value.Substring(1, $m.Value.Length - 2)
        return "'" + (& $getToken 'mount' $inner) + "'"
    }, $rxCulture, $script:RegexTimeout)
    $out = [regex]::Replace($out, '(?:\\\\){1,2}(?:[A-Za-z0-9._-]+|<[a-z]+-\d+>(?:\.[A-Za-z0-9._-]+)*)\\[^\r\n"''<>|]*?\.[A-Za-z0-9]{1,8}(?=[\s"''<>|]|$)', {
        param($m)
        return (& $getToken 'mount' $m.Value)
    }, $rxCulture, $script:RegexTimeout)
    $out = [regex]::Replace($out, '(?:\\\\){1,2}(?:[A-Za-z0-9._-]+|<[a-z]+-\d+>(?:\.[A-Za-z0-9._-]+)*)\\[^\s"''<>|]+', {
        param($m)
        return (& $getToken 'mount' $m.Value)
    }, $rxCulture, $script:RegexTimeout)

    # *.onmicrosoft.{com,us}
    $out = [regex]::Replace($out, '\b((?:[A-Za-z0-9-]{1,63}\.){1,16})(onmicrosoft\.(?:com|us))\b', {
        param($m)
        $tok = & $getToken 'tenant' $m.Groups[1].Value
        return "$tok.$($m.Groups[2].Value)"
    }, $rxIgnoreCase, $script:RegexTimeout)

    # Emails / UPNs
    $emailDomains = [System.Collections.Generic.List[string]]::new()
    $publicDomains = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('microsoft.com', 'windows.net', 'azure.com', 'azure.net', 'azure.us', 'usgovcloudapi.net', 'microsoftonline.com', 'microsoftonline.us', 'microsoft.us', 'contoso.com', 'example.com', 'github.com', 'avd-ops.dev', 'avd-ops.app'),
        [System.StringComparer]::OrdinalIgnoreCase
    )
    $out = [regex]::Replace($out, '[A-Za-z0-9._%+#-]{1,128}@((?:[A-Za-z0-9-]{1,63}\.){1,16}[A-Za-z]{2,24})\b', {
        param($m)
        $dom = $m.Groups[1].Value
        if ($dom -notmatch '(?i)onmicrosoft\.(?:com|us)$' -and -not $publicDomains.Contains($dom) -and -not $emailDomains.Contains($dom)) {
            $emailDomains.Add($dom)
        }
        return (& $getToken 'email' $m.Value)
    }, $rxCulture, $script:RegexTimeout)
    foreach ($dom in $emailDomains) {
        $out = [regex]::Replace($out, [regex]::Escape($dom), { param($m) & $getToken 'domain' $m.Value }, $rxIgnoreCase, $script:RegexTimeout)
    }

    # Azure DNS suffixes across commercial and sovereign clouds
    $dnsSuffixes = Get-RunnerAzureDnsSuffixesInternal -RepoRoot $RepoRoot
    $suffixAlt = ($dnsSuffixes | ForEach-Object { [regex]::Escape([string]$_) }) -join '|'
    if (-not [string]::IsNullOrWhiteSpace($suffixAlt)) {
        $out = [regex]::Replace($out, "\b(?:[A-Za-z0-9-]{1,63}\.){1,16}(?:$suffixAlt)\b", {
            param($m)
            return (& $getToken 'host' $m.Value)
        }, $rxIgnoreCase, $script:RegexTimeout)
    }

    # Local user workstation paths
    $out = [regex]::Replace($out, '(/Users/|/home/)([^/\s''"]+)', {
        param($m)
        if ($m.Groups[2].Value -match '\A<[a-z]+-\d+>\z') { return $m.Value }
        return $m.Groups[1].Value + (& $getToken 'user' $m.Groups[2].Value)
    }, $rxIgnoreCase, $script:RegexTimeout)
    $out = [regex]::Replace($out, '([A-Za-z]:\\Users\\)([^\\\s"'']+)', {
        param($m)
        if ($m.Groups[2].Value -match '\A<[a-z]+-\d+>\z') { return $m.Value }
        return $m.Groups[1].Value + (& $getToken 'user' $m.Groups[2].Value)
    }, $rxIgnoreCase, $script:RegexTimeout)

    # ARM resource groups & named resources
    $out = [regex]::Replace($out, '(/resourceGroups/)([^/\s''"]+)', {
        param($m)
        if ($m.Groups[2].Value -match '\A<[a-z]+-\d+>\z') { return $m.Value }
        return $m.Groups[1].Value + (& $getToken 'name' $m.Groups[2].Value)
    }, $rxIgnoreCase, $script:RegexTimeout)
    $out = [regex]::Replace($out, '(/(?:hostPools|workspaces|virtualNetworks|subnets|storageAccounts|vaults|managedHSMs|virtualMachines|capacityPools|volumes|roleAssignments|policyAssignments|containerGroups|automationAccounts|userAssignedIdentities)/)([^/\s''"]+)', {
        param($m)
        if ($m.Groups[2].Value -match '\A<[a-z]+-\d+>\z') { return $m.Value }
        return $m.Groups[1].Value + (& $getToken 'name' $m.Groups[2].Value)
    }, $rxIgnoreCase, $script:RegexTimeout)

    # Windows SIDs
    $out = [regex]::Replace($out, '\bS-1-5-(?:\d+-){1,10}\d+\b', {
        param($m)
        return (& $getToken 'sid' $m.Value)
    }, $rxCulture, $script:RegexTimeout)

    # Every GUID
    $out = [regex]::Replace($out, '\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b', {
        param($m)
        return (& $getToken 'guid' $m.Value)
    }, $rxIgnoreCase, $script:RegexTimeout)

    # All IPv4 / CIDR
    $out = [regex]::Replace($out, '\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?:/\d{1,2})?\b', {
        param($m)
        return (& $getToken 'ip' $m.Value)
    }, $rxCulture, $script:RegexTimeout)

    # All IPv6
    $out = [regex]::Replace($out, '(?<![A-Za-z0-9:])(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,7})?|::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,7})?)(?:/\d{1,3})?(?![A-Za-z0-9:])', {
        param($m)
        if ($m.Value -eq '::') { return $m.Value }
        return (& $getToken 'ip' $m.Value)
    }, $rxCulture, $script:RegexTimeout)

    foreach ($kv in $preservedMap.GetEnumerator()) {
        $out = $out.Replace($kv.Key, $kv.Value)
    }

    return $out
}

function Test-RunnerRedactedBytes {

<#
.SYNOPSIS
Verifies raw output bytes (UTF-8, UTF-16LE, or UTF-16BE) contain zero unredacted patterns.

.DESCRIPTION
Detects BOM and BOM-less UTF-16LE/UTF-16BE or UTF-8 encodings cleanly before
scanning so raw UTF-16 NUL bytes cannot hide secrets from regex inspection. Fails
closed by throwing if any GUID, SID, email, cloud FQDN, IPv4/IPv6, path, secret,
or known identifier survives.

.PARAMETER Bytes
Byte array to decode and inspect for surviving sensitive patterns.

.PARAMETER KnownValues
Optional list of known sensitive literals that must not appear in decoded bytes.

.PARAMETER ContextLabel
Descriptive context label included in failure error messages.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]]$Bytes,

        [string[]]$KnownValues = @(),

        [string]$ContextLabel = 'runner-redacted'
    )

    $text = Decode-RunnerTextBytesInternal -Bytes $Bytes -ContextLabel $ContextLabel
    $dnsSuffixes = Get-RunnerAzureDnsSuffixesInternal
    $suffixAlt = ($dnsSuffixes | ForEach-Object { [regex]::Escape([string]$_) }) -join '|'

    $violations = [System.Collections.Generic.List[string]]::new()
    $rxCulture = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    $rxIgnoreCase = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor $rxCulture

    if ([regex]::IsMatch($text, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', $rxCulture, $script:RegexTimeout)) {
        $violations.Add('raw GUID survived')
    }
    if ([regex]::IsMatch($text, '\bS-1-5-(?:\d+-){1,10}\d+\b', $rxCulture, $script:RegexTimeout)) {
        $violations.Add('Windows SID survived')
    }
    if ([regex]::IsMatch($text, '[A-Za-z0-9._%+#-]{1,128}@(?:[A-Za-z0-9-]{1,63}\.){1,16}[A-Za-z]{2,24}', $rxCulture, $script:RegexTimeout)) {
        $violations.Add('email/UPN survived')
    }
    if ([regex]::IsMatch($text, '\b(?:[A-Za-z0-9-]{1,63}\.){1,16}onmicrosoft\.(?:com|us)\b', $rxIgnoreCase, $script:RegexTimeout)) {
        $violations.Add('tenant onmicrosoft domain survived')
    }
    if (-not [string]::IsNullOrWhiteSpace($suffixAlt) -and [regex]::IsMatch($text, "\b(?:[A-Za-z0-9-]{1,63}\.){1,16}(?:$suffixAlt)\b", $rxIgnoreCase, $script:RegexTimeout)) {
        $violations.Add('Azure DNS FQDN survived')
    }
    if ([regex]::IsMatch($text, '\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b', $rxCulture, $script:RegexTimeout)) {
        $violations.Add('IPv4 address survived')
    }
    if ([regex]::IsMatch($text, '(?<![A-Za-z0-9:])(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,7})?|::[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,7})(?![A-Za-z0-9:])', $rxCulture, $script:RegexTimeout)) {
        $violations.Add('IPv6 address survived')
    }
    if ([regex]::IsMatch($text, '(/Users/|/home/)(?!<[a-z]+-\d+>)[^/\s''"]+', $rxIgnoreCase, $script:RegexTimeout) -or [regex]::IsMatch($text, '[A-Za-z]:\\Users\\(?!<[a-z]+-\d+>)[^\\\s"'']+', $rxIgnoreCase, $script:RegexTimeout)) {
        $violations.Add('user home path survived')
    }
    if ([regex]::IsMatch($text, '(?:\\\\){1,2}(?:[0-9a-zA-Z._-]+|<[a-z]+-\d+>(?:\.[A-Za-z0-9._-]+)*)\\[^\s"''<>|]+', $rxCulture, $script:RegexTimeout) -or
        [regex]::IsMatch($text, '(?<![A-Za-z]:\\Users\\)<(?:host|tenant|ip|mount)-\d+>(?:\.[A-Za-z0-9._-]+)*\\', $rxCulture, $script:RegexTimeout) -or
        [regex]::IsMatch($text, '<mount-\d+>[\\/]', $rxCulture, $script:RegexTimeout)) {
        $violations.Add('UNC mount survived')
    }
    if ([regex]::IsMatch($text, '-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----', $rxIgnoreCase, $script:RegexTimeout) -or
        [regex]::IsMatch($text, '\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}', $rxCulture, $script:RegexTimeout) -or
        [regex]::IsMatch($text, '\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,})\b', $rxCulture, $script:RegexTimeout) -or
        [regex]::IsMatch($text, '(?:(?:[?&]|%26)(?:sig|se|sv|st|sp|spr|srt|ss)(?:=|%3[dD])|AccountKey=|SharedAccessKey=)(?!<secret>)(?:(?!%26)[^&\s"'';\}])+', $rxIgnoreCase, $script:RegexTimeout) -or
        [regex]::IsMatch($text, 'SharedAccessSignature(?:\s*=\s*|%3[dD])(?!<secret>)\S+', $rxIgnoreCase, $script:RegexTimeout)) {
        $violations.Add('secret/token/PEM pattern survived')
    }
    if ([regex]::IsMatch($text, '[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]|\uDB40[\uDC00-\uDC7F]', $rxCulture, $script:RegexTimeout)) {
        $violations.Add('Unicode bidi or Tag character survived')
    }
    if ($text.IndexOf([char]0x1B) -ge 0) {
        $violations.Add('ANSI escape sequence survived')
    }
    foreach ($kv in @($KnownValues)) {
        if ([string]::IsNullOrWhiteSpace($kv) -or $kv.Length -lt 3) { continue }
        if ($kv.Length -lt 5) {
            if ([regex]::IsMatch($text, "(?<![A-Za-z0-9])$([regex]::Escape($kv))(?![A-Za-z0-9])", $rxIgnoreCase, $script:RegexTimeout)) {
                $violations.Add("known identifier (len=$($kv.Length)) survived")
            }
        }
        elseif ($text.IndexOf($kv, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $violations.Add("known identifier (len=$($kv.Length)) survived")
        }
    }

    if ($violations.Count -gt 0) {
        throw "Final-byte runner redaction gate failed for '$ContextLabel': $($violations -join '; ')."
    }
    return $true
}

function Invoke-RunnerArchiveRedaction {

<#
.SYNOPSIS
Performs allowlist-first, fail-closed in-batch redaction over files and nested archives.

.DESCRIPTION
Walks SourceDirectory, allows only .json/.jsonl/.txt/.log/.md/.csv/.kql text files,
drops screenshots and unknown extensions, recursively unpacks .zip and .gz archives
with zip-slip/depth/size limits, decodes UTF-8/UTF-16LE/UTF-16BE, redacts text,
verifies final bytes, and fails closed (deleting partial OutputDirectory and throwing)
on any scanner error, hook failure, or corrupt archive.

.PARAMETER SourceDirectory
Input directory containing raw run artifacts and/or archives.

.PARAMETER OutputDirectory
Target directory where verified redacted outputs are written.

.PARAMETER ExtraKnownValues
Optional extra sensitive values to scrub from all processed files.

.PARAMETER MaxArchiveDepth
Maximum nested archive recursion depth (default 4).

.PARAMETER MaxUncompressedBytes
Maximum total uncompressed bytes permitted across the batch (default 52428800 / 50 MiB).

.PARAMETER ScannerHook
Optional scriptblock invoked per processed file (relPath, redactedText) for custom verification.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$SourceDirectory,

        [Parameter(Mandatory)]
        [string]$OutputDirectory,

        [string[]]$ExtraKnownValues = @(),

        [int]$MaxArchiveDepth = 4,

        [long]$MaxUncompressedBytes = 52428800,

        [scriptblock]$ScannerHook
    )

    $srcFull = Assert-RunnerSafeLocalPathInternal -Path $SourceDirectory -Purpose 'SourceDirectory'
    $outFull = Assert-RunnerSafeLocalPathInternal -Path $OutputDirectory -Purpose 'OutputDirectory'
    if (-not (Test-Path -LiteralPath $srcFull -PathType Container)) {
        throw "SourceDirectory does not exist: $srcFull"
    }
    Assert-RunnerNoReparsePointInSubtreeInternal -TargetPath $srcFull
    Assert-RunnerNoReparsePointInSubtreeInternal -TargetPath $outFull

    if (Test-Path -LiteralPath $outFull) {
        Remove-Item -LiteralPath $outFull -Recurse -Force
    }
    [void][System.IO.Directory]::CreateDirectory($outFull)

    $tempWorkRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("avdbm-redact-" + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($tempWorkRoot)

    $processedFiles = [System.Collections.Generic.List[object]]::new()
    $droppedFiles = [System.Collections.Generic.List[string]]::new()
    $state = @{ TotalBytes = [long]0 }
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false, $true)

    $copyBoundedStream = {
        param([System.IO.Stream]$InStream, [System.IO.Stream]$OutStream, [string]$Label)
        $buf = [byte[]]::new(8192)
        while ($true) {
            $read = $InStream.Read($buf, 0, $buf.Length)
            if ($read -le 0) { break }
            $state.TotalBytes += $read
            if ($state.TotalBytes -gt $MaxUncompressedBytes) {
                throw "Uncompressed archive/file size exceeded MaxUncompressedBytes ($MaxUncompressedBytes) at '$Label'."
            }
            $OutStream.Write($buf, 0, $read)
        }
    }

    $processFile = {
        param([string]$FilePath, [string]$RelPath, [int]$Depth, [scriptblock]$SelfDirFn, [scriptblock]$SelfFileFn)

        $ext = [System.IO.Path]::GetExtension($FilePath)
        if ($ext -ieq '.zip') {
            if ($Depth -ge $MaxArchiveDepth) {
                throw "Archive recursion depth exceeded MaxArchiveDepth ($MaxArchiveDepth) at '$RelPath'."
            }
            $unpackDir = Join-Path $tempWorkRoot ("zip-" + [guid]::NewGuid().ToString('N'))
            [void][System.IO.Directory]::CreateDirectory($unpackDir)
            $unpackPrefix = ([System.IO.Path]::GetFullPath($unpackDir)).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar

            $zip = [System.IO.Compression.ZipFile]::OpenRead($FilePath)
            try {
                foreach ($entry in $zip.Entries) {
                    $entryName = $entry.FullName
                    if ([string]::IsNullOrEmpty($entryName) -or $entryName.EndsWith('/') -or $entryName.EndsWith('\')) {
                        continue
                    }
                    $normName = $entryName.Replace('\', '/')
                    if ($normName.StartsWith('/') -or $normName -match '\A[A-Za-z]:' -or $normName -match '(^|/)\.\.(/|$)') {
                        throw "Zip-slip traversal path rejected in '$RelPath': '$entryName'."
                    }
                    $destEntry = [System.IO.Path]::GetFullPath((Join-Path $unpackDir $normName))
                    if (-not $destEntry.StartsWith($unpackPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                        throw "Zip-slip escape rejected in '$RelPath': '$entryName'."
                    }
                    $destParent = [System.IO.Path]::GetDirectoryName($destEntry)
                    if (-not (Test-Path -LiteralPath $destParent)) {
                        [void][System.IO.Directory]::CreateDirectory($destParent)
                    }
                    $es = $entry.Open()
                    $fsOut = [System.IO.File]::Create($destEntry)
                    try {
                        & $copyBoundedStream $es $fsOut "$RelPath!$entryName"
                    }
                    finally {
                        $fsOut.Dispose()
                        $es.Dispose()
                    }
                }
            }
            finally {
                $zip.Dispose()
            }

            $outPrefix = "$RelPath.unpacked"
            & $SelfDirFn $unpackDir $outPrefix ($Depth + 1) $SelfDirFn $SelfFileFn
            return
        }

        if ($ext -ieq '.gz') {
            if ($Depth -ge $MaxArchiveDepth) {
                throw "Archive recursion depth exceeded MaxArchiveDepth ($MaxArchiveDepth) at '$RelPath'."
            }
            $innerRel = $RelPath.Substring(0, $RelPath.Length - 3)
            $innerLeaf = [System.IO.Path]::GetFileName($innerRel)
            if ([string]::IsNullOrWhiteSpace($innerLeaf)) {
                throw "Invalid .gz filename '$RelPath'."
            }
            $gzDir = Join-Path $tempWorkRoot ("gz-" + [guid]::NewGuid().ToString('N'))
            [void][System.IO.Directory]::CreateDirectory($gzDir)
            $innerPath = Join-Path $gzDir $innerLeaf

            $inFs = [System.IO.File]::OpenRead($FilePath)
            $gzStream = $null
            $outFs = [System.IO.File]::Create($innerPath)
            try {
                $gzStream = [System.IO.Compression.GZipStream]::new($inFs, [System.IO.Compression.CompressionMode]::Decompress)
                & $copyBoundedStream $gzStream $outFs $RelPath
            }
            finally {
                $outFs.Dispose()
                if ($null -ne $gzStream) { $gzStream.Dispose() }
                $inFs.Dispose()
            }

            & $SelfFileFn $innerPath $innerRel ($Depth + 1) $SelfDirFn $SelfFileFn
            return
        }

        if (-not $script:AllowedTextExtensions.Contains($ext)) {
            $droppedFiles.Add($RelPath)
            return
        }

        $fileInfo = Get-Item -LiteralPath $FilePath -Force
        if ($fileInfo.Length -gt $MaxUncompressedBytes) {
            throw "File '$RelPath' exceeds MaxUncompressedBytes ($MaxUncompressedBytes)."
        }
        if ($Depth -eq 0) {
            $state.TotalBytes += $fileInfo.Length
            if ($state.TotalBytes -gt $MaxUncompressedBytes) {
                throw "Total input bytes exceeded MaxUncompressedBytes ($MaxUncompressedBytes) at '$RelPath'."
            }
        }

        $rawBytes = [System.IO.File]::ReadAllBytes($FilePath)
        $decoded = Decode-RunnerTextBytesInternal -Bytes $rawBytes -ContextLabel $RelPath
        $redacted = Protect-RunnerRedactedText -Text $decoded -ExtraKnownValues $ExtraKnownValues
        if ($null -ne $ScannerHook) {
            & $ScannerHook $RelPath $redacted
        }
        $outBytes = $utf8NoBom.GetBytes($redacted)
        [void](Test-RunnerRedactedBytes -Bytes $outBytes -KnownValues $ExtraKnownValues -ContextLabel $RelPath)

        $targetOut = [System.IO.Path]::GetFullPath((Join-Path $outFull $RelPath))
        $outPrefixCheck = $outFull.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
        if (-not $targetOut.StartsWith($outPrefixCheck, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Output path escaped OutputDirectory: '$RelPath'."
        }
        $targetDir = [System.IO.Path]::GetDirectoryName($targetOut)
        if (-not (Test-Path -LiteralPath $targetDir)) {
            [void][System.IO.Directory]::CreateDirectory($targetDir)
        }
        [System.IO.File]::WriteAllBytes($targetOut, $outBytes)
        $sha = Get-RunnerSha256Hex -Bytes $outBytes
        $processedFiles.Add([pscustomobject]@{
            RelativePath = $RelPath.Replace('\', '/')
            Sha256       = $sha
            ByteLength   = $outBytes.Length
        })
    }

    $processDir = {
        param([string]$DirPath, [string]$RelPrefix, [int]$Depth, [scriptblock]$SelfDirFn, [scriptblock]$SelfFileFn)
        $entries = @(Get-ChildItem -LiteralPath $DirPath -Force | Sort-Object Name)
        foreach ($entry in $entries) {
            if ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                throw "Refusing symlink/reparse point during redaction: $($entry.FullName)"
            }
            $rel = if ([string]::IsNullOrEmpty($RelPrefix)) { $entry.Name } else { "$RelPrefix/$($entry.Name)" }
            if ($entry.PSIsContainer) {
                & $SelfDirFn $entry.FullName $rel $Depth $SelfDirFn $SelfFileFn
            }
            else {
                & $SelfFileFn $entry.FullName $rel $Depth $SelfDirFn $SelfFileFn
            }
        }
    }

    try {
        & $processDir $srcFull '' 0 $processDir $processFile

        $sortedSummary = @($processedFiles | Sort-Object RelativePath | ForEach-Object { "$($_.RelativePath):$($_.Sha256)" }) -join "`n"
        $bundleSha256 = Get-RunnerSha256Hex -Text $sortedSummary

        return [pscustomobject]@{
            OutputDirectory = $outFull
            ProcessedFiles  = @($processedFiles.ToArray())
            DroppedFiles    = @($droppedFiles.ToArray())
            TotalBytes      = $state.TotalBytes
            BundleSha256    = $bundleSha256
        }
    }
    catch {
        if (Test-Path -LiteralPath $outFull) {
            Remove-Item -LiteralPath $outFull -Recurse -Force -ErrorAction SilentlyContinue
        }
        throw
    }
    finally {
        if (Test-Path -LiteralPath $tempWorkRoot) {
            Remove-Item -LiteralPath $tempWorkRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-RunnerCloudProfile {

<#
.SYNOPSIS
Loads and validates a cloud endpoint profile from contracts/cloud-profiles.json.

.DESCRIPTION
Reads contracts/cloud-profiles.json safely and enforces fail-closed AirGapProfile
requirements (armEndpoint, storageSuffix, keyVaultSuffix, mcrMirror, authAuthority,
graphEndpoint) for ussec and usnat air-gapped cloud profiles.

.PARAMETER CloudProfile
Target Azure cloud profile identifier (commercial, usgov, ussec, or usnat).

.PARAMETER AirGapProfile
Air-gapped endpoint override dictionary required for ussec and usnat clouds.

.PARAMETER RepoRoot
Optional repository root directory containing contracts/cloud-profiles.json.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$CloudProfile,

        [System.Collections.IDictionary]$AirGapProfile,

        [string]$RepoRoot
    )

    $root = Get-RunnerRepoRootInternal -RepoRoot $RepoRoot
    $profilesPath = Join-Path $root 'contracts/cloud-profiles.json'
    $catalog = Read-RunnerJsonSafe -Path $profilesPath
    $clouds = $catalog['clouds']
    if (-not $clouds.Contains($CloudProfile)) {
        throw "CloudProfile '$CloudProfile' not found in contracts/cloud-profiles.json."
    }

    $prof = Copy-RunnerJsonValueInternal -Value $clouds[$CloudProfile]
    if ($CloudProfile -in @('ussec', 'usnat')) {
        if ($null -eq $AirGapProfile) {
            throw "AirGapProfile is required for air-gapped cloud profile '$CloudProfile' (fail-closed)."
        }
        $reqFields = @('armEndpoint', 'storageSuffix', 'keyVaultSuffix', 'mcrMirror', 'authAuthority', 'graphEndpoint')
        foreach ($rf in $reqFields) {
            if (-not $AirGapProfile.Contains($rf) -or [string]::IsNullOrWhiteSpace([string]$AirGapProfile[$rf])) {
                throw "AirGapProfile missing required field '$rf' for cloud profile '$CloudProfile' (fail-closed)."
            }
        }
        $prof['armEndpoint'] = [string]$AirGapProfile['armEndpoint']
        $prof['storageSuffix'] = [string]$AirGapProfile['storageSuffix']
        $prof['keyVaultSuffix'] = [string]$AirGapProfile['keyVaultSuffix']
        $prof['mcrMirror'] = [string]$AirGapProfile['mcrMirror']
        $prof['authAuthority'] = [string]$AirGapProfile['authAuthority']
        $prof['graphEndpoint'] = [string]$AirGapProfile['graphEndpoint']
        $prof['airGapProfile'] = Copy-RunnerJsonValueInternal -Value $AirGapProfile
    }

    return [pscustomobject]$prof
}

function Test-RunnerAssignableRolePolicy {

<#
.SYNOPSIS
Evaluates a role assignment and optional ABAC condition against runner-assignable-roles.json.

.DESCRIPTION
Enforces the 4 ABAC dimensions (assignee, roleDefinition, scope, actions) defined in
contracts/runner-assignable-roles.json. Rejects Owner, User Access Administrator,
unconstrained RBAC Administrator, self-assignment, arbitrary principal types/prefixes,
guard resource group targeting, and invalid ABAC condition attributes.

.PARAMETER RoleAssignmentSpec
Role assignment specification dictionary containing roleDefinitionId, scope, principalType, and optional ABAC metadata.

.PARAMETER RepoRoot
Optional repository root directory containing contracts/runner-assignable-roles.json.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$RoleAssignmentSpec,

        [string]$RepoRoot
    )

    $root = Get-RunnerRepoRootInternal -RepoRoot $RepoRoot
    $policyPath = Join-Path $root 'contracts/runner-assignable-roles.json'
    $policy = Read-RunnerJsonSafe -Path $policyPath
    $errors = [System.Collections.Generic.List[string]]::new()

    $extractGuid = {
        param([string]$Val)
        if ($Val -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\z') {
            return $Matches[1].ToLowerInvariant()
        }
        return $Val.Trim().ToLowerInvariant()
    }

    $roleGuid = if ($RoleAssignmentSpec.Contains('roleDefinitionId')) {
        & $extractGuid ([string]$RoleAssignmentSpec['roleDefinitionId'])
    }
    else {
        ''
    }

    $allowlistedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ar in @($policy['allowlistedRoles'])) {
        [void]$allowlistedIds.Add([string]$ar['id'])
    }
    $deniedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($dr in @($policy['deniedRoleIds'])) {
        [void]$deniedIds.Add([string]$dr)
    }

    $rbacAdminId = 'f58310d9-a9f6-439a-9e8d-f62e7b41a168'
    $isChainedRbacAdmin = ($roleGuid -ieq $rbacAdminId -and $RoleAssignmentSpec.Contains('allowChainedRbacAdmin') -and [bool]$RoleAssignmentSpec['allowChainedRbacAdmin'])

    if ([string]::IsNullOrWhiteSpace($roleGuid)) {
        $errors.Add('Missing roleDefinitionId.')
    }
    elseif ($isChainedRbacAdmin) {
        $cond = if ($RoleAssignmentSpec.Contains('condition')) { [string]$RoleAssignmentSpec['condition'] } else { '' }
        $condVer = if ($RoleAssignmentSpec.Contains('conditionVersion')) { [string]$RoleAssignmentSpec['conditionVersion'] } else { '' }
        if ($condVer -cne [string]$policy['actionRules']['requiredAbacConditionVersion']) {
            $errors.Add("Chained RBAC Administrator requires conditionVersion '$($policy['actionRules']['requiredAbacConditionVersion'])'.")
        }
        foreach ($tok in @($policy['actionRules']['requiredConditionTokens'])) {
            if (-not $cond.Contains([string]$tok)) {
                $errors.Add("ABAC condition missing required token '$tok'.")
            }
        }
        foreach ($forbidTok in @($policy['actionRules']['forbiddenConditionTokens'])) {
            if ($cond.Contains([string]$forbidTok)) {
                $errors.Add("ABAC condition contains forbidden token '$forbidTok'.")
            }
        }
        if ($cond -notmatch 'ActionMatches\{''Microsoft\.Authorization/roleAssignments/write''\}' -or
            $cond -notmatch 'ActionMatches\{''Microsoft\.Authorization/roleAssignments/delete''\}') {
            $errors.Add('ABAC condition must constrain both roleAssignments/write and roleAssignments/delete clauses.')
        }
        foreach ($badId in $deniedIds) {
            if ($cond.IndexOf($badId, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $errors.Add("ABAC condition references denied roleDefinitionId '$badId'.")
            }
        }
    }
    elseif ($deniedIds.Contains($roleGuid)) {
        $errors.Add("RoleDefinitionId '$roleGuid' is explicitly denied.")
    }
    elseif (-not $allowlistedIds.Contains($roleGuid)) {
        $errors.Add("RoleDefinitionId '$roleGuid' is not in allowlistedRoles.")
    }

    # Dimension 1: Assignee rules
    $assigneeRules = $policy['assigneeRules']
    $principalType = if ($RoleAssignmentSpec.Contains('principalType')) { [string]$RoleAssignmentSpec['principalType'] } else { '' }
    if (@($assigneeRules['allowedPrincipalTypes']) -notcontains $principalType) {
        $errors.Add("PrincipalType '$principalType' is not allowed (expected: $($assigneeRules['allowedPrincipalTypes'] -join ', ')).")
    }
    if ([bool]$assigneeRules['forbidSelfAssignment'] -and
        $RoleAssignmentSpec.Contains('principalId') -and
        $RoleAssignmentSpec.Contains('runnerPrincipalId') -and
        -not [string]::IsNullOrWhiteSpace([string]$RoleAssignmentSpec['principalId']) -and
        ([string]$RoleAssignmentSpec['principalId'] -ieq [string]$RoleAssignmentSpec['runnerPrincipalId'])) {
        $errors.Add('Self-assignment to runnerPrincipalId is forbidden.')
    }
    if ($RoleAssignmentSpec.Contains('identityName') -and -not [string]::IsNullOrWhiteSpace([string]$RoleAssignmentSpec['identityName'])) {
        $idName = [string]$RoleAssignmentSpec['identityName']
        $prefixOk = $false
        foreach ($pfx in @($assigneeRules['allowedIdentityNamePrefixes'])) {
            if ($idName.StartsWith([string]$pfx, [System.StringComparison]::OrdinalIgnoreCase)) {
                $prefixOk = $true
                break
            }
        }
        if (-not $prefixOk) {
            $errors.Add("IdentityName '$idName' does not match allowedIdentityNamePrefixes.")
        }
    }
    if ([bool]$assigneeRules['forbidArbitraryPrincipalCreation'] -and
        $RoleAssignmentSpec.Contains('createsArbitraryPrincipal') -and
        [bool]$RoleAssignmentSpec['createsArbitraryPrincipal']) {
        $errors.Add('Arbitrary principal creation/assignment is forbidden.')
    }

    # Dimension 3: Scope rules
    $scopeRules = $policy['scopeRules']
    $scope = if ($RoleAssignmentSpec.Contains('scope')) { [string]$RoleAssignmentSpec['scope'] } else { '' }
    if ([string]::IsNullOrWhiteSpace($scope)) {
        $errors.Add('Missing scope.')
    }
    elseif ($scope -match '\A/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/([^/]+)(?:/|\z)') {
        $rgName = $Matches[1]
        foreach ($exPfx in @($scopeRules['excludedResourceGroupPrefixes'])) {
            if ($rgName.StartsWith([string]$exPfx, [System.StringComparison]::OrdinalIgnoreCase)) {
                $errors.Add("Scope targets excluded resource group '$rgName'.")
            }
        }
        $rgAllowed = $false
        foreach ($alPfx in @($scopeRules['allowedResourceGroupPrefixes'])) {
            if ($rgName.StartsWith([string]$alPfx, [System.StringComparison]::OrdinalIgnoreCase)) {
                $rgAllowed = $true
                break
            }
        }
        if (-not $rgAllowed) {
            $errors.Add("Scope resource group '$rgName' is outside allowedResourceGroupPrefixes.")
        }
    }
    elseif ($scope -match '\A/subscriptions/[0-9a-fA-F-]{36}\z') {
        if (-not $isChainedRbacAdmin) {
            $errors.Add("Subscription-wide scope '$scope' is forbidden outside 4-dimension ABAC-conditioned chained delegation.")
        }
    }
    else {
        $errors.Add("Invalid or unsupported scope '$scope'.")
    }

    # Dimension 4: Actions rules
    if ($RoleAssignmentSpec.Contains('actions') -and $RoleAssignmentSpec['actions'] -is [System.Collections.IList]) {
        $allowedActions = @($policy['actionRules']['allowedRoleAssignmentActions'])
        foreach ($act in $RoleAssignmentSpec['actions']) {
            if ($allowedActions -notcontains [string]$act) {
                $errors.Add("Action '$([string]$act)' is outside allowedRoleAssignmentActions.")
            }
        }
    }

    return [pscustomobject]@{
        Allowed = ($errors.Count -eq 0)
        Errors  = @($errors.ToArray())
    }
}

function New-RunnerEucBenchmarkRunBundle {

<#
.SYNOPSIS
Runs allowlist-first archive redaction and emits a schema-validated euc-benchmark-run/v2 bundle.

.DESCRIPTION
Invokes Invoke-RunnerArchiveRedaction over SourceDirectory into OutputDirectory, stamps
redactedArtifactSha256 alongside batchId, telemetryIntegrity, and lifecycleAttestation,
verifies final UTF-8 bytes without mutating serialized hashes or fields (failing closed on
any unredacted secret, Bearer token, raw-media key, or identifier), validates against
contracts/benchmark-run-v2.schema.json with Test-RunnerJsonSchema -ThrowOnError, and writes
<RunId>.euc-v2.json inside OutputDirectory.

.PARAMETER SourceDirectory
Input directory containing raw run artifacts and/or nested archives.

.PARAMETER OutputDirectory
Target directory where redacted files and <RunId>.euc-v2.json are written.

.PARAMETER RunId
Run bundle identifier matching ^bmv2-[0-9]{8}-[a-z0-9-]{3,64}$.

.PARAMETER BatchId
Immutable batch identifier matching ^[a-z0-9][a-z0-9._-]{2,63}$.

.PARAMETER Mode
Run execution mode (OfflineFixture, SandboxBatch, or ExternalAttach).

.PARAMETER Source
Origin source classification (sandbox, lab, estate, or fixture).

.PARAMETER Platform
Target platform identifier (closed enum or x-* extension, excluding remoting protocols).

.PARAMETER RemotingProtocol
Remoting protocol identifier (rdp-shortpath, rdp-turn, rdp-tcp, hdx, blast, dcv, local-console, or x-*).

.PARAMETER ClientDescriptor
Dictionary describing the client product, version, osPlatform, and decodePath.

.PARAMETER Capabilities
Dictionary of six boolean capability flags declaring observable telemetry channels.

.PARAMETER Covariates
Dictionary of experimental covariates (region, driverNetworkPlacement, sessionModel, billingModel, licensingBasis, priceAsOfUtc).

.PARAMETER Scenario
Scenario descriptor dictionary (scenarioId, version, workloadClass, experimentMode, manifestSha256).

.PARAMETER HardwareDescriptor
Hardware descriptor dictionary (vmSku, vcpu, memoryGiB, osDiskType, gpuSku, gpuVendor, gpuDriverMode, graphicsEncodingPolicy).

.PARAMETER Middleware
Middleware descriptor dictionary (profileManager, appDelivery, osOptimizer, securityStack, exclusionScope).

.PARAMETER DriverTopology
Driver topology dictionary (driverVmSku, driverCount, sessionsPerDriverVm, singleAz, mockSidecarVmSku).

.PARAMETER Correlation
Dual-ended correlation metrics dictionary (driftRateMsPerMin, halfRttUncertaintyMs, wireAttributionValid, and optional distributions).

.PARAMETER Evaluator
Execution-based state evaluator summary dictionary.

.PARAMETER Validity
Run validity summary dictionary (status, reasons, retryCount).

.PARAMETER TelemetryIntegrity
Telemetry integrity attestation dictionary (dailyCapTruncated, ingestionFlushComplete, allLogsUsed).

.PARAMETER LifecycleAttestation
Batch lifecycle attestation dictionary (tornDownClean, residualMetersZero, goBatchApproved, tPlus3Reconciled).

.PARAMETER Cloud
Optional cloud profile identifier (commercial, usgov, ussec, or usnat).

.PARAMETER AirGapped
Optional boolean indicating air-gapped cloud execution.

.PARAMETER HostPoolManagement
Optional host pool management model (standard, automated, or external).

.PARAMETER TopologyMode
Optional subscription topology mode (single-subscription or multi-subscription).

.PARAMETER IdentitySolution
Optional identity solution identifier.

.PARAMETER SecurityPosture
Optional security posture dictionary.

.PARAMETER ExtraKnownValues
Optional list of additional sensitive literal strings to fail closed on if present.

.PARAMETER RepoRoot
Optional repository root directory containing contracts/benchmark-run-v2.schema.json.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$SourceDirectory,

        [Parameter(Mandatory)]
        [string]$OutputDirectory,

        [Parameter(Mandatory)]
        [string]$RunId,

        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter(Mandatory)]
        [ValidateSet('OfflineFixture', 'SandboxBatch', 'ExternalAttach')]
        [string]$Mode,

        [Parameter(Mandatory)]
        [ValidateSet('sandbox', 'lab', 'estate', 'fixture')]
        [string]$Source,

        [Parameter(Mandatory)]
        [string]$Platform,

        [Parameter(Mandatory)]
        [string]$RemotingProtocol,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$ClientDescriptor,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Capabilities,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Covariates,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Scenario,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$HardwareDescriptor,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Middleware,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$DriverTopology,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Correlation,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Evaluator,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Validity,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$TelemetryIntegrity,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$LifecycleAttestation,

        [string]$Cloud = '',

        [Nullable[bool]]$AirGapped = $null,

        [string]$HostPoolManagement = '',

        [string]$TopologyMode = '',

        [string]$IdentitySolution = '',

        [System.Collections.IDictionary]$SecurityPosture = $null,

        [string[]]$ExtraKnownValues = @(),

        [string]$RepoRoot = ''
    )

    if ($RunId -notmatch '\A[A-Za-z0-9._-]{3,128}\z') {
        throw "Invalid RunId '$RunId' (expected safe filename token)."
    }

    $archiveRes = Invoke-RunnerArchiveRedaction `
        -SourceDirectory $SourceDirectory `
        -OutputDirectory $OutputDirectory `
        -ExtraKnownValues $ExtraKnownValues

    $redaction = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $redaction['inBatchScannerRan'] = $true
    $redaction['redactedArtifactSha256'] = [string]$archiveRes.BundleSha256

    $dateStr = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
    $bundle = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $bundle['schema'] = 'euc-benchmark-run/v2'
    $bundle['runId'] = $RunId
    $bundle['date'] = $dateStr
    $bundle['mode'] = $Mode
    $bundle['source'] = $Source
    $bundle['platform'] = $Platform
    if (-not [string]::IsNullOrWhiteSpace($Cloud)) {
        $bundle['cloud'] = $Cloud
    }
    if ($null -ne $AirGapped) {
        $bundle['airGapped'] = [bool]$AirGapped
    }
    if (-not [string]::IsNullOrWhiteSpace($HostPoolManagement)) {
        $bundle['hostPoolManagement'] = $HostPoolManagement
    }
    if (-not [string]::IsNullOrWhiteSpace($TopologyMode)) {
        $bundle['topologyMode'] = $TopologyMode
    }
    if (-not [string]::IsNullOrWhiteSpace($IdentitySolution)) {
        $bundle['identitySolution'] = $IdentitySolution
    }
    if ($null -ne $SecurityPosture) {
        $bundle['securityPosture'] = Copy-RunnerJsonValueInternal -Value $SecurityPosture
    }
    $bundle['remotingProtocol'] = $RemotingProtocol
    $bundle['clientDescriptor'] = Copy-RunnerJsonValueInternal -Value $ClientDescriptor
    $bundle['capabilities'] = Copy-RunnerJsonValueInternal -Value $Capabilities
    $bundle['covariates'] = Copy-RunnerJsonValueInternal -Value $Covariates
    $bundle['batchId'] = $BatchId
    $bundle['telemetryIntegrity'] = Copy-RunnerJsonValueInternal -Value $TelemetryIntegrity
    $bundle['lifecycleAttestation'] = Copy-RunnerJsonValueInternal -Value $LifecycleAttestation
    $bundle['scenario'] = Copy-RunnerJsonValueInternal -Value $Scenario
    $bundle['hardwareDescriptor'] = Copy-RunnerJsonValueInternal -Value $HardwareDescriptor
    $bundle['middleware'] = Copy-RunnerJsonValueInternal -Value $Middleware
    $bundle['driverTopology'] = Copy-RunnerJsonValueInternal -Value $DriverTopology
    $bundle['correlation'] = Copy-RunnerJsonValueInternal -Value $Correlation
    $bundle['evaluator'] = Copy-RunnerJsonValueInternal -Value $Evaluator
    $bundle['validity'] = Copy-RunnerJsonValueInternal -Value $Validity
    $bundle['redaction'] = $redaction

    $bundleJson = $bundle | ConvertTo-Json -Depth 16
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false, $true)
    $bundleBytes = $utf8NoBom.GetBytes($bundleJson)

    $rxCulture = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    $rxIgnoreCase = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor $rxCulture

    [void](Test-RunnerRedactedBytes -Bytes $bundleBytes -KnownValues $ExtraKnownValues -ContextLabel "$RunId.euc-v2")
    if ([regex]::IsMatch($bundleJson, '\bBearer\s+[A-Za-z0-9._~+/=-]{8,}', $rxIgnoreCase, $script:RegexTimeout)) {
        throw "Fail-closed bundle redaction check failed for '$RunId': Bearer token detected."
    }
    if ([regex]::IsMatch($bundleJson, '"(?:screenshot|screenshotBase64|windowTitle)"\s*:', $rxIgnoreCase, $script:RegexTimeout)) {
        throw "Fail-closed bundle redaction check failed for '$RunId': disallowed raw-media field detected."
    }

    $preserveTokens = [System.Collections.Generic.List[string]]::new()
    if ($Scenario.Contains('manifestSha256') -and -not [string]::IsNullOrWhiteSpace([string]$Scenario['manifestSha256'])) {
        $preserveTokens.Add([string]$Scenario['manifestSha256'])
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$archiveRes.BundleSha256)) {
        $preserveTokens.Add([string]$archiveRes.BundleSha256)
    }
    $scrubCheck = Protect-RunnerRedactedText `
        -Text $bundleJson `
        -ExtraKnownValues $ExtraKnownValues `
        -PreserveHexTokens $preserveTokens.ToArray() `
        -RepoRoot $RepoRoot
    if ($scrubCheck -cne $bundleJson) {
        throw "Fail-closed bundle redaction check failed for '$RunId': unredacted pattern detected in serialized bundle."
    }

    $root = Get-RunnerRepoRootInternal -RepoRoot $RepoRoot
    $schemaPath = Join-Path $root 'contracts/benchmark-run-v2.schema.json'
    $schema = Read-RunnerJsonSafe -Path $schemaPath
    $parsedBundle = Read-RunnerJsonSafe -RawText $bundleJson
    [void](Test-RunnerJsonSchema -Data $parsedBundle -Schema $schema -RootSchema $schema -ThrowOnError)

    $outDirFull = Assert-RunnerSafeLocalPathInternal -Path $archiveRes.OutputDirectory -Purpose 'BundleOutputDirectory'
    $bundlePath = Join-Path $outDirFull "$RunId.euc-v2.json"
    Assert-RunnerNoReparsePointInSubtreeInternal -BasePath $outDirFull -TargetPath $bundlePath
    [System.IO.File]::WriteAllBytes($bundlePath, $bundleBytes)

    return [pscustomobject]@{
        BundlePath             = $bundlePath
        Bundle                 = $parsedBundle
        RedactedArtifactSha256 = [string]$archiveRes.BundleSha256
        ArchiveResult          = $archiveRes
    }
}

function Test-RunnerC25PinGate {

<#
.SYNOPSIS
Verifies PINS.json integrity against contracts/benchmark-result.schema.json and gates C25 v2 profile exports.

.DESCRIPTION
Reads PINS.json and contracts/benchmark-result.schema.json without modifying either file,
confirms the schema SHA-256 digest matches PINS.json, and verifies whether TargetProfileId
is present in the pinned C25 profile.id enum. Unpinned profiles are refused until PINS.json
advances to an avd-assess release containing them.

.PARAMETER RepoRoot
Optional repository root directory containing PINS.json and contracts/benchmark-result.schema.json.

.PARAMETER TargetProfileId
Optional profile identifier to test against the pinned C25 profile.id enum.
#>
    [CmdletBinding()]
    param(
        [string]$RepoRoot = '',

        [string]$TargetProfileId = ''
    )

    $root = Get-RunnerRepoRootInternal -RepoRoot $RepoRoot
    $pinsPath = Join-Path $root 'PINS.json'
    $pins = Read-RunnerJsonSafe -Path $pinsPath
    $release = if ($pins.Contains('release')) { [string]$pins['release'] } else { '' }

    $schemaRel = 'contracts/benchmark-result.schema.json'
    if (-not $pins.Contains('hashes') -or -not $pins['hashes'].Contains($schemaRel)) {
        return [pscustomobject]@{
            PinValid            = $false
            Release             = $release
            ProfileAllowedInC25 = $false
            Reason              = "PINS.json missing hash entry for '$schemaRel'."
        }
    }

    $expectedHash = ([string]$pins['hashes'][$schemaRel]).ToLowerInvariant()
    $schemaPath = Join-Path $root $schemaRel
    if (-not (Test-Path -LiteralPath $schemaPath -PathType Leaf)) {
        return [pscustomobject]@{
            PinValid            = $false
            Release             = $release
            ProfileAllowedInC25 = $false
            Reason              = "Pinned schema file missing: '$schemaRel'."
        }
    }

    $actualHash = Get-RunnerSha256Hex -Path $schemaPath
    $pinValid = ($actualHash -ceq $expectedHash)
    if (-not $pinValid) {
        return [pscustomobject]@{
            PinValid            = $false
            Release             = $release
            ProfileAllowedInC25 = $false
            Reason              = "SHA-256 mismatch for '$schemaRel': expected '$expectedHash', got '$actualHash'."
        }
    }

    $resultSchema = Read-RunnerJsonSafe -Path $schemaPath
    $allowedProfiles = @($resultSchema['properties']['profile']['properties']['id']['enum'])
    if ([string]::IsNullOrWhiteSpace($TargetProfileId)) {
        return [pscustomobject]@{
            PinValid            = $true
            Release             = $release
            ProfileAllowedInC25 = $true
            Reason              = "PINS.json ($release) verified against '$schemaRel'."
        }
    }

    $allowed = ($allowedProfiles -contains $TargetProfileId)
    $reason = if ($allowed) {
        "Profile '$TargetProfileId' is allowed in pinned C25 schema ($release)."
    }
    else {
        "Profile '$TargetProfileId' is not in pinned C25 profile.id enum for release '$release'; keep in euc-benchmark-run/v2 until PINS.json advances."
    }

    return [pscustomobject]@{
        PinValid            = $true
        Release             = $release
        ProfileAllowedInC25 = $allowed
        Reason              = $reason
    }
}

function Resolve-RunnerHandoffMetadata {

<#
.SYNOPSIS
Validates and normalizes both federalavd-handoff/v1 and avd-federalavd-handoff/v1 handoff contracts.

.DESCRIPTION
Fails closed on unsupported schemas or invalid ARM IDs. For federalavd-handoff/v1,
requires exportMode == 'local-attach', real ARM resource IDs in outputs.hostPoolResourceId,
outputs.hostResourceGroupId, and outputs.createdResourceGroups, maps path to
hostPoolManagement ('automated' -> 'automated', 'standard'|'poc' -> 'standard'), and
extracts optional outputs.logAnalyticsWorkspaceResourceId. For avd-federalavd-handoff/v1,
validates against contracts/federalavd-handoff.schema.json unless -RequireLocalAttach is set.

.PARAMETER Handoff
Parsed handoff dictionary read from federalavd-handoff-local-attach.json or a handoff file.

.PARAMETER ContractRoot
Optional repository root directory containing contracts/federalavd-handoff.schema.json.

.PARAMETER RepoRoot
Optional repository root directory alias used when ContractRoot is omitted.

.PARAMETER RequireLocalAttach
Require a local-attach federalavd-handoff/v1 payload with real ARM IDs and fail closed on metadata-only handoffs.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Handoff,

        [string]$ContractRoot = '',

        [string]$RepoRoot = '',

        [switch]$RequireLocalAttach
    )

    $root = if (-not [string]::IsNullOrWhiteSpace($ContractRoot)) {
        Get-RunnerRepoRootInternal -RepoRoot $ContractRoot
    }
    else {
        Get-RunnerRepoRootInternal -RepoRoot $RepoRoot
    }

    $schemaName = if ($Handoff.Contains('schema')) { [string]$Handoff['schema'] } else { '' }
    $rxOpts = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    $armRgRx = [regex]::new('\A/subscriptions/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/resourceGroups/[A-Za-z0-9._()-]{1,90}\z', $rxOpts, $script:RegexTimeout)
    $armResRx = [regex]::new('\A/subscriptions/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/resourceGroups/[A-Za-z0-9._()-]{1,90}/providers/[^\s]+\z', $rxOpts, $script:RegexTimeout)
    $sha40Rx = [regex]::new('\A[0-9a-f]{40}\z', $rxOpts, $script:RegexTimeout)

    if ($schemaName -ceq 'federalavd-handoff/v1') {
        $exportMode = if ($Handoff.Contains('exportMode')) { [string]$Handoff['exportMode'] } else { '' }
        if ($exportMode -cne 'local-attach') {
            throw "federalavd-handoff/v1 requires exportMode 'local-attach' (got '$exportMode')."
        }

        $pathVal = if ($Handoff.Contains('path')) { [string]$Handoff['path'] } else { '' }
        $hpMgmt = switch ($pathVal) {
            'automated' { 'automated' }
            'standard' { 'standard' }
            'poc' { 'standard' }
            default { throw "Unsupported federalavd-handoff/v1 path '$pathVal'." }
        }

        $fedRef = if ($Handoff.Contains('federalAvdRef')) { [string]$Handoff['federalAvdRef'] } else { '' }
        if (-not [string]::IsNullOrWhiteSpace($fedRef) -and -not $sha40Rx.IsMatch($fedRef)) {
            throw "Invalid federalAvdRef '$fedRef' in federalavd-handoff/v1."
        }

        if (-not $Handoff.Contains('outputs') -or $Handoff['outputs'] -isnot [System.Collections.IDictionary]) {
            throw 'federalavd-handoff/v1 is missing outputs object.'
        }
        $outputs = $Handoff['outputs']

        $hpResId = if ($outputs.Contains('hostPoolResourceId')) { [string]$outputs['hostPoolResourceId'] } else { '' }
        if (-not $armResRx.IsMatch($hpResId)) {
            throw "federalavd-handoff/v1 outputs.hostPoolResourceId must be a real ARM resource ID (got '$hpResId')."
        }

        $hostRgId = if ($outputs.Contains('hostResourceGroupId')) { [string]$outputs['hostResourceGroupId'] } else { '' }
        if (-not $armRgRx.IsMatch($hostRgId)) {
            throw "federalavd-handoff/v1 outputs.hostResourceGroupId must be a real ARM resource group ID (got '$hostRgId')."
        }

        if (-not $outputs.Contains('createdResourceGroups') -or $outputs['createdResourceGroups'] -isnot [System.Collections.IList] -or @($outputs['createdResourceGroups']).Count -eq 0) {
            throw 'federalavd-handoff/v1 outputs.createdResourceGroups must be a non-empty array of ARM resource group IDs.'
        }
        $createdRgs = [System.Collections.Generic.List[string]]::new()
        foreach ($rgEntry in @($outputs['createdResourceGroups'])) {
            $rgStr = [string]$rgEntry
            if (-not $armRgRx.IsMatch($rgStr)) {
                throw "federalavd-handoff/v1 outputs.createdResourceGroups contains invalid ARM resource group ID '$rgStr'."
            }
            if (-not $createdRgs.Contains($rgStr)) {
                $createdRgs.Add($rgStr)
            }
        }

        $laResId = $null
        if ($outputs.Contains('logAnalyticsWorkspaceResourceId') -and -not [string]::IsNullOrWhiteSpace([string]$outputs['logAnalyticsWorkspaceResourceId'])) {
            $laCandidate = [string]$outputs['logAnalyticsWorkspaceResourceId']
            if (-not $armResRx.IsMatch($laCandidate)) {
                throw "federalavd-handoff/v1 outputs.logAnalyticsWorkspaceResourceId must be a valid ARM resource ID (got '$laCandidate')."
            }
            $laResId = $laCandidate
        }

        $wsResId = if ($outputs.Contains('workspaceResourceId') -and -not [string]::IsNullOrWhiteSpace([string]$outputs['workspaceResourceId'])) {
            $wsCand = [string]$outputs['workspaceResourceId']
            if (-not $armResRx.IsMatch($wsCand)) { throw "Invalid outputs.workspaceResourceId '$wsCand'." }
            $wsCand
        }
        else { $null }

        $vnetResId = if ($outputs.Contains('vnetResourceId') -and -not [string]::IsNullOrWhiteSpace([string]$outputs['vnetResourceId'])) {
            $vnCand = [string]$outputs['vnetResourceId']
            if (-not $armResRx.IsMatch($vnCand)) { throw "Invalid outputs.vnetResourceId '$vnCand'." }
            $vnCand
        }
        else { $null }

        $subIds = if ($outputs.Contains('subscriptionIds') -and $outputs['subscriptionIds'] -is [System.Collections.IList]) {
            @($outputs['subscriptionIds'] | ForEach-Object { [string]$_ })
        }
        else { @() }
        $subnetIds = if ($outputs.Contains('subnetResourceIds') -and $outputs['subnetResourceIds'] -is [System.Collections.IList]) {
            @($outputs['subnetResourceIds'] | ForEach-Object { [string]$_ })
        }
        else { @() }
        $policyAssignIds = if ($outputs.Contains('policyAssignmentIds') -and $outputs['policyAssignmentIds'] -is [System.Collections.IList]) {
            @($outputs['policyAssignmentIds'] | ForEach-Object { [string]$_ })
        }
        else { @() }
        $policyDefIds = if ($outputs.Contains('policyDefinitionIds') -and $outputs['policyDefinitionIds'] -is [System.Collections.IList]) {
            @($outputs['policyDefinitionIds'] | ForEach-Object { [string]$_ })
        }
        else { @() }
        $roleAssignIds = if ($outputs.Contains('roleAssignmentIds') -and $outputs['roleAssignmentIds'] -is [System.Collections.IList]) {
            @($outputs['roleAssignmentIds'] | ForEach-Object { [string]$_ })
        }
        else { @() }

        $normalized = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $normalized['schema'] = 'federalavd-handoff/v1'
        $normalized['exportMode'] = 'local-attach'
        $normalized['path'] = $pathVal
        $normalized['hostPoolManagement'] = $hpMgmt
        $normalized['cloud'] = if ($Handoff.Contains('cloud')) { [string]$Handoff['cloud'] } else { '' }
        $normalized['identitySolution'] = if ($Handoff.Contains('identitySolution')) { [string]$Handoff['identitySolution'] } else { '' }
        $normalized['isLab'] = if ($Handoff.Contains('isLab')) { [bool]$Handoff['isLab'] } else { $false }
        $normalized['externalAttachEligible'] = if ($Handoff.Contains('externalAttachEligible')) { [bool]$Handoff['externalAttachEligible'] } else { $false }
        $normalized['automatedHostPool'] = if ($Handoff.Contains('automatedHostPool')) { [bool]$Handoff['automatedHostPool'] } else { ($hpMgmt -ceq 'automated') }
        $normalized['federalAvdRef'] = $fedRef
        $normalized['hostPoolResourceId'] = $hpResId
        $normalized['hostResourceGroupId'] = $hostRgId
        $normalized['createdResourceGroups'] = @($createdRgs.ToArray())
        $normalized['logAnalyticsWorkspaceResourceId'] = $laResId
        $normalized['subscriptionIds'] = $subIds
        $normalized['workspaceResourceId'] = $wsResId
        $normalized['vnetResourceId'] = $vnetResId
        $normalized['subnetResourceIds'] = $subnetIds
        $normalized['labRunId'] = if ($outputs.Contains('labRunId')) { [string]$outputs['labRunId'] } else { '' }
        $normalized['policyAssignmentIds'] = $policyAssignIds
        $normalized['policyDefinitionIds'] = $policyDefIds
        $normalized['roleAssignmentIds'] = $roleAssignIds
        $normalized['raw'] = Copy-RunnerJsonValueInternal -Value $Handoff
        return $normalized
    }
    elseif ($schemaName -ceq 'avd-federalavd-handoff/v1') {
        if ($RequireLocalAttach) {
            throw 'avd-federalavd-handoff/v1 is a metadata-only handoff and does not satisfy -RequireLocalAttach.'
        }
        $schemaPath = Join-Path $root 'contracts/federalavd-handoff.schema.json'
        $handoffSchema = Read-RunnerJsonSafe -Path $schemaPath
        [void](Test-RunnerJsonSchema -Data $Handoff -Schema $handoffSchema -RootSchema $handoffSchema -ThrowOnError)

        $hpMgmt = [string]$Handoff['hostPoolManagement']
        $normalized = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $normalized['schema'] = 'avd-federalavd-handoff/v1'
        $normalized['exportMode'] = 'metadata-only'
        $normalized['path'] = $null
        $normalized['hostPoolManagement'] = $hpMgmt
        $normalized['cloud'] = [string]$Handoff['cloud']
        $normalized['identitySolution'] = [string]$Handoff['identitySolution']
        $normalized['isLab'] = $null
        $normalized['externalAttachEligible'] = $null
        $normalized['automatedHostPool'] = ($hpMgmt -ceq 'automated')
        $normalized['federalAvdRef'] = ''
        $normalized['hostPoolResourceId'] = $null
        $normalized['hostResourceGroupId'] = $null
        $normalized['createdResourceGroups'] = @()
        $normalized['logAnalyticsWorkspaceResourceId'] = $null
        $normalized['subscriptionIds'] = @()
        $normalized['workspaceResourceId'] = $null
        $normalized['vnetResourceId'] = $null
        $normalized['subnetResourceIds'] = @()
        $normalized['labRunId'] = ''
        $normalized['policyAssignmentIds'] = @()
        $normalized['policyDefinitionIds'] = @()
        $normalized['roleAssignmentIds'] = @()
        $normalized['raw'] = Copy-RunnerJsonValueInternal -Value $Handoff
        return $normalized
    }
    else {
        throw "Unsupported handoff schema '$schemaName' (expected 'federalavd-handoff/v1' or 'avd-federalavd-handoff/v1')."
    }
}

function Get-RunnerQueueBatchDigests {

<#
.SYNOPSIS
Computes canonical BatchHash and BatchEstimateDigest values for sandbox-queue-batch/v1 manifests.

.DESCRIPTION
Computes BatchHash over the canonical JSON representation of QueueBatchObject excluding
derived or volatile fields (batchHash, batchEstimateDigest, approval, signature, createdAtUtc),
and computes BatchEstimateDigest over the canonical priced manifest fields (schema, batchId,
targetSandbox, executionSurface, guardBackend, cloudProfile, caps, orderedGroups pricing/timing
projections, totalEstimateUsd, and totalCeilingUsd).

.PARAMETER QueueBatchObject
Queue-batch manifest dictionary conforming to sandbox-queue-batch/v1.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$QueueBatchObject
    )

    $cleanQueue = Copy-RunnerJsonValueInternal -Value $QueueBatchObject
    foreach ($derivedKey in @('batchHash', 'batchEstimateDigest', 'approval', 'signature', 'createdAtUtc')) {
        if ($cleanQueue.Contains($derivedKey)) {
            $cleanQueue.Remove($derivedKey)
        }
    }
    $batchHash = Get-RunnerSha256Hex -Text (ConvertTo-RunnerCanonicalJson -InputObject $cleanQueue)

    $estGroups = [System.Collections.Generic.List[object]]::new()
    if ($QueueBatchObject.Contains('orderedGroups') -and $null -ne $QueueBatchObject['orderedGroups']) {
        foreach ($g in @($QueueBatchObject['orderedGroups'])) {
            if ($null -eq $g) { continue }
            $gObj = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            $gObj['groupId'] = [string]$g['groupId']
            $gObj['deploymentKey'] = [string]$g['deploymentKey']
            $gObj['region'] = [string]$g['region']
            $gObj['pricingSource'] = [string]$g['pricingSource']
            $gObj['groupEstimatedHours'] = $g['groupEstimatedHours']
            $gObj['deadlineHours'] = $g['deadlineHours']
            $gObj['plannedCeilingHours'] = $g['plannedCeilingHours']
            $gObj['estimateUsd'] = $g['estimateUsd']
            $gObj['runnerMaxUsd'] = $g['runnerMaxUsd']
            $gObj['approvedCeilingUsd'] = $g['approvedCeilingUsd']
            $estGroups.Add($gObj)
        }
    }

    $estInput = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $estInput['schema'] = [string]$QueueBatchObject['schema']
    $estInput['batchId'] = [string]$QueueBatchObject['batchId']
    $estInput['targetSandbox'] = [string]$QueueBatchObject['targetSandbox']
    $estInput['executionSurface'] = [string]$QueueBatchObject['executionSurface']
    $estInput['guardBackend'] = [string]$QueueBatchObject['guardBackend']
    $estInput['cloudProfile'] = [string]$QueueBatchObject['cloudProfile']
    $estInput['caps'] = Copy-RunnerJsonValueInternal -Value $QueueBatchObject['caps']
    $estInput['orderedGroups'] = $estGroups.ToArray()
    $estInput['totalEstimateUsd'] = $QueueBatchObject['totalEstimateUsd']
    $estInput['totalCeilingUsd'] = $QueueBatchObject['totalCeilingUsd']

    $batchEstimateDigest = Get-RunnerSha256Hex -Text (ConvertTo-RunnerCanonicalJson -InputObject $estInput)

    return [pscustomobject]@{
        BatchHash           = $batchHash
        BatchEstimateDigest = $batchEstimateDigest
    }
}

function New-RunnerQueueBatchClaim {

<#
.SYNOPSIS
Creates an immutable avd-batch-claim/v1 claim record from an approved sandbox-queue-batch/v1 manifest.

.DESCRIPTION
Validates the single-use approval record via Test-RunnerApprovalRecord, confirms
QueueBatchConfig uses sandbox-queue-batch/v1, verifies Approval.expiresAtUtc covers
NowUtc plus the sum of remaining orderedGroups[].plannedCeilingHours without double-counting
LaunchGraceHours on top of NowUtc, and validates the emitted claim against
contracts/approval.schema.json#/$defs/batchClaim.

.PARAMETER Approval
Approval dictionary conforming to avd-benchmark-approval/v1 with manifestSchema sandbox-queue-batch/v1.

.PARAMETER QueueBatchConfig
Queue-batch configuration dictionary conforming to sandbox-queue-batch/v1.

.PARAMETER LaunchGraceHours
Launch grace period in hours recorded as metadata on the claim (default 2.0). Not added to NowUtc execution ceiling check.

.PARAMETER NowUtc
Reference UTC timestamp anchoring claimedAtUtc and remaining TTL validation.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Approval,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$QueueBatchConfig,

        [ValidateRange(0.0, 24.0)]
        [double]$LaunchGraceHours = 2.0,

        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )

    if (-not $QueueBatchConfig.Contains('schema') -or [string]$QueueBatchConfig['schema'] -cne 'sandbox-queue-batch/v1') {
        throw "QueueBatchConfig.schema must be 'sandbox-queue-batch/v1' (got '$($QueueBatchConfig['schema'])')."
    }

    [void](Test-RunnerApprovalRecord -Approval $Approval -BatchConfig $QueueBatchConfig -NowUtc $NowUtc)

    $remainingExecutionHours = 0.0
    $unclosedGroupIds = [System.Collections.Generic.List[string]]::new()
    if ($QueueBatchConfig.Contains('orderedGroups') -and $null -ne $QueueBatchConfig['orderedGroups']) {
        foreach ($g in @($QueueBatchConfig['orderedGroups'])) {
            if ($null -eq $g) { continue }
            $unclosedGroupIds.Add([string]$g['groupId'])
            $remainingExecutionHours += [double]$g['plannedCeilingHours']
        }
    }

    $now = $NowUtc.ToUniversalTime()
    $expiresTs = Test-RunnerIsoUtcTimestampInternal -Value ([string]$Approval['expiresAtUtc'])
    if (-not $expiresTs.Valid) {
        throw 'Approval expiresAtUtc timestamp is invalid.'
    }

    $requiredMinExpiry = $now.AddHours($remainingExecutionHours)
    if ($expiresTs.ParsedUtc -lt $requiredMinExpiry) {
        $reqStr = $requiredMinExpiry.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        throw "Approval expiresAtUtc '$($Approval['expiresAtUtc'])' is earlier than required remaining execution ceiling '$reqStr' ($remainingExecutionHours h) (BATCH_CLAIM_EXPIRED)."
    }

    $claim = [ordered]@{
        schema           = 'avd-batch-claim/v1'
        batchId          = [string]$QueueBatchConfig['batchId']
        batchHash        = [string]$Approval['batchHash']
        nonce            = [string]$Approval['nonce']
        claimedAtUtc     = $now.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        expiresAtUtc     = $expiresTs.ParsedUtc.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        launchGraceHours = [double]$LaunchGraceHours
        unclosedGroupIds = @($unclosedGroupIds.ToArray())
    }

    $schemaPath = Join-Path (Get-RunnerRepoRootInternal) 'contracts/approval.schema.json'
    $approvalSchema = Read-RunnerJsonSafe -Path $schemaPath
    if (-not $approvalSchema.Contains('$defs') -or -not $approvalSchema['$defs'].Contains('batchClaim')) {
        throw 'contracts/approval.schema.json is missing $defs.batchClaim (fail-closed).'
    }
    [void](Test-RunnerJsonSchema -Data $claim -Schema $approvalSchema['$defs']['batchClaim'] -RootSchema $approvalSchema -ThrowOnError)

    return $claim
}

function Test-RunnerQueueBatchClaim {

<#
.SYNOPSIS
Validates an immutable avd-batch-claim/v1 record against a sandbox-queue-batch/v1 manifest and expiry time.

.DESCRIPTION
Validates BatchClaim against contracts/approval.schema.json#/$defs/batchClaim, confirms
QueueBatchConfig uses sandbox-queue-batch/v1, checks batchId and recomputed BatchHash
parity, and fails closed with an expiry marker when NowUtc >= BatchClaim.expiresAtUtc.

.PARAMETER BatchClaim
Batch claim dictionary conforming to avd-batch-claim/v1.

.PARAMETER QueueBatchConfig
Queue-batch configuration dictionary conforming to sandbox-queue-batch/v1.

.PARAMETER NowUtc
Reference UTC timestamp used to verify the claim has not expired.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$BatchClaim,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$QueueBatchConfig,

        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )

    $schemaPath = Join-Path (Get-RunnerRepoRootInternal) 'contracts/approval.schema.json'
    $approvalSchema = Read-RunnerJsonSafe -Path $schemaPath
    if (-not $approvalSchema.Contains('$defs') -or -not $approvalSchema['$defs'].Contains('batchClaim')) {
        throw 'contracts/approval.schema.json is missing $defs.batchClaim (fail-closed).'
    }
    [void](Test-RunnerJsonSchema -Data $BatchClaim -Schema $approvalSchema['$defs']['batchClaim'] -RootSchema $approvalSchema -ThrowOnError)

    if (-not $QueueBatchConfig.Contains('schema') -or [string]$QueueBatchConfig['schema'] -cne 'sandbox-queue-batch/v1') {
        throw "QueueBatchConfig.schema must be 'sandbox-queue-batch/v1' (got '$($QueueBatchConfig['schema'])')."
    }

    $batchId = [string]$QueueBatchConfig['batchId']
    if ([string]$BatchClaim['batchId'] -cne $batchId) {
        throw "BatchClaim batchId '$($BatchClaim['batchId'])' does not match QueueBatchConfig.batchId '$batchId'."
    }

    $digests = Get-RunnerQueueBatchDigests -QueueBatchObject $QueueBatchConfig
    if ($QueueBatchConfig.Contains('batchHash') -and -not [string]::IsNullOrWhiteSpace([string]$QueueBatchConfig['batchHash']) -and ([string]$QueueBatchConfig['batchHash'] -cne $digests.BatchHash)) {
        throw "QueueBatchConfig embedded batchHash mismatch: expected '$($digests.BatchHash)', got '$($QueueBatchConfig['batchHash'])'."
    }
    if ([string]$BatchClaim['batchHash'] -cne $digests.BatchHash) {
        throw "BatchClaim batchHash mismatch: expected '$($digests.BatchHash)', got '$($BatchClaim['batchHash'])'."
    }

    $claimedTs = Test-RunnerIsoUtcTimestampInternal -Value ([string]$BatchClaim['claimedAtUtc'])
    $expiresTs = Test-RunnerIsoUtcTimestampInternal -Value ([string]$BatchClaim['expiresAtUtc'])
    if (-not $claimedTs.Valid -or -not $expiresTs.Valid) {
        throw 'BatchClaim claimedAtUtc or expiresAtUtc timestamp is invalid.'
    }

    $now = $NowUtc.ToUniversalTime()
    if ($now -ge $expiresTs.ParsedUtc) {
        throw "BatchClaim expired at '$($BatchClaim['expiresAtUtc'])' (BATCH_CLAIM_EXPIRED)."
    }
    if ($claimedTs.ParsedUtc -ge $expiresTs.ParsedUtc) {
        throw 'BatchClaim claimedAtUtc must precede expiresAtUtc.'
    }

    return [pscustomobject]@{
        Valid            = $true
        BatchId          = $batchId
        BatchHash        = $digests.BatchHash
        Nonce            = [string]$BatchClaim['nonce']
        ClaimedAtUtc     = $claimedTs.ParsedUtc
        ExpiresAtUtc     = $expiresTs.ParsedUtc
        UnclosedGroupIds = @($BatchClaim['unclosedGroupIds'] | ForEach-Object { [string]$_ })
    }
}

function Format-RunnerCloseoutResultLine {

<#
.SYNOPSIS
Redacts and sanitizes a closeout resultLine string into safe single-line printable ASCII.

.DESCRIPTION
Runs Protect-RunnerRedactedText and Test-RunnerRedactedBytes (failing closed if any
secret, PII, FQDN, or GUID survives), strips Markdown links, raw http(s) URLs, and HTML
tags (preserving redaction placeholders), replaces pipes and backticks, collapses
whitespace/control characters to single spaces, strips non-ASCII, truncates to MaxLength
(16..240), and verifies final UTF-8 bytes and closeout-manifest/v1 resultLine compliance.

.PARAMETER Text
Raw status or closeout summary text to sanitize.

.PARAMETER ExtraKnownValues
Optional extra literal sensitive identifiers passed to Protect-RunnerRedactedText and Test-RunnerRedactedBytes.

.PARAMETER PreserveHexTokens
Optional 64-character hex digest tokens to preserve across hex scrubbing.

.PARAMETER RepoRoot
Optional repository root directory passed to Protect-RunnerRedactedText.

.PARAMETER MaxLength
Maximum permitted character length for the formatted result line (16..240, default 240).
#>
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [string]$Text = '',

        [string[]]$ExtraKnownValues = @(),

        [string[]]$PreserveHexTokens = @(),

        [string]$RepoRoot = '',

        [ValidateRange(16, 240)]
        [int]$MaxLength = 240
    )

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false, $true)
    $rxCulture = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    $rxIgnoreCase = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor $rxCulture

    $redacted = Protect-RunnerRedactedText `
        -Text $Text `
        -ExtraKnownValues $ExtraKnownValues `
        -PreserveHexTokens $PreserveHexTokens `
        -RepoRoot $RepoRoot

    $redactedBytes = $utf8NoBom.GetBytes($redacted)
    [void](Test-RunnerRedactedBytes -Bytes $redactedBytes -KnownValues $ExtraKnownValues -ContextLabel 'closeout-result-line-pre')

    $clean = $redacted
    $clean = [regex]::Replace($clean, '\[([^\]]*)\]\([^)]*\)', '$1', $rxCulture, $script:RegexTimeout)
    $clean = [regex]::Replace($clean, 'https?://\S*', '<url-removed>', $rxIgnoreCase, $script:RegexTimeout)
    $clean = [regex]::Replace($clean, '<(?!(?:secret|token|url-removed|(?:mount|tenant|email|domain|host|user|name|sid|guid|ip)-[0-9]+)>)[ \t]*/?[ \t]*[A-Za-z][^>]*>', '', $rxIgnoreCase, $script:RegexTimeout)
    $clean = [regex]::Replace($clean, '<[ \t]*/?[ \t]*(?:a|img|script|iframe|svg|object|embed|link|meta|style)\b[^>]*', '', $rxIgnoreCase, $script:RegexTimeout)

    $clean = $clean.Replace('|', '/').Replace('`', "'")
    $clean = [regex]::Replace($clean, '[\x00-\x1F\x7F]+', ' ', $rxCulture, $script:RegexTimeout)
    $clean = [regex]::Replace($clean, '[^\x20-\x7E]+', '', $rxCulture, $script:RegexTimeout)
    $clean = [regex]::Replace($clean, ' {2,}', ' ', $rxCulture, $script:RegexTimeout).Trim()

    if ([string]::IsNullOrWhiteSpace($clean)) {
        $clean = 'completed'
    }
    if ($clean.Length -gt $MaxLength) {
        $clean = $clean.Substring(0, $MaxLength).TrimEnd()
    }
    if ([string]::IsNullOrWhiteSpace($clean)) {
        $clean = 'completed'
    }

    $finalBytes = $utf8NoBom.GetBytes($clean)
    [void](Test-RunnerRedactedBytes -Bytes $finalBytes -KnownValues $ExtraKnownValues -ContextLabel 'closeout-result-line-final')

    $safeRx = [regex]::new('\A[\x20-\x5F\x61-\x7B\x7D-\x7E]{1,240}\z', $rxCulture, $script:RegexTimeout)
    if (-not $safeRx.IsMatch($clean)) {
        throw "Formatted closeout resultLine failed printable-ASCII/pipe/backtick check: '$clean'."
    }
    if ([regex]::IsMatch($clean, '\[[^\]]*\]\([^)]*\)', $rxCulture, $script:RegexTimeout) -or
        [regex]::IsMatch($clean, '<[ \t]*/?[ \t]*(?:a|img|script|iframe|svg|object|embed|link|meta|style)\b', $rxIgnoreCase, $script:RegexTimeout) -or
        [regex]::IsMatch($clean, 'https?://', $rxIgnoreCase, $script:RegexTimeout)) {
        throw "Formatted closeout resultLine failed link/tag/URL sanitization check: '$clean'."
    }

    return $clean
}

#endregion

Export-ModuleMember -Function @(
    'Read-RunnerJsonSafe',
    'Test-RunnerJsonSchema',
    'ConvertTo-RunnerCanonicalJson',
    'Get-RunnerSha256Hex',
    'Get-RunnerBatchDigests',
    'Get-RunnerCascadeSchedule',
    'Select-RunnerLiveVmPriceItem',
    'Get-RunnerPrices',
    'Get-RunnerBatchCostEstimate',
    'New-RunnerApprovalRecord',
    'Test-RunnerApprovalRecord',
    'Protect-RunnerRedactedText',
    'Test-RunnerRedactedBytes',
    'Invoke-RunnerArchiveRedaction',
    'Get-RunnerCloudProfile',
    'Test-RunnerAssignableRolePolicy',
    'New-RunnerEucBenchmarkRunBundle',
    'Test-RunnerC25PinGate',
    'Resolve-RunnerHandoffMetadata',
    'Get-RunnerQueueBatchDigests',
    'New-RunnerQueueBatchClaim',
    'Test-RunnerQueueBatchClaim',
    'Format-RunnerCloseoutResultLine'
)
