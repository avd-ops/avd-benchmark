#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Runs a read-only Microsoft Graph Conditional Access, runner RBAC/PIM, and test-user hygiene preflight.

.DESCRIPTION
Queries Microsoft Graph strictly with HTTP GET over read-only scopes (Policy.Read.All and
RoleManagement.Read.Directory, plus User.Read.All only when -RequireUserLookup is set; never
Directory.Read.All). Evaluates enabled and report-only Conditional Access policies against the
first-party AVD and Windows 365 application IDs (kept strictly in source constants and never
emitted in reports), verifies the runner principal holds zero directory/PIM/app write roles,
verifies test users match ^avd-bm-test- with zero directory admin roles, records separate
operator self-attestations (optionally bound to approval.json batchEstimateDigest), redacts all
failures to closed error classes, and passes Protect-AvdV2RunRedaction before emitting JSON.

Note: Microsoft Entra Administrative Units do NOT scope Conditional Access policy administration;
Conditional Access policies are tenant-wide and require Policy.Read.All at tenant scope.

.PARAMETER TenantContextLabel
Opaque non-PII label identifying the tenant context in the redacted preflight report. Defaults to target-tenant.

.PARAMETER TestUserIds
Optional list of synthetic test user object IDs or UPNs evaluated in-memory and never emitted in output.

.PARAMETER TestUserGroupIds
Optional list of synthetic test user group object IDs evaluated in-memory for CA exclusions and role assignments.

.PARAMETER RunnerServicePrincipalId
Optional Entra service principal object GUID of the benchmark runner to check active, PIM, and appRoleAssignments.

.PARAMETER TokenScopesOrRoles
Optional pre-extracted scp or roles claims from the active Graph access token for read-only scope enforcement.

.PARAMETER RequireUserLookup
Requests User.Read.All and performs GET /v1.0/users/{id} lookups on TestUserIds to verify userPrincipalName prefix ^avd-bm-test-.

.PARAMETER CloudProfile
Target Azure cloud profile: commercial, usgov, ussec, or usnat. Defaults to commercial.

.PARAMETER UseDodGraph
When CloudProfile is usgov, selects https://dod-graph.microsoft.us instead of https://graph.microsoft.us.

.PARAMETER GraphEndpointOverride
Explicit HTTPS Graph base URL override (required for ussec and usnat unless -GraphInvoker is injected).

.PARAMETER LicenseEntitlementConfirmed
Operator self-attestation confirming AVD/Entra licensing entitlement for the planned benchmark run.

.PARAMETER IncrementalLicenseCostUsd
Operator self-attestation of incremental license cost in USD (>= 0). Defaults to 0.

.PARAMETER SutLocalNonAdminConfirmed
Operator self-attestation confirming synthetic test users are non-administrators on session host VMs.

.PARAMETER ApprovalFile
Optional path to an approval.json record whose batchEstimateDigest is bound into operatorAttestations.

.PARAMETER OutputPath
Optional destination file path to write the redacted avdbm-ca-preflight/v1 JSON report atomically without BOM.

.PARAMETER GraphInvoker
Optional dependency-injected scriptblock called as ($Method, $Uri) for offline testing; strictly GET-only.

.PARAMETER TokenClaimsProvider
Optional dependency-injected scriptblock returning token scp/roles claims for offline scope validation tests.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$TenantContextLabel = 'target-tenant',

    [Parameter()]
    [string[]]$TestUserIds = @(),

    [Parameter()]
    [string[]]$TestUserGroupIds = @(),

    [Parameter()]
    [string]$RunnerServicePrincipalId = '',

    [Parameter()]
    [string[]]$TokenScopesOrRoles = @(),

    [Parameter()]
    [switch]$RequireUserLookup,

    [Parameter()]
    [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
    [string]$CloudProfile = 'commercial',

    [Parameter()]
    [switch]$UseDodGraph,

    [Parameter()]
    [string]$GraphEndpointOverride = '',

    [Parameter()]
    [switch]$LicenseEntitlementConfirmed,

    [Parameter()]
    [ValidateRange(0, 1000000)]
    [decimal]$IncrementalLicenseCostUsd = 0,

    [Parameter()]
    [switch]$SutLocalNonAdminConfirmed,

    [Parameter()]
    [string]$ApprovalFile = '',

    [Parameter()]
    [string]$OutputPath = '',

    [Parameter()]
    [scriptblock]$GraphInvoker = $null,

    [Parameter()]
    [scriptblock]$TokenClaimsProvider = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Verified Microsoft Learn first-party AVD / Windows 365 app IDs (source-only; NEVER emit in JSON).
$script:AvdAppId             = '9cdead84-a844-4324-93f2-b2e6bb768d07'
$script:WindowsCloudLoginId  = '270efc09-cd0d-444b-a71f-39af4910ec45'
$script:Windows365AppId      = '0af06dc6-e4b5-4f28-818e-e78e62d137a5'
$script:AvdArmProviderAppId  = '50e95039-b200-4007-bc97-8d5790743a63'

$script:GuidRegex = '\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z'

$script:ClosedErrorClasses = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@(
        'AUTH_FAILED',
        'GRAPH_HTTP_403',
        'GRAPH_HTTP_429',
        'GRAPH_HTTP_5XX',
        'GRAPH_TIMEOUT',
        'INVALID_NEXTLINK',
        'INVALID_PAYLOAD',
        'UNEXPECTED_GRAPH_ERROR',
        'PIM_CHECK_UNAVAILABLE',
        'APP_ROLE_UNVERIFIED'
    ),
    [System.StringComparer]::Ordinal
)

function Assert-PreflightSafeFilePath {
    param(
        [Parameter(Mandatory)][string]$TargetPath,
        [Parameter(Mandatory)][string]$Purpose
    )

    if ([string]::IsNullOrWhiteSpace($TargetPath)) {
        throw "$Purpose cannot be empty."
    }
    foreach ($ch in $TargetPath.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 0x20 -or ($code -ge 0x7F -and $code -le 0x9F)) {
            throw "$Purpose contains disallowed control characters."
        }
    }
    if ($TargetPath.StartsWith('\\') -or $TargetPath.StartsWith('//')) {
        throw "$Purpose rejects UNC or device paths."
    }
    $colonPart = if ($TargetPath -match '\A[A-Za-z]:(.*)$') { $Matches[1] } else { $TargetPath }
    if ($colonPart.Contains(':')) {
        throw "$Purpose rejects NTFS alternate data streams or embedded colons."
    }
    if ($TargetPath -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "$Purpose rejects path traversal segments."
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
        if ($null -ne $item -and (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            if ($IsMacOS -and $cur -in @('/var', '/tmp')) { continue }
            throw "$Purpose refuses symlink or reparse point."
        }
    }
    return $full
}

function Write-PreflightAtomicUtf8NoBom {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$Content
    )

    $safeFull = Assert-PreflightSafeFilePath -TargetPath $FilePath -Purpose 'OutputPath'
    $parent = Split-Path -Parent $safeFull
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
    $null = Assert-PreflightSafeFilePath -TargetPath $safeFull -Purpose 'OutputPath'

    $tmpPath = Join-Path $parent (".preflight.$([System.Guid]::NewGuid().ToString('N')).tmp")
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $normalized = $Content.Replace("`r`n", "`n")
    try {
        [System.IO.File]::WriteAllText($tmpPath, $normalized, $utf8NoBom)
        [System.IO.File]::Move($tmpPath, $safeFull, $true)
    }
    finally {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-PreflightProp {
    param(
        [AllowNull()]$Object,
        [Parameter(Mandatory)][string]$Name,
        $Default = $null
    )

    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $Default
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $Default
}

function Get-PreflightLowerStringArray {
    param(
        [AllowNull()]$Object,
        [Parameter(Mandatory)][string]$Name
    )

    $raw = Get-PreflightProp -Object $Object -Name $Name -Default $null
    if ($null -eq $raw) { return ,([string[]]@()) }
    $list = [System.Collections.Generic.List[string]]::new()
    foreach ($item in @($raw)) {
        if ($null -eq $item) { continue }
        $s = ([string]$item).Trim().ToLowerInvariant()
        if (-not [string]::IsNullOrEmpty($s)) {
            $list.Add($s)
        }
    }
    return ,([string[]]$list.ToArray())
}

function New-PreflightSentinelException {
    param(
        [Parameter(Mandatory)][string]$ErrorClass
    )

    if (-not $script:ClosedErrorClasses.Contains($ErrorClass)) {
        $ErrorClass = 'UNEXPECTED_GRAPH_ERROR'
    }
    $ex = [System.InvalidOperationException]::new("Preflight closed error: $ErrorClass")
    $ex.Data['AvdPreflightErrorClass'] = $ErrorClass
    return $ex
}

function ConvertTo-ClosedPreflightErrorClass {
    param([Parameter(Mandatory)]$ErrorRecordOrException)

    $ex = if ($ErrorRecordOrException -is [System.Management.Automation.ErrorRecord]) {
        $ErrorRecordOrException.Exception
    }
    else {
        $ErrorRecordOrException
    }

    $cur = $ex
    while ($null -ne $cur) {
        if ($null -ne $cur.Data -and $cur.Data.Contains('AvdPreflightErrorClass')) {
            $candidate = [string]$cur.Data['AvdPreflightErrorClass']
            if ($script:ClosedErrorClasses.Contains($candidate)) {
                return $candidate
            }
        }
        if ($cur -is [System.TimeoutException] -or $cur -is [System.Threading.Tasks.TaskCanceledException]) {
            return 'GRAPH_TIMEOUT'
        }
        $statusCode = $null
        if ($cur.PSObject.Properties['StatusCode'] -and $null -ne $cur.StatusCode) {
            $statusCode = [int]$cur.StatusCode
        }
        elseif ($cur.PSObject.Properties['Response'] -and $null -ne $cur.Response -and $cur.Response.PSObject.Properties['StatusCode']) {
            $statusCode = [int]$cur.Response.StatusCode
        }
        if ($null -ne $statusCode) {
            if ($statusCode -eq 401) { return 'AUTH_FAILED' }
            if ($statusCode -eq 403) { return 'GRAPH_HTTP_403' }
            if ($statusCode -eq 429) { return 'GRAPH_HTTP_429' }
            if ($statusCode -ge 500 -and $statusCode -le 599) { return 'GRAPH_HTTP_5XX' }
        }
        $msg = [string]$cur.Message
        if ($msg -match '(?i)\b401\b|unauthorized|auth_failed') { return 'AUTH_FAILED' }
        if ($msg -match '(?i)\b403\b|forbidden') { return 'GRAPH_HTTP_403' }
        if ($msg -match '(?i)\b429\b|too many requests|throttl') { return 'GRAPH_HTTP_429' }
        if ($msg -match '(?i)\b50[0-4]\b|service unavailable|internal server error|bad gateway|gateway timeout') { return 'GRAPH_HTTP_5XX' }
        if ($msg -match '(?i)\btimeout\b|\btimed out\b') { return 'GRAPH_TIMEOUT' }

        $cur = $cur.InnerException
    }

    return 'UNEXPECTED_GRAPH_ERROR'
}

function Resolve-PreflightGraphEndpoint {
    param(
        [Parameter(Mandatory)][string]$Cloud,
        [bool]$DodGraph,
        [string]$Override,
        [bool]$HasInvoker
    )

    if ($DodGraph -and $Cloud -ne 'usgov') {
        throw 'UseDodGraph is only supported when CloudProfile is usgov.'
    }

    if (-not [string]::IsNullOrWhiteSpace($Override)) {
        $trimmed = $Override.Trim().TrimEnd('/')
        $parsed = $null
        if (-not [System.Uri]::TryCreate($trimmed, [System.UriKind]::Absolute, [ref]$parsed)) {
            throw 'GraphEndpointOverride must be an absolute HTTPS URI.'
        }
        if ($parsed.Scheme -cne 'https') {
            throw 'GraphEndpointOverride must use https scheme.'
        }
        if (-not [string]::IsNullOrEmpty($parsed.UserInfo)) {
            throw 'GraphEndpointOverride must not contain userinfo.'
        }
        if (-not [string]::IsNullOrEmpty($parsed.Query) -or -not [string]::IsNullOrEmpty($parsed.Fragment)) {
            throw 'GraphEndpointOverride must be a base authority URI without query or fragment.'
        }
        if ($parsed.AbsolutePath -ne '/') {
            throw 'GraphEndpointOverride must not contain a path component.'
        }
        return [pscustomobject]@{
            BaseUrl   = $parsed.GetLeftPart([System.UriPartial]::Authority)
            Authority = $parsed.Authority.ToLowerInvariant()
            Source    = 'override'
        }
    }

    switch ($Cloud) {
        'commercial' {
            return [pscustomobject]@{
                BaseUrl   = 'https://graph.microsoft.com'
                Authority = 'graph.microsoft.com'
                Source    = 'default-commercial'
            }
        }
        'usgov' {
            if ($DodGraph) {
                return [pscustomobject]@{
                    BaseUrl   = 'https://dod-graph.microsoft.us'
                    Authority = 'dod-graph.microsoft.us'
                    Source    = 'dod-usgov'
                }
            }
            return [pscustomobject]@{
                BaseUrl   = 'https://graph.microsoft.us'
                Authority = 'graph.microsoft.us'
                Source    = 'default-usgov'
            }
        }
        default {
            if (-not $HasInvoker) {
                throw "CloudProfile '$Cloud' fails closed unless -GraphEndpointOverride or -GraphInvoker is explicitly provided."
            }
            $fakeAuthority = "graph.$Cloud.invalid"
            return [pscustomobject]@{
                BaseUrl   = "https://$fakeAuthority"
                Authority = $fakeAuthority
                Source    = 'injected'
            }
        }
    }
}

function Expand-PreflightClaimsList {
    param([AllowNull()]$RawClaims)

    $claims = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $RawClaims) { return ,([string[]]@()) }

    $addTokens = {
        param([AllowNull()]$Val)
        if ($null -eq $Val) { return }
        foreach ($entry in @($Val)) {
            if ($null -eq $entry) { continue }
            $text = [string]$entry
            foreach ($tok in ($text -split '\s+')) {
                if (-not [string]::IsNullOrWhiteSpace($tok)) {
                    $claims.Add($tok.Trim())
                }
            }
        }
    }

    if ($RawClaims -is [string] -or $RawClaims -is [System.Collections.IList]) {
        & $addTokens $RawClaims
    }
    else {
        $scpVal = Get-PreflightProp -Object $RawClaims -Name 'scp' -Default $null
        $rolesVal = Get-PreflightProp -Object $RawClaims -Name 'roles' -Default $null
        $scopesVal = Get-PreflightProp -Object $RawClaims -Name 'scopes' -Default $null
        & $addTokens $scpVal
        & $addTokens $rolesVal
        & $addTokens $scopesVal
    }

    return ,([string[]]$claims.ToArray())
}

function Get-PreflightJwtClaimsFromToken {
    param([Parameter(Mandatory)][string]$AccessToken)

    $parts = $AccessToken.Split('.')
    if ($parts.Length -lt 2) {
        return ,([string[]]@())
    }
    $payload = $parts[1].Replace('-', '+').Replace('_', '/')
    $mod = $payload.Length % 4
    if ($mod -eq 2) { $payload += '==' }
    elseif ($mod -eq 3) { $payload += '=' }
    elseif ($mod -eq 1) { return ,([string[]]@()) }

    $bytes = [System.Convert]::FromBase64String($payload)
    $json = [System.Text.Encoding]::UTF8.GetString($bytes)
    $obj = $json | ConvertFrom-Json -AsHashtable
    $expanded = Expand-PreflightClaimsList -RawClaims $obj
    return ,([string[]]@($expanded))
}

function Assert-PreflightReadOnlyClaims {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$GrantedClaims,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$RequiredScopes
    )

    foreach ($claim in @($GrantedClaims)) {
        if ($claim -match '(?i)(ReadWrite|\.Write(\.|\z)|\AWrite\.|AccessAsUser|FullControl|Manage\b|Administer\b)') {
            throw 'Disallowed write scope or role detected in Graph token claims.'
        }
    }

    $grantedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($claim in @($GrantedClaims)) {
        [void]$grantedSet.Add($claim)
    }
    foreach ($req in @($RequiredScopes)) {
        if (-not $grantedSet.Contains($req)) {
            throw "Missing required read-only Graph scope: $req"
        }
    }
}

function Get-PreflightLiveGraphToken {
    param([Parameter(Mandatory)][string]$GraphBaseUrl)

    if (Get-Command -Name 'Get-AzAccessToken' -ErrorAction SilentlyContinue) {
        try {
            $azTok = Get-AzAccessToken -ResourceUrl $GraphBaseUrl -ErrorAction Stop
            $tokStr = [string](Get-PreflightProp -Object $azTok -Name 'Token' -Default '')
            if (-not [string]::IsNullOrWhiteSpace($tokStr)) {
                return $tokStr.Trim()
            }
        }
        catch {
            # Fall through to Azure CLI check if Az context is unavailable.
        }
    }

    if (Get-Command -Name 'az' -ErrorAction SilentlyContinue) {
        try {
            $rawTok = & az account get-access-token --resource $GraphBaseUrl --query accessToken -o tsv 2>$null
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace([string]$rawTok)) {
                return ([string]$rawTok).Trim()
            }
        }
        catch {
            # Handled below as AUTH_FAILED.
        }
    }

    throw (New-PreflightSentinelException -ErrorClass 'AUTH_FAILED')
}

function Test-PreflightNextLink {
    param(
        [Parameter(Mandatory)][string]$NextLink,
        [Parameter(Mandatory)][string]$ExpectedAuthority,
        [Parameter(Mandatory)][string]$ExpectedPathPrefix
    )

    $escapedAuthority = [regex]::Escape($ExpectedAuthority)
    $escapedPrefix = [regex]::Escape($ExpectedPathPrefix.TrimStart('/'))
    $rx = "^https://$escapedAuthority/v1\.0/$escapedPrefix(?:\?|\z)"
    if ($NextLink -notmatch $rx) {
        throw (New-PreflightSentinelException -ErrorClass 'INVALID_NEXTLINK')
    }

    $parsed = $null
    if (-not [System.Uri]::TryCreate($NextLink, [System.UriKind]::Absolute, [ref]$parsed)) {
        throw (New-PreflightSentinelException -ErrorClass 'INVALID_NEXTLINK')
    }
    if ($parsed.Scheme -cne 'https') {
        throw (New-PreflightSentinelException -ErrorClass 'INVALID_NEXTLINK')
    }
    if (-not [string]::IsNullOrEmpty($parsed.UserInfo)) {
        throw (New-PreflightSentinelException -ErrorClass 'INVALID_NEXTLINK')
    }
    if ($parsed.Authority.ToLowerInvariant() -cne $ExpectedAuthority) {
        throw (New-PreflightSentinelException -ErrorClass 'INVALID_NEXTLINK')
    }
    if ($parsed.AbsolutePath -cne "/v1.0/$($ExpectedPathPrefix.TrimStart('/'))") {
        throw (New-PreflightSentinelException -ErrorClass 'INVALID_NEXTLINK')
    }
}

function Invoke-PreflightGraphGet {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [scriptblock]$Invoker = $null,
        [string]$BearerToken = ''
    )

    $method = 'GET'
    if ($null -ne $Invoker) {
        return (& $Invoker $method $Uri)
    }

    $headers = @{
        Authorization = "Bearer $BearerToken"
        Accept        = 'application/json'
    }
    return Invoke-RestMethod -Method Get -Uri $Uri -Headers $headers -TimeoutSec 20
}

function Invoke-PreflightGraphPagedGet {
    param(
        [Parameter(Mandatory)][string]$GraphBaseUrl,
        [Parameter(Mandatory)][string]$ExpectedAuthority,
        [Parameter(Mandatory)][string]$RelativeV1Path,
        [scriptblock]$Invoker = $null,
        [string]$BearerToken = ''
    )

    $cleanPrefix = $RelativeV1Path.TrimStart('/')
    $currentUri = "$GraphBaseUrl/v1.0/$cleanPrefix"
    $items = [System.Collections.Generic.List[object]]::new()
    $visited = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $pageCount = 0
    $maxPages = 50

    while ($true) {
        if (-not $visited.Add($currentUri)) {
            throw (New-PreflightSentinelException -ErrorClass 'INVALID_NEXTLINK')
        }
        $pageCount++
        if ($pageCount -gt $maxPages) {
            throw (New-PreflightSentinelException -ErrorClass 'INVALID_NEXTLINK')
        }

        $resp = Invoke-PreflightGraphGet -Uri $currentUri -Invoker $Invoker -BearerToken $BearerToken
        if ($null -eq $resp) {
            throw (New-PreflightSentinelException -ErrorClass 'INVALID_PAYLOAD')
        }

        $hasValue = $false
        if ($resp -is [System.Collections.IDictionary]) {
            $hasValue = $resp.Contains('value')
        }
        else {
            $hasValue = ($null -ne $resp.PSObject.Properties['value'])
        }
        if (-not $hasValue) {
            throw (New-PreflightSentinelException -ErrorClass 'INVALID_PAYLOAD')
        }

        $pageValues = Get-PreflightProp -Object $resp -Name 'value' -Default $null
        if ($null -ne $pageValues) {
            foreach ($entry in @($pageValues)) {
                if ($null -ne $entry) {
                    $items.Add($entry)
                }
            }
        }

        $nextLink = Get-PreflightProp -Object $resp -Name '@odata.nextLink' -Default $null
        if ($null -eq $nextLink) {
            $nextLink = Get-PreflightProp -Object $resp -Name 'odata.nextLink' -Default $null
        }
        if ($null -eq $nextLink -or [string]::IsNullOrWhiteSpace([string]$nextLink)) {
            break
        }
        $nextUri = [string]$nextLink
        Test-PreflightNextLink -NextLink $nextUri -ExpectedAuthority $ExpectedAuthority -ExpectedPathPrefix $cleanPrefix
        $currentUri = $nextUri
    }

    return ,$items.ToArray()
}

function Test-PreflightWriteOrAdminRoleDefinition {
    param([AllowNull()]$RoleDef)

    if ($null -eq $RoleDef) { return $true }

    $displayName = [string](Get-PreflightProp -Object $RoleDef -Name 'displayName' -Default '')
    $rolePerms = Get-PreflightProp -Object $RoleDef -Name 'rolePermissions' -Default $null
    if ($null -ne $rolePerms) {
        foreach ($perm in @($rolePerms)) {
            $actions = Get-PreflightLowerStringArray -Object $perm -Name 'allowedResourceActions'
            foreach ($act in $actions) {
                if (-not $act.EndsWith('/read')) {
                    return $true
                }
            }
        }
        if ($displayName -match '(?i)\bReader(s)?\b' -and $displayName -notmatch '(?i)\b(Administrator|Writer|Writers)\b') {
            return $false
        }
    }

    if ($displayName -match '(?i)\b(Administrator|Writer|Writers)\b') {
        return $true
    }
    if ($displayName -match '(?i)\bReader(s)?\b') {
        return $false
    }

    # Unknown / custom role definition without explicit read-only actions fails closed.
    return $true
}

# Validate static parameters before any Graph or file operations.
if (-not [string]::IsNullOrWhiteSpace($RunnerServicePrincipalId)) {
    if ($RunnerServicePrincipalId.Trim() -notmatch $script:GuidRegex) {
        throw 'RunnerServicePrincipalId must be a valid GUID.'
    }
}

$safeTestUserInputs = [System.Collections.Generic.List[string]]::new()
foreach ($uid in @($TestUserIds)) {
    if ([string]::IsNullOrWhiteSpace($uid)) { continue }
    $trimmedUid = $uid.Trim()
    if ($trimmedUid -match '[\\/?#&%\s]|(\.\.)') {
        throw 'TestUserIds contains disallowed path or query characters.'
    }
    foreach ($ch in $trimmedUid.ToCharArray()) {
        if ([int]$ch -lt 0x20 -or [int]$ch -ge 0x7F) {
            throw 'TestUserIds contains disallowed control or non-ASCII characters.'
        }
    }
    $safeTestUserInputs.Add($trimmedUid)
}

$safeTestGroupIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($gid in @($TestUserGroupIds)) {
    if ([string]::IsNullOrWhiteSpace($gid)) { continue }
    $trimmedGid = $gid.Trim()
    if ($trimmedGid -notmatch $script:GuidRegex) {
        throw 'TestUserGroupIds entries must be valid GUIDs.'
    }
    [void]$safeTestGroupIds.Add($trimmedGid.ToLowerInvariant())
}

$batchEstimateDigest = $null
if (-not [string]::IsNullOrWhiteSpace($ApprovalFile)) {
    $safeApprovalPath = Assert-PreflightSafeFilePath -TargetPath $ApprovalFile -Purpose 'ApprovalFile'
    if (-not (Test-Path -LiteralPath $safeApprovalPath -PathType Leaf)) {
        throw 'ApprovalFile does not exist.'
    }
    $approvalRaw = Get-Content -LiteralPath $safeApprovalPath -Raw -Encoding utf8
    $approvalObj = $approvalRaw | ConvertFrom-Json -AsHashtable
    $digestCandidate = [string](Get-PreflightProp -Object $approvalObj -Name 'batchEstimateDigest' -Default '')
    if ($digestCandidate -notmatch '\A[0-9a-f]{64}\z') {
        throw 'ApprovalFile is missing a valid 64-character lowercase hex batchEstimateDigest.'
    }
    $batchEstimateDigest = $digestCandidate
}

$endpointInfo = Resolve-PreflightGraphEndpoint `
    -Cloud $CloudProfile `
    -DodGraph $UseDodGraph.IsPresent `
    -Override $GraphEndpointOverride `
    -HasInvoker ($null -ne $GraphInvoker)

$requiredScopes = [System.Collections.Generic.List[string]]::new()
$requiredScopes.Add('Policy.Read.All')
$requiredScopes.Add('RoleManagement.Read.Directory')
if ($RequireUserLookup) {
    $requiredScopes.Add('User.Read.All')
}

$tokenClaimsChecked = $false
$rawClaims = $null
if ($null -ne $TokenClaimsProvider) {
    $provided = & $TokenClaimsProvider
    $rawClaims = Expand-PreflightClaimsList -RawClaims $provided
    $tokenClaimsChecked = $true
}
elseif (@($TokenScopesOrRoles).Count -gt 0) {
    $rawClaims = Expand-PreflightClaimsList -RawClaims $TokenScopesOrRoles
    $tokenClaimsChecked = $true
}

if ($tokenClaimsChecked) {
    Assert-PreflightReadOnlyClaims -GrantedClaims @($rawClaims) -RequiredScopes $requiredScopes.ToArray()
}

$liveBearerToken = ''
if ($null -eq $GraphInvoker) {
    try {
        $liveBearerToken = Get-PreflightLiveGraphToken -GraphBaseUrl $endpointInfo.BaseUrl
        if (-not $tokenClaimsChecked) {
            $jwtClaims = Get-PreflightJwtClaimsFromToken -AccessToken $liveBearerToken
            if (@($jwtClaims).Count -gt 0) {
                Assert-PreflightReadOnlyClaims -GrantedClaims @($jwtClaims) -RequiredScopes $requiredScopes.ToArray()
                $tokenClaimsChecked = $true
            }
        }
    }
    catch {
        if ($_.Exception.Message -match 'Disallowed write scope|Missing required read-only Graph scope') {
            throw
        }
        $errClass = ConvertTo-ClosedPreflightErrorClass -ErrorRecordOrException $_
        if ($errClass -eq 'UNEXPECTED_GRAPH_ERROR') { $errClass = 'AUTH_FAILED' }
        $liveBearerToken = ''
        $authFailedClass = $errClass
    }
}

$errorClasses = [System.Collections.Generic.List[string]]::new()
$failures = [System.Collections.Generic.List[string]]::new()
$warnings = [System.Collections.Generic.List[string]]::new()

$addUnique = {
    param([System.Collections.Generic.List[string]]$List, [string]$Item)
    if (-not $List.Contains($Item)) {
        $List.Add($Item)
    }
}

$policiesEvaluatedCount = 0
$blockingPoliciesCount = 0
$reportingOnlyPoliciesCount = 0
$excludedPoliciesCount = 0
$disabledPoliciesCount = 0
$pimChecked = $false
$runnerHasDirectoryWriteRole = $false
$runnerHasPimWriteRole = $false
$runnerHasWriteAppRole = $false
$runnerAppRoleAssignmentCount = 0
$runnerAppRolesChecked = $false
$testUsersInspectedCount = 0
$testUserPrefixViolations = 0
$testUserAdminRoleCount = 0
$passed = $true

if ($null -eq $GraphInvoker -and [string]::IsNullOrWhiteSpace($liveBearerToken)) {
    $passed = $false
    $cls = if (Get-Variable -Name 'authFailedClass' -ErrorAction SilentlyContinue) { $authFailedClass } else { 'AUTH_FAILED' }
    & $addUnique $errorClasses $cls
    & $addUnique $failures 'graph-auth-failed'
}
else {
    # 1. Resolve test users if -RequireUserLookup is enabled; also validate literal UPN inputs.
    $resolvedTestUserPrincipalIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($uid in $safeTestUserInputs) {
        if ($uid -match $script:GuidRegex) {
            [void]$resolvedTestUserPrincipalIds.Add($uid.ToLowerInvariant())
        }
        elseif ($uid -match '@' -and -not $RequireUserLookup) {
            $testUsersInspectedCount++
            if ($uid -notmatch '\Aavd-bm-test-') {
                $testUserPrefixViolations++
                $passed = $false
                & $addUnique $failures 'test-user-upn-prefix-mismatch'
            }
        }
    }

    if ($RequireUserLookup -and $safeTestUserInputs.Count -gt 0) {
        foreach ($uid in $safeTestUserInputs) {
            try {
                $escapedUid = [System.Uri]::EscapeDataString($uid)
                $userUri = "$($endpointInfo.BaseUrl)/v1.0/users/$escapedUid"
                $userObj = Invoke-PreflightGraphGet -Uri $userUri -Invoker $GraphInvoker -BearerToken $liveBearerToken
                if ($null -eq $userObj) {
                    throw (New-PreflightSentinelException -ErrorClass 'INVALID_PAYLOAD')
                }
                $upn = [string](Get-PreflightProp -Object $userObj -Name 'userPrincipalName' -Default '')
                $objId = [string](Get-PreflightProp -Object $userObj -Name 'id' -Default '')
                if ([string]::IsNullOrWhiteSpace($upn)) {
                    throw (New-PreflightSentinelException -ErrorClass 'INVALID_PAYLOAD')
                }
                $testUsersInspectedCount++
                if ($objId -match $script:GuidRegex) {
                    [void]$resolvedTestUserPrincipalIds.Add($objId.ToLowerInvariant())
                }
                if ($upn -notmatch '\Aavd-bm-test-') {
                    $testUserPrefixViolations++
                    $passed = $false
                    & $addUnique $failures 'test-user-upn-prefix-mismatch'
                }
            }
            catch {
                $passed = $false
                $cls = ConvertTo-ClosedPreflightErrorClass -ErrorRecordOrException $_
                & $addUnique $errorClasses $cls
                & $addUnique $failures 'graph-user-lookup-failed'
            }
        }
    }

    # 2. Evaluate Conditional Access policies.
    try {
        $policies = Invoke-PreflightGraphPagedGet `
            -GraphBaseUrl $endpointInfo.BaseUrl `
            -ExpectedAuthority $endpointInfo.Authority `
            -RelativeV1Path 'identity/conditionalAccess/policies' `
            -Invoker $GraphInvoker `
            -BearerToken $liveBearerToken

        $clientTargetSet = [string[]]@($script:AvdAppId, $script:WindowsCloudLoginId, $script:Windows365AppId)
        $sifTargetSet = [string[]]@($script:AvdAppId, $script:WindowsCloudLoginId)
        $testUserListLower = @($resolvedTestUserPrincipalIds)
        $testGroupListLower = @($safeTestGroupIds)

        foreach ($policy in $policies) {
            $policiesEvaluatedCount++
            $state = [string](Get-PreflightProp -Object $policy -Name 'state' -Default '')
            if ($state -ceq 'disabled') {
                $disabledPoliciesCount++
                continue
            }
            if ($state -cne 'enabled' -and $state -cne 'enabledForReportingButNotEnforced') {
                throw (New-PreflightSentinelException -ErrorClass 'INVALID_PAYLOAD')
            }

            $conditions = Get-PreflightProp -Object $policy -Name 'conditions' -Default $null
            $apps = Get-PreflightProp -Object $conditions -Name 'applications' -Default $null
            $users = Get-PreflightProp -Object $conditions -Name 'users' -Default $null

            $includeApps = Get-PreflightLowerStringArray -Object $apps -Name 'includeApplications'
            $excludeApps = Get-PreflightLowerStringArray -Object $apps -Name 'excludeApplications'
            $includeUsers = Get-PreflightLowerStringArray -Object $users -Name 'includeUsers'
            $excludeUsers = Get-PreflightLowerStringArray -Object $users -Name 'excludeUsers'
            $includeGroups = Get-PreflightLowerStringArray -Object $users -Name 'includeGroups'
            $excludeGroups = Get-PreflightLowerStringArray -Object $users -Name 'excludeGroups'

            $targetsArmProvider = ($includeApps -contains $script:AvdArmProviderAppId) -and ($excludeApps -notcontains $script:AvdArmProviderAppId)
            $targetsAllApps = ($includeApps -contains 'all')

            $targetsClientApps = $false
            foreach ($appId in $clientTargetSet) {
                if (($includeApps -contains $appId -or $targetsAllApps) -and ($excludeApps -notcontains $appId)) {
                    $targetsClientApps = $true
                    break
                }
            }
            $targetsSifApps = $false
            foreach ($appId in $sifTargetSet) {
                if (($includeApps -contains $appId -or $targetsAllApps) -and ($excludeApps -notcontains $appId)) {
                    $targetsSifApps = $true
                    break
                }
            }

            $grantControls = Get-PreflightProp -Object $policy -Name 'grantControls' -Default $null
            $builtInControls = Get-PreflightLowerStringArray -Object $grantControls -Name 'builtInControls'
            $sessionControls = Get-PreflightProp -Object $policy -Name 'sessionControls' -Default $null
            $signInFreq = Get-PreflightProp -Object $sessionControls -Name 'signInFrequency' -Default $null
            $sifInterval = [string](Get-PreflightProp -Object $signInFreq -Name 'frequencyInterval' -Default '')
            $sifEnabled = Get-PreflightProp -Object $signInFreq -Name 'isEnabled' -Default $true
            $hasEveryTimeSif = ($null -ne $signInFreq) -and ($sifEnabled -ne $false) -and ($sifInterval -ieq 'everyTime')

            $policyFindingCodes = [System.Collections.Generic.List[string]]::new()
            if ($builtInControls -contains 'block') { $policyFindingCodes.Add('ca-grant-block') }
            if ($builtInControls -contains 'compliantdevice') { $policyFindingCodes.Add('ca-grant-compliant-device') }
            if ($builtInControls -contains 'mfa') { $policyFindingCodes.Add('ca-grant-mfa') }
            if ($hasEveryTimeSif -and $targetsSifApps) { $policyFindingCodes.Add('ca-session-signin-frequency-everytime') }

            $userScopeApplies = $true
            if ($includeUsers -contains 'none' -and @($includeGroups).Count -eq 0) {
                $userScopeApplies = $false
            }
            elseif (@($testUserListLower).Count -gt 0 -or @($testGroupListLower).Count -gt 0) {
                $matchesIncluded = ($includeUsers -contains 'all')
                if (-not $matchesIncluded) {
                    foreach ($u in $testUserListLower) {
                        if ($includeUsers -contains $u) { $matchesIncluded = $true; break }
                    }
                }
                if (-not $matchesIncluded) {
                    foreach ($g in $testGroupListLower) {
                        if ($includeGroups -contains $g) { $matchesIncluded = $true; break }
                    }
                }
                if (-not $matchesIncluded -and (@($includeUsers).Count -gt 0 -or @($includeGroups).Count -gt 0)) {
                    $userScopeApplies = $false
                }
            }

            $allUsersExcluded = (@($testUserListLower).Count -gt 0) -and (@($testUserListLower | Where-Object { $excludeUsers -notcontains $_ }).Count -eq 0)
            $allGroupsExcluded = (@($testGroupListLower).Count -gt 0) -and (@($testGroupListLower | Where-Object { $excludeGroups -notcontains $_ }).Count -eq 0)
            $isCleanlyExcluded = $allUsersExcluded -or $allGroupsExcluded

            if ($state -ceq 'enabled') {
                if ($targetsArmProvider) {
                    $blockingPoliciesCount++
                    $passed = $false
                    & $addUnique $failures 'ca-avd-arm-provider-targeted'
                }
                elseif ($targetsClientApps -and $userScopeApplies -and $policyFindingCodes.Count -gt 0) {
                    if ($isCleanlyExcluded) {
                        $excludedPoliciesCount++
                        & $addUnique $warnings 'ca-policy-excluded-for-test-scope'
                    }
                    else {
                        $blockingPoliciesCount++
                        $passed = $false
                        foreach ($fc in $policyFindingCodes) {
                            & $addUnique $failures $fc
                        }
                    }
                }
            }
            elseif ($state -ceq 'enabledForReportingButNotEnforced') {
                if ($targetsArmProvider -or ($targetsClientApps -and $userScopeApplies -and -not $isCleanlyExcluded)) {
                    $reportingOnlyPoliciesCount++
                    & $addUnique $warnings 'ca-report-only-policy-detected'
                }
            }
        }
    }
    catch {
        $passed = $false
        $cls = ConvertTo-ClosedPreflightErrorClass -ErrorRecordOrException $_
        & $addUnique $errorClasses $cls
        & $addUnique $failures 'graph-ca-policies-failed'
    }

    # 3. Inspect directory role definitions, active assignments, and PIM eligible schedules.
    $roleDefMap = @{}
    $roleDefsLoaded = $false
    try {
        $roleDefs = Invoke-PreflightGraphPagedGet `
            -GraphBaseUrl $endpointInfo.BaseUrl `
            -ExpectedAuthority $endpointInfo.Authority `
            -RelativeV1Path 'roleManagement/directory/roleDefinitions' `
            -Invoker $GraphInvoker `
            -BearerToken $liveBearerToken

        foreach ($rd in $roleDefs) {
            $rdId = [string](Get-PreflightProp -Object $rd -Name 'id' -Default '')
            if (-not [string]::IsNullOrWhiteSpace($rdId)) {
                $roleDefMap[$rdId.ToLowerInvariant()] = $rd
            }
        }
        $roleDefsLoaded = $true
    }
    catch {
        $passed = $false
        $cls = ConvertTo-ClosedPreflightErrorClass -ErrorRecordOrException $_
        & $addUnique $errorClasses $cls
        & $addUnique $failures 'graph-role-definitions-failed'
    }

    $runnerIdLower = if (-not [string]::IsNullOrWhiteSpace($RunnerServicePrincipalId)) { $RunnerServicePrincipalId.Trim().ToLowerInvariant() } else { '' }
    $testPrincipalsLower = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($u in $resolvedTestUserPrincipalIds) { [void]$testPrincipalsLower.Add($u) }
    foreach ($g in $safeTestGroupIds) { [void]$testPrincipalsLower.Add($g) }

    if ($roleDefsLoaded) {
        try {
            $assignments = Invoke-PreflightGraphPagedGet `
                -GraphBaseUrl $endpointInfo.BaseUrl `
                -ExpectedAuthority $endpointInfo.Authority `
                -RelativeV1Path 'roleManagement/directory/roleAssignments' `
                -Invoker $GraphInvoker `
                -BearerToken $liveBearerToken

            foreach ($asg in $assignments) {
                $principalId = ([string](Get-PreflightProp -Object $asg -Name 'principalId' -Default '')).Trim().ToLowerInvariant()
                $roleDefId = ([string](Get-PreflightProp -Object $asg -Name 'roleDefinitionId' -Default '')).Trim().ToLowerInvariant()
                if ([string]::IsNullOrWhiteSpace($principalId) -or [string]::IsNullOrWhiteSpace($roleDefId)) {
                    throw (New-PreflightSentinelException -ErrorClass 'INVALID_PAYLOAD')
                }
                $rdObj = if ($roleDefMap.ContainsKey($roleDefId)) { $roleDefMap[$roleDefId] } else { $null }
                $isWriteOrAdmin = Test-PreflightWriteOrAdminRoleDefinition -RoleDef $rdObj

                if (-not [string]::IsNullOrEmpty($runnerIdLower) -and $principalId -ceq $runnerIdLower -and $isWriteOrAdmin) {
                    $runnerHasDirectoryWriteRole = $true
                    $passed = $false
                    & $addUnique $failures 'runner-has-directory-write-role'
                }
                if ($testPrincipalsLower.Contains($principalId) -and $isWriteOrAdmin) {
                    $testUserAdminRoleCount++
                    $passed = $false
                    & $addUnique $failures 'test-user-has-admin-role'
                }
            }
        }
        catch {
            $passed = $false
            $cls = ConvertTo-ClosedPreflightErrorClass -ErrorRecordOrException $_
            & $addUnique $errorClasses $cls
            & $addUnique $failures 'graph-role-assignments-failed'
        }

        try {
            $schedules = Invoke-PreflightGraphPagedGet `
                -GraphBaseUrl $endpointInfo.BaseUrl `
                -ExpectedAuthority $endpointInfo.Authority `
                -RelativeV1Path 'roleManagement/directory/roleEligibilitySchedules' `
                -Invoker $GraphInvoker `
                -BearerToken $liveBearerToken

            $pimChecked = $true
            foreach ($sch in $schedules) {
                $principalId = ([string](Get-PreflightProp -Object $sch -Name 'principalId' -Default '')).Trim().ToLowerInvariant()
                $roleDefId = ([string](Get-PreflightProp -Object $sch -Name 'roleDefinitionId' -Default '')).Trim().ToLowerInvariant()
                if ([string]::IsNullOrWhiteSpace($principalId) -or [string]::IsNullOrWhiteSpace($roleDefId)) {
                    throw (New-PreflightSentinelException -ErrorClass 'INVALID_PAYLOAD')
                }
                $rdObj = if ($roleDefMap.ContainsKey($roleDefId)) { $roleDefMap[$roleDefId] } else { $null }
                $isWriteOrAdmin = Test-PreflightWriteOrAdminRoleDefinition -RoleDef $rdObj

                if (-not [string]::IsNullOrEmpty($runnerIdLower) -and $principalId -ceq $runnerIdLower -and $isWriteOrAdmin) {
                    $runnerHasPimWriteRole = $true
                    $passed = $false
                    & $addUnique $failures 'runner-has-pim-write-role'
                }
                if ($testPrincipalsLower.Contains($principalId) -and $isWriteOrAdmin) {
                    $testUserAdminRoleCount++
                    $passed = $false
                    & $addUnique $failures 'test-user-has-admin-role'
                }
            }
        }
        catch {
            $pimChecked = $false
            $passed = $false
            $cls = ConvertTo-ClosedPreflightErrorClass -ErrorRecordOrException $_
            if ($cls -in @('INVALID_NEXTLINK', 'INVALID_PAYLOAD')) {
                & $addUnique $errorClasses $cls
            }
            & $addUnique $errorClasses 'PIM_CHECK_UNAVAILABLE'
            & $addUnique $failures 'pim-check-unavailable'
        }
    }

    # 4. Inspect runner servicePrincipal appRoleAssignments when RunnerServicePrincipalId is provided.
    if (-not [string]::IsNullOrEmpty($runnerIdLower)) {
        try {
            $appAssignments = Invoke-PreflightGraphPagedGet `
                -GraphBaseUrl $endpointInfo.BaseUrl `
                -ExpectedAuthority $endpointInfo.Authority `
                -RelativeV1Path "servicePrincipals/$runnerIdLower/appRoleAssignments" `
                -Invoker $GraphInvoker `
                -BearerToken $liveBearerToken

            $runnerAppRolesChecked = $true
            $runnerAppRoleAssignmentCount = @($appAssignments).Count
            $appRoleWritePattern = '(?i)(ReadWrite|\.Write(\.|\z)|\AWrite\.|AccessAsUser|FullControl|Manage\b|Administer\b)'
            $resourceSpAppRolesCache = @{}

            foreach ($appAsg in @($appAssignments)) {
                $readableRoleValues = [System.Collections.Generic.List[string]]::new()
                foreach ($propName in @('appRoleName', 'roleName', 'value', 'displayName')) {
                    $val = [string](Get-PreflightProp -Object $appAsg -Name $propName -Default '')
                    if (-not [string]::IsNullOrWhiteSpace($val)) {
                        $readableRoleValues.Add($val.Trim())
                    }
                }

                if ($readableRoleValues.Count -gt 0) {
                    foreach ($rv in $readableRoleValues) {
                        if ($rv -match $appRoleWritePattern) {
                            $runnerHasWriteAppRole = $true
                            $passed = $false
                            & $addUnique $failures 'runner-has-write-app-role'
                        }
                    }
                    continue
                }

                $appRoleId = ([string](Get-PreflightProp -Object $appAsg -Name 'appRoleId' -Default '')).Trim().ToLowerInvariant()
                if ($appRoleId -match '\A0{8}-0{4}-0{4}-0{4}-0{12}\z') {
                    continue
                }
                if ([string]::IsNullOrWhiteSpace($appRoleId) -or $appRoleId -notmatch $script:GuidRegex) {
                    $runnerHasWriteAppRole = $true
                    $passed = $false
                    & $addUnique $failures 'runner-has-unverified-app-role'
                    & $addUnique $errorClasses 'APP_ROLE_UNVERIFIED'
                    continue
                }

                $resourceId = ([string](Get-PreflightProp -Object $appAsg -Name 'resourceId' -Default '')).Trim().ToLowerInvariant()
                if ([string]::IsNullOrWhiteSpace($resourceId) -or $resourceId -notmatch $script:GuidRegex) {
                    $runnerHasWriteAppRole = $true
                    $passed = $false
                    & $addUnique $failures 'runner-has-unverified-app-role'
                    & $addUnique $errorClasses 'APP_ROLE_UNVERIFIED'
                    continue
                }

                if (-not $resourceSpAppRolesCache.ContainsKey($resourceId)) {
                    try {
                        $spUri = "$($endpointInfo.BaseUrl)/v1.0/servicePrincipals/$resourceId"
                        $spObj = Invoke-PreflightGraphGet -Uri $spUri -Invoker $GraphInvoker -BearerToken $liveBearerToken
                        if ($null -eq $spObj) {
                            throw (New-PreflightSentinelException -ErrorClass 'INVALID_PAYLOAD')
                        }
                        $spAppRoles = Get-PreflightProp -Object $spObj -Name 'appRoles' -Default $null
                        if ($null -eq $spAppRoles) {
                            throw (New-PreflightSentinelException -ErrorClass 'INVALID_PAYLOAD')
                        }
                        $roleById = @{}
                        foreach ($ar in @($spAppRoles)) {
                            $arId = ([string](Get-PreflightProp -Object $ar -Name 'id' -Default '')).Trim().ToLowerInvariant()
                            if (-not [string]::IsNullOrWhiteSpace($arId)) {
                                $roleById[$arId] = $ar
                            }
                        }
                        $resourceSpAppRolesCache[$resourceId] = $roleById
                    }
                    catch {
                        $resourceSpAppRolesCache[$resourceId] = $null
                        $spErrCls = ConvertTo-ClosedPreflightErrorClass -ErrorRecordOrException $_
                        if ($spErrCls -in @('INVALID_NEXTLINK', 'INVALID_PAYLOAD', 'AUTH_FAILED', 'GRAPH_HTTP_429', 'GRAPH_HTTP_5XX', 'GRAPH_TIMEOUT')) {
                            & $addUnique $errorClasses $spErrCls
                        }
                        & $addUnique $errorClasses 'APP_ROLE_UNVERIFIED'
                    }
                }

                $cachedRoles = $resourceSpAppRolesCache[$resourceId]
                if ($null -eq $cachedRoles -or -not $cachedRoles.ContainsKey($appRoleId)) {
                    $runnerHasWriteAppRole = $true
                    $passed = $false
                    & $addUnique $failures 'runner-has-unverified-app-role'
                    & $addUnique $errorClasses 'APP_ROLE_UNVERIFIED'
                    continue
                }

                $resolvedRole = $cachedRoles[$appRoleId]
                $resolvedVal = [string](Get-PreflightProp -Object $resolvedRole -Name 'value' -Default '')
                $resolvedDisp = [string](Get-PreflightProp -Object $resolvedRole -Name 'displayName' -Default '')
                if ([string]::IsNullOrWhiteSpace($resolvedVal) -and [string]::IsNullOrWhiteSpace($resolvedDisp)) {
                    $runnerHasWriteAppRole = $true
                    $passed = $false
                    & $addUnique $failures 'runner-has-unverified-app-role'
                    & $addUnique $errorClasses 'APP_ROLE_UNVERIFIED'
                }
                elseif ($resolvedVal -match $appRoleWritePattern -or $resolvedDisp -match $appRoleWritePattern) {
                    $runnerHasWriteAppRole = $true
                    $passed = $false
                    & $addUnique $failures 'runner-has-write-app-role'
                }
            }
        }
        catch {
            $passed = $false
            $cls = ConvertTo-ClosedPreflightErrorClass -ErrorRecordOrException $_
            & $addUnique $errorClasses $cls
            & $addUnique $failures 'graph-app-role-assignments-failed'
        }
    }
}

$report = [ordered]@{
    schema               = 'avdbm-ca-preflight/v1'
    passed               = [bool]$passed
    tenantContextLabel   = $TenantContextLabel
    cloudProfile         = $CloudProfile
    graphEndpointSource  = $endpointInfo.Source
    requiredGraphScopes  = @($requiredScopes.ToArray())
    tokenClaimsChecked   = [bool]$tokenClaimsChecked
    graphVerified        = [ordered]@{
        policiesEvaluatedCount       = [int]$policiesEvaluatedCount
        blockingPoliciesCount        = [int]$blockingPoliciesCount
        reportingOnlyPoliciesCount   = [int]$reportingOnlyPoliciesCount
        excludedPoliciesCount        = [int]$excludedPoliciesCount
        disabledPoliciesCount        = [int]$disabledPoliciesCount
        pimChecked                   = [bool]$pimChecked
        runnerHasDirectoryWriteRole  = [bool]$runnerHasDirectoryWriteRole
        runnerHasPimWriteRole        = [bool]$runnerHasPimWriteRole
        runnerHasWriteAppRole        = [bool]$runnerHasWriteAppRole
        runnerAppRoleAssignmentsChecked = [bool]$runnerAppRolesChecked
        runnerAppRoleAssignmentCount = [int]$runnerAppRoleAssignmentCount
        testUsersInspectedCount      = [int]$testUsersInspectedCount
        testUserPrefixViolations     = [int]$testUserPrefixViolations
        testUserAdminRoleCount       = [int]$testUserAdminRoleCount
        userLookupPerformed          = [bool]$RequireUserLookup
    }
    operatorAttestations = [ordered]@{
        licenseEntitlementConfirmed = [bool]$LicenseEntitlementConfirmed
        incrementalLicenseCostUsd   = [decimal]$IncrementalLicenseCostUsd
        sutLocalNonAdminConfirmed   = [bool]$SutLocalNonAdminConfirmed
        batchEstimateDigest         = $batchEstimateDigest
    }
    errorClasses         = @($errorClasses.ToArray())
    failures             = @($failures.ToArray())
    warnings             = @($warnings.ToArray())
}

$v2ModulePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'AvdBenchmarkV2.psm1'
if (-not (Test-Path -LiteralPath $v2ModulePath -PathType Leaf)) {
    throw "Required module not found for redaction check: $v2ModulePath"
}
Import-Module -Name $v2ModulePath -Force -ErrorAction Stop

$reportJson = $report | ConvertTo-Json -Depth 10
$redactionResult = Protect-AvdV2RunRedaction -RunObject $reportJson
if (-not $redactionResult.Passed) {
    throw "Preflight report failed Protect-AvdV2RunRedaction self-check (violations: $($redactionResult.Violations -join ', '))."
}

if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    Write-PreflightAtomicUtf8NoBom -FilePath $OutputPath -Content ($reportJson + "`n")
}

return [pscustomobject]$report
