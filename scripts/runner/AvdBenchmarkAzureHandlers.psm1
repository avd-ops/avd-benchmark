#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest

$script:RunnerModulePath = Join-Path $PSScriptRoot 'AvdBenchmarkRunner.psm1'
if ((Test-Path -LiteralPath $script:RunnerModulePath -PathType Leaf) -and -not (Get-Module -Name 'AvdBenchmarkRunner')) {
    Import-Module -Name $script:RunnerModulePath -Global -ErrorAction Stop
}

$script:GuidRegex = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
$script:ArmRgIdRegex = '^/subscriptions/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/resourceGroups/([A-Za-z0-9._()-]{1,90})$'
$script:KqlRequiredTables = @(
    'WVDConnections',
    'WVDConnectionNetworkData',
    'WVDConnectionGraphicsData',
    'WVDAgentHealthStatus',
    'WVDErrors',
    '_LogOperation',
    'Usage'
)

function Get-AvdHandlerFieldInternal {
    param(
        [AllowNull()]$InputObject,
        [Parameter(Mandatory)][string]$Name,
        [AllowNull()]$Default = $null
    )
    if ($null -eq $InputObject) {
        return $Default
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if (([System.Collections.IDictionary]$InputObject).Contains($Name)) {
            return $InputObject[$Name]
        }
        foreach ($k in $InputObject.Keys) {
            if ([string]$k -ieq $Name) {
                return $InputObject[$k]
            }
        }
        return $Default
    }
    $prop = $InputObject.PSObject.Properties[$Name]
    if ($null -ne $prop) {
        return $prop.Value
    }
    foreach ($p in $InputObject.PSObject.Properties) {
        if ($p.Name -ieq $Name) {
            return $p.Value
        }
    }
    return $Default
}

function Get-AvdAzContextInternal {
    param([AllowNull()]$Context)

    if ($null -ne $Context) {
        return $Context
    }
    $cmd = Get-Command -Name 'Get-AzContext' -ErrorAction SilentlyContinue
    if ($null -eq $cmd) {
        throw 'Live Azure context required: Get-AzContext cmdlet is unavailable (fail-closed).'
    }
    $azCtx = & $cmd -ErrorAction Stop
    if ($null -eq $azCtx) {
        throw 'Live Azure context required: Get-AzContext returned null (fail-closed).'
    }
    return $azCtx
}

function Assert-AvdSafeRgIdInternal {
    param([Parameter(Mandatory)][string]$ResourceGroupId)

    if ([string]::IsNullOrWhiteSpace($ResourceGroupId) -or $ResourceGroupId -notmatch $script:ArmRgIdRegex) {
        throw "Invalid immutable ARM resource group ID '$ResourceGroupId'."
    }
    $subId = $Matches[1]
    $rgName = $Matches[2]
    if ($rgName -ieq 'rg-avdbm-guard' -or $rgName -imatch '^avdlz-') {
        throw "Refusing protected resource group '$rgName' in handler."
    }
    return [pscustomobject]@{
        ResourceGroupId   = $ResourceGroupId
        SubscriptionId    = $subId
        ResourceGroupName = $rgName
    }
}

function Get-AvdAccessTokenInternal {
    param(
        [Parameter(Mandatory)][string]$ResourceUrl,
        [AllowNull()]$Context,
        [AllowNull()][scriptblock]$TokenProvider,
        [switch]$AllowOfflinePlaceholder
    )

    if ($null -ne $TokenProvider) {
        $tok = & $TokenProvider $ResourceUrl
        if ([string]::IsNullOrWhiteSpace([string]$tok)) {
            throw "TokenProvider returned empty access token for '$ResourceUrl'."
        }
        return [string]$tok
    }

    $ctxToken = Get-AvdHandlerFieldInternal -InputObject $Context -Name 'AccessToken'
    if (-not [string]::IsNullOrWhiteSpace([string]$ctxToken)) {
        return [string]$ctxToken
    }

    $tokenCmd = Get-Command -Name 'Get-AzAccessToken' -ErrorAction SilentlyContinue
    if ($null -ne $tokenCmd) {
        $isRealAzCtx = ($null -ne $Context -and $Context.GetType().FullName -like '*AzureContext*')
        if ($null -eq $Context -or $isRealAzCtx) {
            $tokenArgs = @{
                ResourceUrl = $ResourceUrl
                ErrorAction = 'Stop'
            }
            if ($isRealAzCtx) {
                $tokenArgs['DefaultProfile'] = $Context
            }
            $tokenRes = & $tokenCmd @tokenArgs
            $rawTok = Get-AvdHandlerFieldInternal -InputObject $tokenRes -Name 'Token'
            if ($rawTok -is [System.Security.SecureString]) {
                $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($rawTok)
                try {
                    $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
                } finally {
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                }
                if (-not [string]::IsNullOrWhiteSpace($plain)) {
                    return $plain
                }
            } elseif (-not [string]::IsNullOrWhiteSpace([string]$rawTok)) {
                return [string]$rawTok
            }
        }
    }

    if ($AllowOfflinePlaceholder) {
        return 'offline-test-token'
    }

    throw "Failed to acquire Entra OAuth token for resource '$ResourceUrl' (fail-closed)."
}

function Resolve-AvdArmRequestPathInternal {
    param(
        [Parameter(Mandatory)][string]$Path,
        [AllowNull()]$Context = $null
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw 'ARM request path cannot be empty (fail-closed).'
    }
    if ($Path.StartsWith('/')) {
        return $Path
    }
    if ($Path -match '^[a-zA-Z][a-zA-Z0-9+\-.]*://') {
        [System.Uri]$parsedUri = $null
        if (-not [System.Uri]::TryCreate($Path, [System.UriKind]::Absolute, [ref]$parsedUri)) {
            throw "ARM request URI '$Path' is invalid (fail-closed)."
        }
        if ($parsedUri.Scheme -cne 'https') {
            throw "ARM request URI '$Path' must use HTTPS (fail-closed)."
        }

        $expectedBase = $null
        if ($null -ne $Context) {
            $ctxEnv = Get-AvdHandlerFieldInternal -InputObject $Context -Name 'Environment' $null
            if ($null -ne $ctxEnv) {
                $expectedBase = [string](Get-AvdHandlerFieldInternal -InputObject $ctxEnv -Name 'ResourceManagerUrl' '')
            }
        }
        if ([string]::IsNullOrWhiteSpace($expectedBase)) {
            $getCtxCmd = Get-Command -Name 'Get-AzContext' -ErrorAction SilentlyContinue
            if ($null -ne $getCtxCmd) {
                $activeCtx = & $getCtxCmd -ErrorAction SilentlyContinue
                if ($null -ne $activeCtx -and $null -ne $activeCtx.Environment) {
                    $expectedBase = [string]$activeCtx.Environment.ResourceManagerUrl
                }
            }
        }
        if ([string]::IsNullOrWhiteSpace($expectedBase)) {
            throw "ARM request URI '$Path' cannot be validated without ResourceManagerUrl in Azure context (fail-closed)."
        }

        [System.Uri]$expectedUri = $null
        if (-not [System.Uri]::TryCreate($expectedBase, [System.UriKind]::Absolute, [ref]$expectedUri)) {
            throw "Expected ARM ResourceManagerUrl '$expectedBase' is invalid (fail-closed)."
        }
        if ($parsedUri.Host -ine $expectedUri.Host -or $parsedUri.Port -ne $expectedUri.Port) {
            throw "ARM request URI host '$($parsedUri.Host):$($parsedUri.Port)' does not match expected ARM host '$($expectedUri.Host):$($expectedUri.Port)' (fail-closed)."
        }

        $rel = $parsedUri.GetComponents([System.UriComponents]::PathAndQuery, [System.UriFormat]::UriEscaped)
        if (-not $rel.StartsWith('/')) {
            $rel = '/' + $rel
        }
        return $rel
    }

    return "/$($Path.TrimStart('/'))"
}

function Invoke-AvdArmRequestInternal {
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST', 'PUT', 'PATCH', 'DELETE')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        [AllowNull()]$Payload = $null,
        [AllowNull()]$Context = $null,
        [AllowNull()][scriptblock]$ArmInvoker = $null
    )

    $resolvedPath = Resolve-AvdArmRequestPathInternal -Path $Path -Context $Context

    if ($null -ne $ArmInvoker) {
        return (& $ArmInvoker ([ordered]@{
            Method  = $Method
            Path    = $resolvedPath
            Payload = $Payload
        }))
    }

    $azRestCmd = Get-Command -Name 'Invoke-AzRestMethod' -ErrorAction SilentlyContinue
    if ($null -eq $azRestCmd) {
        throw 'Invoke-AzRestMethod cmdlet is unavailable and no ArmInvoker hook was supplied (fail-closed).'
    }

    $restArgs = @{
        Method      = $Method
        Path        = $resolvedPath
        ErrorAction = 'Stop'
    }
    if ($null -ne $Context -and $Context.GetType().FullName -like '*AzureContext*') {
        $restArgs['DefaultProfile'] = $Context
    }
    if ($null -ne $Payload) {
        $restArgs['Payload'] = if ($Payload -is [string]) { $Payload } else { ($Payload | ConvertTo-Json -Depth 16 -Compress) }
    }
    $resp = & $azRestCmd @restArgs
    $status = [int](Get-AvdHandlerFieldInternal -InputObject $resp -Name 'StatusCode' 0)
    $content = [string](Get-AvdHandlerFieldInternal -InputObject $resp -Name 'Content' '')
    if ($status -lt 200 -or $status -ge 300) {
        throw "ARM $Method $resolvedPath failed with HTTP ${status}: $content"
    }
    if ([string]::IsNullOrWhiteSpace($content)) {
        return $null
    }
    return (Read-RunnerJsonSafe -RawText $content -MaxBytes 2097152 -MaxDepth 16)
}

function Invoke-AvdStepSleepInternal {
    param(
        [Parameter(Mandatory)][int]$Seconds,
        [AllowNull()][scriptblock]$SleepFn
    )
    if ($Seconds -le 0) {
        return
    }
    if ($null -ne $SleepFn) {
        & $SleepFn $Seconds
    } else {
        Start-Sleep -Seconds $Seconds
    }
}

function Assert-AvdAzureLiveContext {

<#
.SYNOPSIS
Validates active Azure PowerShell context against expected tenant, subscriptions, and cloud profile.

.DESCRIPTION
Calls Get-AzContext (or validates a provided context object) and fails closed if the context is missing,
tenant ID mismatches ExpectedTenantId, subscription ID mismatches ExpectedSubscriptionId or falls outside
ApprovedSubscriptions, or Environment.Name mismatches azCloudName in contracts/cloud-profiles.json.

.PARAMETER ExpectedTenantId
Optional Microsoft Entra tenant GUID that the active context tenant must match.

.PARAMETER ExpectedSubscriptionId
Optional Azure subscription GUID that the active context subscription must match.

.PARAMETER CloudProfile
Target cloud profile identifier (commercial, usgov, ussec, or usnat). Defaults to commercial.

.PARAMETER ApprovedSubscriptions
Optional allowlist of approved subscription GUIDs that the active subscription must belong to.

.PARAMETER AirGapProfile
Air-gapped endpoint override dictionary required when CloudProfile is ussec or usnat.

.PARAMETER RepoRoot
Optional repository root path containing contracts/cloud-profiles.json.

.PARAMETER Context
Optional Azure context object override for deterministic offline unit tests.
#>
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$ExpectedTenantId = '',

        [Parameter()]
        [string]$ExpectedSubscriptionId = '',

        [Parameter()]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$CloudProfile = 'commercial',

        [Parameter()]
        [string[]]$ApprovedSubscriptions = @(),

        [Parameter()]
        [System.Collections.IDictionary]$AirGapProfile = $null,

        [Parameter()]
        [string]$RepoRoot = '',

        [Parameter()]
        [object]$Context = $null
    )

    $ctx = Get-AvdAzContextInternal -Context $Context
    $prof = Get-RunnerCloudProfile -CloudProfile $CloudProfile -AirGapProfile $AirGapProfile -RepoRoot $RepoRoot

    $tenantObj = Get-AvdHandlerFieldInternal -InputObject $ctx -Name 'Tenant'
    $tenantId = [string](Get-AvdHandlerFieldInternal -InputObject $tenantObj -Name 'Id' '')
    if ([string]::IsNullOrWhiteSpace($tenantId) -or $tenantId -notmatch $script:GuidRegex) {
        throw 'Active Azure context is missing a valid Tenant.Id (fail-closed).'
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedTenantId)) {
        if ($ExpectedTenantId -notmatch $script:GuidRegex) {
            throw "ExpectedTenantId '$ExpectedTenantId' is not a valid GUID."
        }
        if ($tenantId -ine $ExpectedTenantId) {
            throw "Azure context tenant drift detected: expected '$ExpectedTenantId', active '$tenantId' (fail-closed)."
        }
    }

    $subObj = Get-AvdHandlerFieldInternal -InputObject $ctx -Name 'Subscription'
    $subId = [string](Get-AvdHandlerFieldInternal -InputObject $subObj -Name 'Id' '')
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSubscriptionId)) {
        if ($ExpectedSubscriptionId -notmatch $script:GuidRegex) {
            throw "ExpectedSubscriptionId '$ExpectedSubscriptionId' is not a valid GUID."
        }
        if ([string]::IsNullOrWhiteSpace($subId) -or $subId -ine $ExpectedSubscriptionId) {
            throw "Azure context subscription drift detected: expected '$ExpectedSubscriptionId', active '$subId' (fail-closed)."
        }
    }
    if (@($ApprovedSubscriptions).Count -gt 0) {
        if ([string]::IsNullOrWhiteSpace($subId)) {
            throw 'Active Azure context is missing Subscription.Id while ApprovedSubscriptions is enforced (fail-closed).'
        }
        $subAllowed = $false
        foreach ($approved in @($ApprovedSubscriptions)) {
            if ([string]$approved -ieq $subId) {
                $subAllowed = $true
                break
            }
        }
        if (-not $subAllowed) {
            throw "Azure context subscription '$subId' is outside ApprovedSubscriptions (fail-closed)."
        }
    }

    $envObj = Get-AvdHandlerFieldInternal -InputObject $ctx -Name 'Environment'
    $envName = [string](Get-AvdHandlerFieldInternal -InputObject $envObj -Name 'Name' '')
    $expectedAzCloud = [string](Get-AvdHandlerFieldInternal -InputObject $prof -Name 'azCloudName' '')
    if ([string]::IsNullOrWhiteSpace($envName) -or $envName -ine $expectedAzCloud) {
        throw "Azure context cloud drift detected: expected Environment.Name '$expectedAzCloud', active '$envName' (fail-closed)."
    }

    return $ctx
}

function Resolve-AvdCloudEndpoints {

<#
.SYNOPSIS
Dynamically resolves Storage, ARM, Key Vault, and Log Analytics endpoints from Az context and cloud-profiles.json.

.DESCRIPTION
Reads Get-AzContext().Environment (or a provided Context object) and cross-checks armEndpoint,
storageSuffix, keyVaultSuffix, logAnalyticsSuffix, Storage OAuth audience, and Log Analytics query API
endpoint against contracts/cloud-profiles.json and optional AirGapProfile. Fails closed if any required
endpoint is missing or mismatches the active cloud profile. Contains zero hardcoded commercial endpoints.

.PARAMETER CloudProfile
Target cloud profile identifier (commercial, usgov, ussec, or usnat). Defaults to commercial.

.PARAMETER AirGapProfile
Air-gapped endpoint override dictionary required for ussec and usnat clouds.

.PARAMETER StorageAccountName
Optional Storage account name used to construct account-scoped Entra OAuth resource audience when needed.

.PARAMETER Context
Optional Azure context object override for deterministic offline unit tests.

.PARAMETER RepoRoot
Optional repository root path containing contracts/cloud-profiles.json.
#>
    [CmdletBinding()]
    param(
        [Parameter()]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$CloudProfile = 'commercial',

        [Parameter()]
        [System.Collections.IDictionary]$AirGapProfile = $null,

        [Parameter()]
        [string]$StorageAccountName = '',

        [Parameter()]
        [object]$Context = $null,

        [Parameter()]
        [string]$RepoRoot = ''
    )

    $ctx = Get-AvdAzContextInternal -Context $Context
    $prof = Get-RunnerCloudProfile -CloudProfile $CloudProfile -AirGapProfile $AirGapProfile -RepoRoot $RepoRoot
    $envObj = Get-AvdHandlerFieldInternal -InputObject $ctx -Name 'Environment'
    if ($null -eq $envObj) {
        throw 'Azure context Environment metadata is missing (fail-closed).'
    }

    $envName = [string](Get-AvdHandlerFieldInternal -InputObject $envObj -Name 'Name' '')
    $expectedAzCloud = [string](Get-AvdHandlerFieldInternal -InputObject $prof -Name 'azCloudName' '')
    if ([string]::IsNullOrWhiteSpace($envName) -or $envName -ine $expectedAzCloud) {
        throw "Cloud endpoint mismatch: expected Az environment '$expectedAzCloud', got '$envName' (fail-closed)."
    }

    $extProps = Get-AvdHandlerFieldInternal -InputObject $envObj -Name 'ExtendedProperties'

    $profArm = ([string](Get-AvdHandlerFieldInternal -InputObject $prof -Name 'armEndpoint' '')).TrimEnd('/')
    $envArm = ([string](Get-AvdHandlerFieldInternal -InputObject $envObj -Name 'ResourceManagerUrl' '')).TrimEnd('/')
    if ([string]::IsNullOrWhiteSpace($envArm) -or [string]::IsNullOrWhiteSpace($profArm)) {
        throw 'Missing ResourceManagerUrl / armEndpoint in Azure environment or cloud-profiles.json (fail-closed).'
    }
    if ($envArm -ine $profArm) {
        throw "ARM endpoint mismatch: environment '$envArm' != profile '$profArm' (fail-closed)."
    }

    $profStorageSuffix = [string](Get-AvdHandlerFieldInternal -InputObject $prof -Name 'storageSuffix' '')
    $envStorageSuffix = [string](Get-AvdHandlerFieldInternal -InputObject $envObj -Name 'StorageEndpointSuffix' '')
    if ([string]::IsNullOrWhiteSpace($envStorageSuffix) -or [string]::IsNullOrWhiteSpace($profStorageSuffix)) {
        throw 'Missing StorageEndpointSuffix / storageSuffix in Azure environment or cloud-profiles.json (fail-closed).'
    }
    if ($envStorageSuffix -ine $profStorageSuffix) {
        throw "Storage suffix mismatch: environment '$envStorageSuffix' != profile '$profStorageSuffix' (fail-closed)."
    }

    $profKvSuffix = [string](Get-AvdHandlerFieldInternal -InputObject $prof -Name 'keyVaultSuffix' '')
    $envKvSuffix = [string](Get-AvdHandlerFieldInternal -InputObject $envObj -Name 'AzureKeyVaultDnsSuffix' '')
    if ([string]::IsNullOrWhiteSpace($envKvSuffix) -or [string]::IsNullOrWhiteSpace($profKvSuffix)) {
        throw 'Missing AzureKeyVaultDnsSuffix / keyVaultSuffix in Azure environment or cloud-profiles.json (fail-closed).'
    }
    if ($envKvSuffix -ine $profKvSuffix) {
        throw "Key Vault suffix mismatch: environment '$envKvSuffix' != profile '$profKvSuffix' (fail-closed)."
    }

    $profLaSuffix = [string](Get-AvdHandlerFieldInternal -InputObject $prof -Name 'logAnalyticsSuffix' '')
    if ([string]::IsNullOrWhiteSpace($profLaSuffix)) {
        throw 'Missing logAnalyticsSuffix in cloud-profiles.json (fail-closed).'
    }

    $laApiEndpoint = [string](Get-AvdHandlerFieldInternal -InputObject $envObj -Name 'AzureOperationalInsightsEndpoint' '')
    if ([string]::IsNullOrWhiteSpace($laApiEndpoint)) {
        $laApiEndpoint = [string](Get-AvdHandlerFieldInternal -InputObject $extProps -Name 'OperationalInsightsEndpoint' '')
    }
    if ([string]::IsNullOrWhiteSpace($laApiEndpoint)) {
        $laApiEndpoint = [string](Get-AvdHandlerFieldInternal -InputObject $AirGapProfile -Name 'logAnalyticsApiEndpoint' '')
    }
    if ([string]::IsNullOrWhiteSpace($laApiEndpoint)) {
        $laApiEndpoint = [string](Get-AvdHandlerFieldInternal -InputObject $prof -Name 'logAnalyticsApiEndpoint' '')
    }
    if ([string]::IsNullOrWhiteSpace($laApiEndpoint)) {
        throw 'Missing Log Analytics query API endpoint in Azure environment / cloud-profiles.json (fail-closed).'
    }
    $laApiEndpoint = $laApiEndpoint.TrimEnd('/')

    $laAudience = [string](Get-AvdHandlerFieldInternal -InputObject $envObj -Name 'AzureOperationalInsightsEndpointResourceId' '')
    if ([string]::IsNullOrWhiteSpace($laAudience)) {
        $laAudience = [string](Get-AvdHandlerFieldInternal -InputObject $extProps -Name 'OperationalInsightsEndpointResourceId' '')
    }
    if ([string]::IsNullOrWhiteSpace($laAudience)) {
        if ($laApiEndpoint -match '^(https://[^/]+)') {
            $laAudience = $Matches[1]
        } else {
            throw 'Unable to resolve Log Analytics OAuth audience from Azure environment (fail-closed).'
        }
    }

    $storageOAuthAudience = [string](Get-AvdHandlerFieldInternal -InputObject $AirGapProfile -Name 'storageOAuthAudience' '')
    if ([string]::IsNullOrWhiteSpace($storageOAuthAudience)) {
        $storageOAuthAudience = [string](Get-AvdHandlerFieldInternal -InputObject $envObj -Name 'StorageEndpointResourceId' '')
    }
    if ([string]::IsNullOrWhiteSpace($storageOAuthAudience)) {
        $storageOAuthAudience = [string](Get-AvdHandlerFieldInternal -InputObject $extProps -Name 'StorageEndpointResourceId' '')
    }
    if ([string]::IsNullOrWhiteSpace($storageOAuthAudience)) {
        $storageOAuthAudience = [string](Get-AvdHandlerFieldInternal -InputObject $prof -Name 'storageOAuthAudience' '')
    }
    if ([string]::IsNullOrWhiteSpace($storageOAuthAudience)) {
        if (-not [string]::IsNullOrWhiteSpace($StorageAccountName)) {
            $storageOAuthAudience = "https://$StorageAccountName.blob.$envStorageSuffix/"
        } else {
            $storageOAuthAudience = "https://blob.$envStorageSuffix/"
        }
    }

    return [pscustomobject]@{
        CloudProfile            = $CloudProfile
        AzCloudName             = $envName
        ArmEndpoint             = $envArm
        StorageSuffix           = $envStorageSuffix
        BlobEndpointSuffix      = "blob.$envStorageSuffix"
        StorageOAuthAudience    = $storageOAuthAudience
        KeyVaultSuffix          = $envKvSuffix
        LogAnalyticsSuffix      = $profLaSuffix
        LogAnalyticsApiEndpoint = $laApiEndpoint
        LogAnalyticsAudience    = $laAudience
    }
}

function Invoke-AvdAzureClaim {

<#
.SYNOPSIS
Performs an atomic conditional Entra OAuth blob PUT (If-None-Match: *) to claim a batch/group run.

.DESCRIPTION
Acquires an Entra OAuth token for the resolved Storage audience and issues an HTTP PUT with
x-ms-blob-type: BlockBlob and If-None-Match: * against the target blob endpoint. Returns $true on
HTTP 201 (Created), $false on HTTP 409 or 412 (already claimed), and throws on any other response.

.PARAMETER StorageAccountName
Guard Storage account name (3..24 lowercase alphanumeric characters).

.PARAMETER ContainerName
Target blob container name (for example detached-logs).

.PARAMETER BlobName
Target claim blob path inside ContainerName.

.PARAMETER ClaimPayload
Claim metadata dictionary or serialized JSON string written on atomic creation.

.PARAMETER CloudProfile
Target Azure cloud profile identifier (commercial, usgov, ussec, or usnat). Defaults to commercial.

.PARAMETER AirGapProfile
Air-gapped endpoint override dictionary required for ussec and usnat clouds.

.PARAMETER Context
Optional Azure context override used in endpoint resolution and unit testing.

.PARAMETER RepoRoot
Optional repository root directory containing contracts/cloud-profiles.json.

.PARAMETER HttpRequester
Optional scriptblock receiving request metadata (Method, Uri, Headers, Body) for offline testing.

.PARAMETER TokenProvider
Optional scriptblock returning an OAuth bearer token string for offline testing.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$StorageAccountName,

        [Parameter(Mandatory)]
        [string]$ContainerName,

        [Parameter(Mandatory)]
        [string]$BlobName,

        [Parameter(Mandatory)]
        [object]$ClaimPayload,

        [Parameter()]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$CloudProfile = 'commercial',

        [Parameter()]
        [System.Collections.IDictionary]$AirGapProfile = $null,

        [Parameter()]
        [object]$Context = $null,

        [Parameter()]
        [string]$RepoRoot = '',

        [Parameter()]
        [scriptblock]$HttpRequester = $null,

        [Parameter()]
        [scriptblock]$TokenProvider = $null
    )

    if ($StorageAccountName -notmatch '^[a-z0-9]{3,24}$') {
        throw "Invalid StorageAccountName '$StorageAccountName'."
    }
    if ($ContainerName -notmatch '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$') {
        throw "Invalid ContainerName '$ContainerName'."
    }
    if ([string]::IsNullOrWhiteSpace($BlobName) -or $BlobName -notmatch '^[A-Za-z0-9._/-]{1,256}$' -or $BlobName -match '\.\.') {
        throw "Invalid BlobName '$BlobName'."
    }

    $endpoints = Resolve-AvdCloudEndpoints -CloudProfile $CloudProfile -AirGapProfile $AirGapProfile -StorageAccountName $StorageAccountName -Context $Context -RepoRoot $RepoRoot
    $token = Get-AvdAccessTokenInternal -ResourceUrl $endpoints.StorageOAuthAudience -Context $Context -TokenProvider $TokenProvider -AllowOfflinePlaceholder:($null -ne $HttpRequester)

    $bodyText = if ($ClaimPayload -is [string]) {
        $ClaimPayload
    } else {
        (ConvertTo-RunnerCanonicalJson -InputObject $ClaimPayload) + "`n"
    }
    $bodyBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($bodyText)
    $cleanBlob = $BlobName.TrimStart('/')
    $uri = "https://$StorageAccountName.$($endpoints.BlobEndpointSuffix)/$ContainerName/$cleanBlob"

    $headers = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::OrdinalIgnoreCase)
    $headers['Authorization'] = "Bearer $token"
    $headers['x-ms-blob-type'] = 'BlockBlob'
    $headers['If-None-Match'] = '*'
    $headers['x-ms-version'] = '2023-11-03'
    $headers['Content-Type'] = 'application/json; charset=utf-8'

    $statusCode = 0
    if ($null -ne $HttpRequester) {
        $resp = & $HttpRequester ([ordered]@{
            Method  = 'PUT'
            Uri     = $uri
            Headers = $headers
            Body    = $bodyText
        })
        $statusCode = [int](Get-AvdHandlerFieldInternal -InputObject $resp -Name 'StatusCode' 0)
    } else {
        $resp = Invoke-WebRequest -Method Put -Uri $uri -Headers $headers -Body $bodyBytes -SkipHttpErrorCheck -ErrorAction Stop
        $statusCode = [int]$resp.StatusCode
    }

    if ($statusCode -eq 201) {
        return $true
    }
    if ($statusCode -eq 409 -or $statusCode -eq 412) {
        return $false
    }

    throw "Atomic claim PUT to '$uri' failed with unexpected HTTP status $statusCode (fail-closed)."
}

function Register-AvdAzureStageRgs {

<#
.SYNOPSIS
Registers candidate and checkpoint-discovered resource groups into bounded rg-registry/rg-<seq>.json chunks.

.DESCRIPTION
Supports CandidatePreStepA (writes deterministic predicted RGs marked candidate=true, predicted=true before
Step A) and RunStepAWithWatcher (spawns Step A child pwsh and polls deploy-checkpoint.json every 15s,
tolerating transient file locks and partial JSON reads while emitting incremental avd-rg-registry/v1 chunks
capped at 64 KB each and 64 chunks maximum). Propagates the child process exit code.

.PARAMETER Mode
Registration mode: CandidatePreStepA or RunStepAWithWatcher.

.PARAMETER BatchId
Immutable benchmark batch identifier.

.PARAMETER GroupId
Benchmark group identifier within the batch.

.PARAMETER StorageAccountName
Guard Storage account name receiving rg-registry/rg-<seq>.json chunk blobs.

.PARAMETER ContainerName
Blob container name receiving rg-registry chunks. Defaults to detached-logs.

.PARAMETER CandidateResourceGroupIds
Deterministic candidate ARM resource group IDs registered in CandidatePreStepA mode.

.PARAMETER DeployCommandParams
Optional parameter dictionary forwarded to Step A Invoke-FederalAvdDeploy.ps1 in RunStepAWithWatcher mode.

.PARAMETER DeployScriptPath
Path to scripts/deploy/Invoke-FederalAvdDeploy.ps1 used when ChildRunner is not supplied.

.PARAMETER CheckpointPath
Path to deploy-checkpoint.json polled during RunStepAWithWatcher execution.

.PARAMETER PollIntervalSeconds
Checkpoint polling interval in seconds (default 15).

.PARAMETER CloudProfile
Target Azure cloud profile identifier (commercial, usgov, ussec, or usnat). Defaults to commercial.

.PARAMETER AirGapProfile
Air-gapped endpoint override dictionary required for ussec and usnat clouds.

.PARAMETER Context
Optional Azure context override used in endpoint resolution and unit testing.

.PARAMETER RepoRoot
Optional repository root directory containing contracts/cloud-profiles.json.

.PARAMETER InitialChunkSequence
Starting chunk sequence index (0..63). Defaults to 0.

.PARAMETER MaxChunkBytes
Maximum UTF-8 byte size per rg-<seq>.json chunk blob (default 65536).

.PARAMETER MaxChunks
Maximum number of rg-registry chunks permitted per group (default 64).

.PARAMETER BlobWriter
Optional scriptblock receiving chunk upload parameters (ContainerName, BlobName, Content, Uri) for testing.

.PARAMETER ChildRunner
Optional scriptblock overriding child Step A execution in offline unit tests.

.PARAMETER TokenProvider
Optional scriptblock returning an OAuth bearer token string for offline testing.

.PARAMETER SleepFn
Optional scriptblock overriding Start-Sleep during watcher polling in offline tests.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('CandidatePreStepA', 'RunStepAWithWatcher')]
        [string]$Mode,

        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter(Mandatory)]
        [string]$GroupId,

        [Parameter(Mandatory)]
        [string]$StorageAccountName,

        [Parameter()]
        [string]$ContainerName = 'detached-logs',

        [Parameter()]
        [string[]]$CandidateResourceGroupIds = @(),

        [Parameter()]
        [System.Collections.IDictionary]$DeployCommandParams = $null,

        [Parameter()]
        [string]$DeployScriptPath = '',

        [Parameter()]
        [string]$CheckpointPath = '',

        [Parameter()]
        [ValidateRange(1, 300)]
        [int]$PollIntervalSeconds = 15,

        [Parameter()]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$CloudProfile = 'commercial',

        [Parameter()]
        [System.Collections.IDictionary]$AirGapProfile = $null,

        [Parameter()]
        [object]$Context = $null,

        [Parameter()]
        [string]$RepoRoot = '',

        [Parameter()]
        [ValidateRange(0, 63)]
        [int]$InitialChunkSequence = 0,

        [Parameter()]
        [ValidateRange(1024, 65536)]
        [int]$MaxChunkBytes = 65536,

        [Parameter()]
        [ValidateRange(1, 64)]
        [int]$MaxChunks = 64,

        [Parameter()]
        [scriptblock]$BlobWriter = $null,

        [Parameter()]
        [scriptblock]$ChildRunner = $null,

        [Parameter()]
        [scriptblock]$TokenProvider = $null,

        [Parameter()]
        [scriptblock]$SleepFn = $null
    )

    if ($BatchId -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$') {
        throw "Invalid BatchId '$BatchId'."
    }
    if ($GroupId -notmatch '^[a-z0-9][a-z0-9._-]{1,47}$') {
        throw "Invalid GroupId '$GroupId'."
    }
    if ($StorageAccountName -notmatch '^[a-z0-9]{3,24}$') {
        throw "Invalid StorageAccountName '$StorageAccountName'."
    }

    $endpoints = Resolve-AvdCloudEndpoints -CloudProfile $CloudProfile -AirGapProfile $AirGapProfile -StorageAccountName $StorageAccountName -Context $Context -RepoRoot $RepoRoot

    $seqState = @{
        Seq          = $InitialChunkSequence
        WrittenBlobs = [System.Collections.Generic.List[string]]::new()
        AllRgIds     = [System.Collections.Generic.List[string]]::new()
        SeenRgIds    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    }

    $writeChunks = {
        param(
            [string[]]$RgIds,
            [bool]$IsCandidate,
            [System.Collections.IDictionary]$Evidence
        )
        $cleanIds = [System.Collections.Generic.List[string]]::new()
        foreach ($id in @($RgIds)) {
            if ([string]::IsNullOrWhiteSpace($id)) { continue }
            $null = Assert-AvdSafeRgIdInternal -ResourceGroupId $id
            if ($seqState.SeenRgIds.Add($id)) {
                $seqState.AllRgIds.Add($id)
                $cleanIds.Add($id)
            }
        }
        if ($cleanIds.Count -eq 0) {
            return
        }

        $idx = 0
        while ($idx -lt $cleanIds.Count) {
            if ($seqState.Seq -ge $MaxChunks) {
                throw "rg-registry chunk count exceeded maximum ($MaxChunks)."
            }
            $batchSlice = [System.Collections.Generic.List[string]]::new()
            $serialized = ''
            while ($idx -lt $cleanIds.Count) {
                $batchSlice.Add($cleanIds[$idx])
                $doc = [ordered]@{
                    schema           = 'avd-rg-registry/v1'
                    batchId          = $BatchId
                    groupId          = $GroupId
                    seq              = $seqState.Seq
                    candidate        = $IsCandidate
                    predicted        = $IsCandidate
                    recordedAtUtc    = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
                    resourceGroupIds = @($batchSlice.ToArray())
                    evidence         = $Evidence
                }
                $candidateJson = (ConvertTo-RunnerCanonicalJson -InputObject $doc) + "`n"
                $byteLen = [System.Text.Encoding]::UTF8.GetByteCount($candidateJson)
                if ($byteLen -gt $MaxChunkBytes) {
                    if ($batchSlice.Count -eq 1) {
                        throw "Single RG registry entry exceeds MaxChunkBytes ($MaxChunkBytes)."
                    }
                    $batchSlice.RemoveAt($batchSlice.Count - 1)
                    break
                }
                $serialized = $candidateJson
                $idx++
            }

            $blobName = "$BatchId/$GroupId/rg-registry/rg-$($seqState.Seq).json"
            $uri = "https://$StorageAccountName.$($endpoints.BlobEndpointSuffix)/$ContainerName/$blobName"
            if ($null -ne $BlobWriter) {
                & $BlobWriter ([ordered]@{
                    ContainerName = $ContainerName
                    BlobName      = $blobName
                    Content       = $serialized
                    Uri           = $uri
                    Seq           = $seqState.Seq
                    Candidate     = $IsCandidate
                })
            } else {
                $token = Get-AvdAccessTokenInternal -ResourceUrl $endpoints.StorageOAuthAudience -Context $Context -TokenProvider $TokenProvider
                $putHeaders = @{
                    'Authorization'  = "Bearer $token"
                    'x-ms-blob-type' = 'BlockBlob'
                    'x-ms-version'   = '2023-11-03'
                    'Content-Type'   = 'application/json; charset=utf-8'
                }
                $putBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($serialized)
                $putResp = Invoke-WebRequest -Method Put -Uri $uri -Headers $putHeaders -Body $putBytes -SkipHttpErrorCheck -ErrorAction Stop
                if ([int]$putResp.StatusCode -lt 200 -or [int]$putResp.StatusCode -ge 300) {
                    throw "Failed uploading rg-registry chunk '$blobName' (HTTP $($putResp.StatusCode))."
                }
            }

            $seqState.WrittenBlobs.Add($blobName)
            $seqState.Seq++
        }
    }

    if ($Mode -eq 'CandidatePreStepA') {
        if (@($CandidateResourceGroupIds).Count -eq 0) {
            throw 'CandidatePreStepA requires at least one CandidateResourceGroupIds entry.'
        }
        & $writeChunks $CandidateResourceGroupIds $true ([ordered]@{ source = 'pre-step-a-candidate' })
        return [pscustomobject]@{
            Mode                       = $Mode
            ExitCode                   = 0
            RegisteredResourceGroupIds = @($seqState.AllRgIds.ToArray())
            ChunkSequence              = $seqState.Seq
            NextChunkSequence          = $seqState.Seq
            WrittenBlobs               = @($seqState.WrittenBlobs.ToArray())
        }
    }

    # RunStepAWithWatcher
    if ([string]::IsNullOrWhiteSpace($CheckpointPath)) {
        throw 'RunStepAWithWatcher requires CheckpointPath.'
    }

    $readCheckpointIds = {
        if (-not (Test-Path -LiteralPath $CheckpointPath -PathType Leaf)) {
            return @()
        }
        try {
            $fs = [System.IO.File]::Open($CheckpointPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            try {
                if ($fs.Length -gt 524288) {
                    return @()
                }
                $sr = [System.IO.StreamReader]::new($fs, [System.Text.UTF8Encoding]::new($false, $true))
                try {
                    $rawTxt = $sr.ReadToEnd()
                } finally {
                    $sr.Dispose()
                }
            } finally {
                $fs.Dispose()
            }
            if ([string]::IsNullOrWhiteSpace($rawTxt)) {
                return @()
            }
            $cp = Read-RunnerJsonSafe -RawText $rawTxt
            $ids = [System.Collections.Generic.List[string]]::new()
            $directRgs = Get-AvdHandlerFieldInternal -InputObject $cp -Name 'createdResourceGroups' @()
            foreach ($r in @($directRgs)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$r)) { $ids.Add([string]$r) }
            }
            $outputsObj = Get-AvdHandlerFieldInternal -InputObject $cp -Name 'outputs' $null
            if ($null -ne $outputsObj) {
                foreach ($r in @(Get-AvdHandlerFieldInternal -InputObject $outputsObj -Name 'createdResourceGroups' @())) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$r)) { $ids.Add([string]$r) }
                }
                $hostRg = [string](Get-AvdHandlerFieldInternal -InputObject $outputsObj -Name 'hostResourceGroupId' '')
                if (-not [string]::IsNullOrWhiteSpace($hostRg)) { $ids.Add($hostRg) }
            }
            return @($ids.ToArray())
        } catch [System.IO.IOException] {
            # Transient file lock while child pwsh writes checkpoint.
            return @()
        } catch [System.Text.Json.JsonException] {
            # Partial JSON write observed mid-flush; tolerate and retry on next poll.
            return @()
        } catch {
            if ($_.Exception.Message -match 'JSON|EndOfFile|Unexpected|empty') {
                return @()
            }
            throw
        }
    }

    $exitCode = 0
    if ($null -ne $ChildRunner) {
        $childOut = & $ChildRunner $DeployCommandParams
        if ($childOut -is [System.Diagnostics.Process]) {
            while (-not $childOut.HasExited) {
                $discovered = & $readCheckpointIds
                if (@($discovered).Count -gt 0) {
                    & $writeChunks $discovered $false ([ordered]@{ source = 'deploy-checkpoint-watcher' })
                }
                Invoke-AvdStepSleepInternal -Seconds $PollIntervalSeconds -SleepFn $SleepFn
                $childOut.Refresh()
            }
            $childOut.WaitForExit()
            $exitCode = [int]$childOut.ExitCode
        } elseif ($childOut -is [int] -or $childOut -is [long]) {
            $exitCode = [int]$childOut
        } elseif ($null -ne $childOut) {
            $ecVal = Get-AvdHandlerFieldInternal -InputObject $childOut -Name 'ExitCode' $null
            if ($null -ne $ecVal) {
                $exitCode = [int]$ecVal
            }
        }
    } else {
        if ([string]::IsNullOrWhiteSpace($DeployScriptPath) -or -not (Test-Path -LiteralPath $DeployScriptPath -PathType Leaf)) {
            throw "RunStepAWithWatcher requires valid DeployScriptPath or ChildRunner."
        }
        $pwshExe = (Get-Process -Id $PID).Path
        $tmpSpec = Join-Path ([System.IO.Path]::GetTempPath()) ("avdbm-pwsh-" + [guid]::NewGuid().ToString('N') + '.json')
        try {
            $specParams = if ($null -ne $DeployCommandParams) { $DeployCommandParams } else { [ordered]@{} }
            $payload = [ordered]@{
                scriptPath = $DeployScriptPath
                parameters = $specParams
            }
            $json = ConvertTo-RunnerCanonicalJson -InputObject $payload
            [System.IO.File]::WriteAllText($tmpSpec, $json, [System.Text.UTF8Encoding]::new($false))
            $childBody = @'
$ErrorActionPreference = 'Stop'
$spec = Get-Content -LiteralPath $env:AVDBM_CHILD_SPEC_PATH -Raw | ConvertFrom-Json -AsHashtable
$sp = [string]$spec['scriptPath']
$rawP = $spec['parameters']
$bound = @{}
foreach ($k in $rawP.Keys) {
    $v = $rawP[$k]
    if ($v -is [System.Collections.IList]) {
        $bound[$k] = [string[]]@($v | ForEach-Object { [string]$_ })
    }
    elseif ($v -is [bool]) {
        $bound[$k] = [bool]$v
    }
    elseif ($k -eq 'ApproveEstimate') {
        $bound[$k] = [Math]::Round([decimal]::Parse([System.Convert]::ToString($v, [System.Globalization.CultureInfo]::InvariantCulture), [System.Globalization.CultureInfo]::InvariantCulture), 2, [System.MidpointRounding]::AwayFromZero)
    }
    else {
        $bound[$k] = $v
    }
}
& $sp @bound
if ($null -ne $LASTEXITCODE) { exit [int]$LASTEXITCODE }
exit 0
'@
            $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($childBody))
            $psi = [System.Diagnostics.ProcessStartInfo]::new($pwshExe)
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.Environment['AVDBM_CHILD_SPEC_PATH'] = $tmpSpec
            [void]$psi.ArgumentList.Add('-NoLogo')
            [void]$psi.ArgumentList.Add('-NoProfile')
            [void]$psi.ArgumentList.Add('-NonInteractive')
            [void]$psi.ArgumentList.Add('-EncodedCommand')
            [void]$psi.ArgumentList.Add($encoded)

            $proc = [System.Diagnostics.Process]::Start($psi)
            try {
                while (-not $proc.HasExited) {
                    $discovered = & $readCheckpointIds
                    if (@($discovered).Count -gt 0) {
                        & $writeChunks $discovered $false ([ordered]@{ source = 'deploy-checkpoint-watcher' })
                    }
                    Invoke-AvdStepSleepInternal -Seconds $PollIntervalSeconds -SleepFn $SleepFn
                    $proc.Refresh()
                }
                $proc.WaitForExit()
                $exitCode = [int]$proc.ExitCode
            } finally {
                $proc.Dispose()
            }
        } finally {
            if (Test-Path -LiteralPath $tmpSpec) {
                Remove-Item -LiteralPath $tmpSpec -Force -ErrorAction SilentlyContinue
            }
        }
    }

    # Final checkpoint drain after child process exits.
    $finalDiscovered = & $readCheckpointIds
    if (@($finalDiscovered).Count -gt 0) {
        & $writeChunks $finalDiscovered $false ([ordered]@{ source = 'deploy-checkpoint-final' })
    }

    return [pscustomobject]@{
        Mode                       = $Mode
        ExitCode                   = $exitCode
        RegisteredResourceGroupIds = @($seqState.AllRgIds.ToArray())
        ChunkSequence              = $seqState.Seq
        NextChunkSequence          = $seqState.Seq
        WrittenBlobs               = @($seqState.WrittenBlobs.ToArray())
    }
}

function Invoke-AvdAzureSutUninstall {

<#
.SYNOPSIS
Uninstalls AvdBenchmarkGuest payloads cleanly according to hostPoolManagement and ExternalAttach/Chained boundaries.

.DESCRIPTION
For standard or poc host pools, executes bounded RunCommand uninstall on session hosts within
UninstallTimeoutMinutes. For automated host pools, issues ZERO RunCommand calls: in ExternalAttach mode
records operator-managed-vmapp-policy without mutating the pool, and in ChainedMode removes or updates
only avd-sh-vm-applications and AvdBenchmarkGuest entries from policyAssignmentIds and sessionHostConfiguration.

.PARAMETER BatchId
Immutable benchmark batch identifier.

.PARAMETER GroupId
Benchmark group identifier within the batch.

.PARAMETER HostPoolManagement
Host pool management mode: standard, poc, or automated.

.PARAMETER Handoff
Optional handoff dictionary describing host pool and session host resource IDs.

.PARAMETER HostPoolResourceId
Optional ARM resource ID of the target AVD host pool.

.PARAMETER SessionHostResourceGroupId
Optional ARM resource group ID containing session host VMs.

.PARAMETER SessionHostVmNames
Optional explicit list of session host VM names to target in standard/poc RunCommand uninstall.

.PARAMETER PolicyAssignmentIds
Optional ARM policy assignment IDs evaluated in chained automated uninstall.

.PARAMETER ChainedMode
Indicates chained lifecycle management where batch-owned avd-sh-vm-applications assignments may be removed.

.PARAMETER UninstallTimeoutMinutes
Bounded timeout in minutes (1..60) for uninstall operations. Defaults to 15.

.PARAMETER Context
Optional Azure context override for ARM and VM cmdlet calls.

.PARAMETER ArmInvoker
Optional scriptblock receiving ARM REST calls (Method, Path, Payload) for offline testing.

.PARAMETER VmCommandInvoker
Optional scriptblock receiving RunCommand calls for offline testing (never invoked on automated pools).
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter(Mandatory)]
        [string]$GroupId,

        [Parameter(Mandatory)]
        [ValidateSet('standard', 'poc', 'automated')]
        [string]$HostPoolManagement,

        [Parameter()]
        [System.Collections.IDictionary]$Handoff = $null,

        [Parameter()]
        [string]$HostPoolResourceId = '',

        [Parameter()]
        [string]$SessionHostResourceGroupId = '',

        [Parameter()]
        [string[]]$SessionHostVmNames = @(),

        [Parameter()]
        [string[]]$PolicyAssignmentIds = @(),

        [Parameter()]
        [switch]$ChainedMode,

        [Parameter()]
        [ValidateRange(1, 60)]
        [int]$UninstallTimeoutMinutes = 15,

        [Parameter()]
        [object]$Context = $null,

        [Parameter()]
        [scriptblock]$ArmInvoker = $null,

        [Parameter()]
        [scriptblock]$VmCommandInvoker = $null
    )

    $deadline = [DateTimeOffset]::UtcNow.AddMinutes($UninstallTimeoutMinutes)
    if ([string]::IsNullOrWhiteSpace($HostPoolResourceId) -and $null -ne $Handoff) {
        $outputs = Get-AvdHandlerFieldInternal -InputObject $Handoff -Name 'outputs' $null
        $HostPoolResourceId = [string](Get-AvdHandlerFieldInternal -InputObject $outputs -Name 'hostPoolResourceId' '')
    }
    if ([string]::IsNullOrWhiteSpace($SessionHostResourceGroupId) -and $null -ne $Handoff) {
        $outputs = Get-AvdHandlerFieldInternal -InputObject $Handoff -Name 'outputs' $null
        $SessionHostResourceGroupId = [string](Get-AvdHandlerFieldInternal -InputObject $outputs -Name 'hostResourceGroupId' '')
    }

    if ($HostPoolManagement -ceq 'standard' -or $HostPoolManagement -ceq 'poc') {
        if ([string]::IsNullOrWhiteSpace($SessionHostResourceGroupId)) {
            throw "SessionHostResourceGroupId is required for '$HostPoolManagement' SUT uninstall."
        }
        $rgParsed = Assert-AvdSafeRgIdInternal -ResourceGroupId $SessionHostResourceGroupId
        $vmNames = @($SessionHostVmNames | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($vmNames.Count -eq 0 -and $null -eq $VmCommandInvoker) {
            $vmList = @(Get-AzVM -ResourceGroupName $rgParsed.ResourceGroupName -DefaultProfile $Context -ErrorAction Stop)
            $vmNames = @($vmList | ForEach-Object { $_.Name })
        }

        $runCount = 0
        $uninstallCmd = 'powershell.exe -NoProfile -Command "Set-Location $env:TEMP; if (Test-Path ''C:\Program Files\AvdBenchmarkGuest\Install-AvdBenchmarkGuest.ps1'') { & ''C:\Program Files\AvdBenchmarkGuest\Install-AvdBenchmarkGuest.ps1'' -Action Uninstall }"'
        foreach ($vmName in $vmNames) {
            if ([DateTimeOffset]::UtcNow -gt $deadline) {
                throw "SUT RunCommand uninstall exceeded UninstallTimeoutMinutes ($UninstallTimeoutMinutes)."
            }
            if ($null -ne $VmCommandInvoker) {
                [void](& $VmCommandInvoker ([ordered]@{
                    BatchId           = $BatchId
                    GroupId           = $GroupId
                    SubscriptionId    = $rgParsed.SubscriptionId
                    ResourceGroupName = $rgParsed.ResourceGroupName
                    VmName            = $vmName
                    Command           = $uninstallCmd
                }))
            } else {
                [void](Invoke-AzVMRunCommand -ResourceGroupName $rgParsed.ResourceGroupName -VMName $vmName -CommandId 'RunPowerShellScript' -ScriptString $uninstallCmd -DefaultProfile $Context -ErrorAction Stop)
            }
            $runCount++
        }

        return [pscustomobject]@{
            Status                          = 'uninstalled-via-runcommand'
            HostPoolManagement              = $HostPoolManagement
            ChainedMode                     = [bool]$ChainedMode
            RunCommandCalls                 = $runCount
            RemovedPolicyAssignments        = @()
            UpdatedSessionHostConfiguration = $false
        }
    }

    # automated host pool: ZERO RunCommand calls under all circumstances.
    if (-not $ChainedMode) {
        return [pscustomobject]@{
            Status                          = 'operator-managed-vmapp-policy'
            HostPoolManagement              = 'automated'
            ChainedMode                     = $false
            RunCommandCalls                 = 0
            RemovedPolicyAssignments        = @()
            UpdatedSessionHostConfiguration = $false
        }
    }

    $removedPolicies = [System.Collections.Generic.List[string]]::new()
    foreach ($paId in @($PolicyAssignmentIds)) {
        if ([string]::IsNullOrWhiteSpace($paId)) { continue }
        if ([DateTimeOffset]::UtcNow -gt $deadline) {
            throw "Chained automated SUT uninstall exceeded UninstallTimeoutMinutes ($UninstallTimeoutMinutes)."
        }
        if ($paId -imatch '(?:avd-sh-vm-applications|AvdBenchmarkGuest)') {
            [void](Invoke-AvdArmRequestInternal -Method DELETE -Path "${paId}?api-version=2023-04-01" -Context $Context -ArmInvoker $ArmInvoker)
            $removedPolicies.Add($paId)
        }
    }

    $updatedSessionHostConfig = $false
    if (-not [string]::IsNullOrWhiteSpace($HostPoolResourceId)) {
        if ([DateTimeOffset]::UtcNow -gt $deadline) {
            throw "Chained automated SUT uninstall exceeded UninstallTimeoutMinutes ($UninstallTimeoutMinutes)."
        }
        $shcPath = "$HostPoolResourceId/sessionHostConfigurations/default?api-version=2025-11-01-preview"
        try {
            $shcResp = Invoke-AvdArmRequestInternal -Method GET -Path $shcPath -Context $Context -ArmInvoker $ArmInvoker
            if ($null -ne $shcResp) {
                $props = Get-AvdHandlerFieldInternal -InputObject $shcResp -Name 'properties' $null
                $vmApps = @(Get-AvdHandlerFieldInternal -InputObject $props -Name 'vmApplications' @())
                if ($vmApps.Count -gt 0) {
                    $keptApps = [System.Collections.Generic.List[object]]::new()
                    $removedAny = $false
                    foreach ($app in $vmApps) {
                        $pkgRef = [string](Get-AvdHandlerFieldInternal -InputObject $app -Name 'packageReferenceId' '')
                        $appName = [string](Get-AvdHandlerFieldInternal -InputObject $app -Name 'name' '')
                        if ($pkgRef -imatch '(?:AvdBenchmarkGuest|avd-sh-vm-applications)' -or $appName -imatch '(?:AvdBenchmarkGuest|avd-sh-vm-applications)') {
                            $removedAny = $true
                        } else {
                            $keptApps.Add($app)
                        }
                    }
                    if ($removedAny) {
                        $patchPayload = @{
                            properties = @{
                                vmApplications = @($keptApps.ToArray())
                            }
                        }
                        [void](Invoke-AvdArmRequestInternal -Method PATCH -Path $shcPath -Payload $patchPayload -Context $Context -ArmInvoker $ArmInvoker)
                        $updatedSessionHostConfig = $true
                    }
                }
            }
        } catch {
            $errMsg = $_.Exception.Message
            $statusCode = $null
            if ($_.Exception.PSObject.Properties['Response'] -and $null -ne $_.Exception.Response) {
                try { $statusCode = [int]$_.Exception.Response.StatusCode } catch {}
            }
            $isExpectedNotFound = ($statusCode -in @(400, 404)) -or ($errMsg -match '(?i)\bHTTP\s+(?:400|404)\b|\b(?:400|404)\b.*(?:NotFound|BadRequest)|ResourceNotFound|NotFound')
            if (-not $isExpectedNotFound) {
                throw
            }
        }
    }

    return [pscustomobject]@{
        Status                          = 'chained-vmapp-uninstalled'
        HostPoolManagement              = 'automated'
        ChainedMode                     = $true
        RunCommandCalls                 = 0
        RemovedPolicyAssignments        = @($removedPolicies.ToArray())
        UpdatedSessionHostConfiguration = $updatedSessionHostConfig
    }
}

function Invoke-AvdAzureSutDeallocate {

<#
.SYNOPSIS
Deallocates all VMs across registered SUT resource groups while leaving Log Analytics alive.

.DESCRIPTION
Validates immutable ARM resource group IDs (refusing rg-avdbm-guard and avdlz-*), stops/deallocates
compute VMs in each registered RG to halt hourly burn before KQL flush collection, and never modifies or
deletes Log Analytics workspaces.

.PARAMETER RegisteredResourceGroupIds
Immutable ARM resource group IDs containing SUT compute resources.

.PARAMETER KeepLogAnalyticsAlive
Switch asserting that Log Analytics workspaces remain intact until KQL collection finishes.

.PARAMETER Context
Optional Azure context override for VM cmdlet calls.

.PARAMETER VmDeallocator
Optional scriptblock receiving each parsed RG descriptor for offline unit tests.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string[]]$RegisteredResourceGroupIds,

        [Parameter()]
        [switch]$KeepLogAnalyticsAlive,

        [Parameter()]
        [object]$Context = $null,

        [Parameter()]
        [scriptblock]$VmDeallocator = $null
    )

    if (@($RegisteredResourceGroupIds).Count -eq 0) {
        throw 'RegisteredResourceGroupIds must contain at least one immutable ARM resource group ID.'
    }

    $deallocatedVmIds = [System.Collections.Generic.List[string]]::new()
    foreach ($rgId in $RegisteredResourceGroupIds) {
        $parsed = Assert-AvdSafeRgIdInternal -ResourceGroupId $rgId
        if ($null -ne $VmDeallocator) {
            $res = & $VmDeallocator $parsed
            $vmList = @(Get-AvdHandlerFieldInternal -InputObject $res -Name 'DeallocatedVmIds' @())
            foreach ($v in $vmList) {
                $deallocatedVmIds.Add([string]$v)
            }
        } else {
            $vms = @(Get-AzVM -ResourceGroupName $parsed.ResourceGroupName -DefaultProfile $Context -ErrorAction Stop)
            foreach ($vm in $vms) {
                [void](Stop-AzVM -ResourceGroupName $parsed.ResourceGroupName -Name $vm.Name -Force -DefaultProfile $Context -ErrorAction Stop)
                $deallocatedVmIds.Add([string]$vm.Id)
            }
        }
    }

    return [pscustomobject]@{
        DeallocatedVmIds      = @($deallocatedVmIds.ToArray())
        DeallocatedAtUtc      = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        KeepLogAnalyticsAlive = [bool]$KeepLogAnalyticsAlive
    }
}

function Invoke-AvdAzureKqlCollect {

<#
.SYNOPSIS
Polls the 7 required AVD Log Analytics tables after SUT deallocation, scrubs output, and verifies read-back SHA-256.

.DESCRIPTION
Waits MinFlushWaitSeconds after DeallocatedAtUtc and polls WVDConnections, WVDConnectionNetworkData,
WVDConnectionGraphicsData, WVDAgentHealthStatus, WVDErrors, _LogOperation, and Usage every
PollIntervalSeconds up to IngestionFlushTimeoutMinutes until row counts converge. Fails closed on 0
total rows unless AllowEmptyKqlInCanary is set, redacts via Protect-RunnerRedactedText + Test-RunnerRedactedBytes,
and verifies on-disk read-back SHA-256.

.PARAMETER WorkspaceResourceId
Full ARM resource ID of the target Log Analytics workspace.

.PARAMETER DeallocatedAtUtc
UTC timestamp when SUT VM deallocation completed.

.PARAMETER IngestionFlushTimeoutMinutes
Maximum wait window in minutes (1..60) after DeallocatedAtUtc. Defaults to 15.

.PARAMETER MinFlushWaitSeconds
Minimum flush wait in seconds after DeallocatedAtUtc before accepting convergence. Defaults to 120.

.PARAMETER PollIntervalSeconds
Polling cadence in seconds (default 60).

.PARAMETER AllowEmptyKqlInCanary
Permits 0 total KQL rows only for canary probes; otherwise fails closed on 0 rows.

.PARAMETER RedactedOutputDir
Optional directory where kql-<batchId>-<groupId>.redacted.json is written and SHA-256 verified.

.PARAMETER BatchId
Immutable benchmark batch identifier.

.PARAMETER GroupId
Benchmark group identifier within the batch.

.PARAMETER CloudProfile
Target Azure cloud profile identifier (commercial, usgov, ussec, or usnat). Defaults to commercial.

.PARAMETER AirGapProfile
Air-gapped endpoint override dictionary required for ussec and usnat clouds.

.PARAMETER Context
Optional Azure context override used in endpoint resolution and unit testing.

.PARAMETER RepoRoot
Optional repository root directory containing contracts/cloud-profiles.json.

.PARAMETER ExtraKnownValues
Optional extra sensitive literals passed to the fail-closed redactor.

.PARAMETER KqlRequester
Optional scriptblock invoked per table poll for offline unit tests.

.PARAMETER TokenProvider
Optional scriptblock returning an OAuth bearer token string for offline testing.

.PARAMETER SleepFn
Optional scriptblock overriding Start-Sleep during polling in offline tests.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$WorkspaceResourceId,

        [Parameter(Mandatory)]
        [DateTimeOffset]$DeallocatedAtUtc,

        [Parameter()]
        [ValidateRange(1, 60)]
        [int]$IngestionFlushTimeoutMinutes = 15,

        [Parameter()]
        [ValidateRange(0, 1800)]
        [int]$MinFlushWaitSeconds = 120,

        [Parameter()]
        [ValidateRange(1, 300)]
        [int]$PollIntervalSeconds = 60,

        [Parameter()]
        [switch]$AllowEmptyKqlInCanary,

        [Parameter()]
        [string]$RedactedOutputDir = '',

        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter(Mandatory)]
        [string]$GroupId,

        [Parameter()]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$CloudProfile = 'commercial',

        [Parameter()]
        [System.Collections.IDictionary]$AirGapProfile = $null,

        [Parameter()]
        [object]$Context = $null,

        [Parameter()]
        [string]$RepoRoot = '',

        [Parameter()]
        [string[]]$ExtraKnownValues = @(),

        [Parameter()]
        [scriptblock]$KqlRequester = $null,

        [Parameter()]
        [scriptblock]$TokenProvider = $null,

        [Parameter()]
        [scriptblock]$SleepFn = $null
    )

    if ($WorkspaceResourceId -notmatch '^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[A-Za-z0-9._()-]{1,90}/providers/Microsoft\.OperationalInsights/workspaces/[A-Za-z0-9-]{4,63}$') {
        throw "Invalid Log Analytics WorkspaceResourceId '$WorkspaceResourceId'."
    }

    $endpoints = Resolve-AvdCloudEndpoints -CloudProfile $CloudProfile -AirGapProfile $AirGapProfile -Context $Context -RepoRoot $RepoRoot

    $workspaceCustomerId = ''
    $laToken = ''
    if ($null -eq $KqlRequester) {
        $wsInfo = Invoke-AvdArmRequestInternal -Method GET -Path "${WorkspaceResourceId}?api-version=2023-09-01" -Context $Context
        $wsProps = Get-AvdHandlerFieldInternal -InputObject $wsInfo -Name 'properties' $null
        $workspaceCustomerId = [string](Get-AvdHandlerFieldInternal -InputObject $wsProps -Name 'customerId' '')
        if ([string]::IsNullOrWhiteSpace($workspaceCustomerId)) {
            throw "Failed to resolve Log Analytics workspace customerId from '$WorkspaceResourceId'."
        }
        $laToken = Get-AvdAccessTokenInternal -ResourceUrl $endpoints.LogAnalyticsAudience -Context $Context -TokenProvider $TokenProvider
    }

    $timeoutSeconds = $IngestionFlushTimeoutMinutes * 60
    $simulatedElapsed = [Math]::Max(0, [int][Math]::Floor(([DateTimeOffset]::UtcNow - $DeallocatedAtUtc).TotalSeconds))

    while ($simulatedElapsed -lt $MinFlushWaitSeconds -and $simulatedElapsed -lt $timeoutSeconds) {
        $waitStep = [Math]::Min($PollIntervalSeconds, ($MinFlushWaitSeconds - $simulatedElapsed))
        Invoke-AvdStepSleepInternal -Seconds $waitStep -SleepFn $SleepFn
        $simulatedElapsed += $waitStep
    }

    $pollAttempt = 0
    $prevTotalRows = -1
    $converged = $false
    $latestTables = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    $latestTotalRows = 0

    while ($true) {
        $pollAttempt++
        $currentTables = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $currentTotalRows = 0

        foreach ($tbl in $script:KqlRequiredTables) {
            $rows = @()
            if ($null -ne $KqlRequester) {
                $qRes = & $KqlRequester ([ordered]@{
                    WorkspaceResourceId = $WorkspaceResourceId
                    Table               = $tbl
                    PollAttempt         = $pollAttempt
                    ElapsedSeconds      = $simulatedElapsed
                    ApiEndpoint         = $endpoints.LogAnalyticsApiEndpoint
                })
                if ($qRes -is [System.Collections.IList]) {
                    $rows = @($qRes)
                } elseif ($null -ne $qRes) {
                    $hasRowsProp = ($qRes -is [System.Collections.IDictionary] -and ([System.Collections.IDictionary]$qRes).Contains('rows')) -or ($null -ne $qRes.PSObject.Properties['rows'])
                    $hasTablesProp = ($qRes -is [System.Collections.IDictionary] -and ([System.Collections.IDictionary]$qRes).Contains('tables')) -or ($null -ne $qRes.PSObject.Properties['tables'])
                    if ($hasRowsProp) {
                        $rows = @(Get-AvdHandlerFieldInternal -InputObject $qRes -Name 'rows' @())
                    } elseif ($hasTablesProp) {
                        $tField = @(Get-AvdHandlerFieldInternal -InputObject $qRes -Name 'tables' @())
                        if ($tField.Count -gt 0) {
                            $rows = @(Get-AvdHandlerFieldInternal -InputObject $tField[0] -Name 'rows' @())
                        }
                    } else {
                        # PowerShell unrolls 1-element arrays returned from scriptblocks into a single row object.
                        $rows = @($qRes)
                    }
                }
            } else {
                $qUri = "$($endpoints.LogAnalyticsApiEndpoint)/workspaces/$workspaceCustomerId/query"
                $qHeaders = @{
                    'Authorization' = "Bearer $laToken"
                    'Content-Type'  = 'application/json; charset=utf-8'
                }
                $qBody = (@{ query = "$tbl | take 1000" } | ConvertTo-Json -Compress)
                $qResp = Invoke-WebRequest -Method Post -Uri $qUri -Headers $qHeaders -Body $qBody -SkipHttpErrorCheck -ErrorAction Stop
                if ([int]$qResp.StatusCode -lt 200 -or [int]$qResp.StatusCode -ge 300) {
                    throw "Log Analytics KQL query failed for table '$tbl' with HTTP $($qResp.StatusCode)."
                }
                $parsedQ = Read-RunnerJsonSafe -RawText $qResp.Content -MaxBytes 10485760 -MaxDepth 16
                $tablesArr = @(Get-AvdHandlerFieldInternal -InputObject $parsedQ -Name 'tables' @())
                if ($tablesArr.Count -gt 0) {
                    $rows = @(Get-AvdHandlerFieldInternal -InputObject $tablesArr[0] -Name 'rows' @())
                }
            }

            $currentTables[$tbl] = @($rows)
            $currentTotalRows += @($rows).Count
        }

        $latestTables = $currentTables
        $latestTotalRows = $currentTotalRows

        $wallElapsed = [int][Math]::Floor(([DateTimeOffset]::UtcNow - $DeallocatedAtUtc).TotalSeconds)
        $effectiveElapsed = [Math]::Max($simulatedElapsed, $wallElapsed)

        if ($pollAttempt -ge 2 -and $effectiveElapsed -ge $MinFlushWaitSeconds -and $latestTotalRows -gt 0 -and $latestTotalRows -eq $prevTotalRows) {
            $converged = $true
            break
        }

        if ($effectiveElapsed -ge $timeoutSeconds) {
            break
        }

        $prevTotalRows = $latestTotalRows
        $step = [Math]::Min($PollIntervalSeconds, [Math]::Max(1, ($timeoutSeconds - $effectiveElapsed)))
        Invoke-AvdStepSleepInternal -Seconds $step -SleepFn $SleepFn
        $simulatedElapsed += $step
    }

    if ($latestTotalRows -eq 0 -and -not $AllowEmptyKqlInCanary) {
        throw 'KQL collection returned 0 total rows across all 7 required tables (fail-closed; set -AllowEmptyKqlInCanary only for canary probes).'
    }

    $rawDoc = [ordered]@{
        schema       = 'avd-kql-export/v1'
        batchId      = $BatchId
        groupId      = $GroupId
        converged    = $converged
        totalRows    = $latestTotalRows
        pollAttempts = $pollAttempt
        tables       = $latestTables
    }
    $rawJson = ConvertTo-RunnerCanonicalJson -InputObject $rawDoc
    $redactedText = Protect-RunnerRedactedText -Text $rawJson -ExtraKnownValues $ExtraKnownValues -RepoRoot $RepoRoot
    $redactedBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($redactedText + "`n")
    [void](Test-RunnerRedactedBytes -Bytes $redactedBytes -KnownValues $ExtraKnownValues -ContextLabel 'kql-collect')
    $kqlSha256 = Get-RunnerSha256Hex -Bytes $redactedBytes

    $outputPath = ''
    if (-not [string]::IsNullOrWhiteSpace($RedactedOutputDir)) {
        if (-not (Test-Path -LiteralPath $RedactedOutputDir)) {
            [void](New-Item -ItemType Directory -Path $RedactedOutputDir -Force)
        }
        $outputPath = Join-Path $RedactedOutputDir "kql-$BatchId-$GroupId.redacted.json"
        [System.IO.File]::WriteAllBytes($outputPath, $redactedBytes)
        $readBackBytes = [System.IO.File]::ReadAllBytes($outputPath)
        [void](Test-RunnerRedactedBytes -Bytes $readBackBytes -KnownValues $ExtraKnownValues -ContextLabel 'kql-collect-readback')
        $readBackSha = Get-RunnerSha256Hex -Bytes $readBackBytes
        if ($readBackSha -cne $kqlSha256) {
            throw "KQL redacted keep-copy read-back SHA-256 mismatch: expected '$kqlSha256', got '$readBackSha'."
        }
    }

    return [pscustomobject]@{
        KqlRedactedSha256 = $kqlSha256
        OutputPath        = $outputPath
        TotalRows         = $latestTotalRows
        Tables            = $latestTables
        Converged         = $converged
        PollAttempts      = $pollAttempt
    }
}

function Invoke-AvdAzureBatchRgTeardown {

<#
.SYNOPSIS
Tears down avd-bm-batch-<batchId>, removes batch-owned locks, and purges non-purge-protected soft-deleted Key Vaults.

.DESCRIPTION
Validates BatchResourceGroupName against avd-bm-batch-<batchId> (strictly refusing rg-avdbm-guard and avdlz-*),
removes batch resource locks, records Key Vaults in the batch RG, deletes the batch resource group, and purges
any non-purge-protected soft-deleted Key Vaults that belonged to that batch RG.

.PARAMETER BatchId
Immutable benchmark batch identifier.

.PARAMETER BatchResourceGroupName
Batch resource group name (must equal avd-bm-batch-<BatchId>).

.PARAMETER SubscriptionId
Target subscription GUID hosting avd-bm-batch-<BatchId>.

.PARAMETER Context
Optional Azure context override for ARM calls.

.PARAMETER ArmInvoker
Optional scriptblock receiving ARM REST calls (Method, Path, Payload) for offline testing.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter()]
        [string]$BatchResourceGroupName = '',

        [Parameter(Mandatory)]
        [string]$SubscriptionId,

        [Parameter()]
        [object]$Context = $null,

        [Parameter()]
        [scriptblock]$ArmInvoker = $null
    )

    if ($SubscriptionId -notmatch $script:GuidRegex) {
        throw "Invalid SubscriptionId '$SubscriptionId'."
    }
    if ([string]::IsNullOrWhiteSpace($BatchResourceGroupName)) {
        $BatchResourceGroupName = "avd-bm-batch-$BatchId"
    }
    if ($BatchResourceGroupName -ieq 'rg-avdbm-guard' -or $BatchResourceGroupName -imatch '^avdlz-') {
        throw "Refusing protected resource group '$BatchResourceGroupName'."
    }
    if ($BatchResourceGroupName -cne "avd-bm-batch-$BatchId") {
        throw "BatchResourceGroupName '$BatchResourceGroupName' must match 'avd-bm-batch-$BatchId'."
    }

    $rgPath = "/subscriptions/$SubscriptionId/resourceGroups/$BatchResourceGroupName"

    # 1. Remove batch-owned locks.
    $removedLocks = [System.Collections.Generic.List[string]]::new()
    $locksResp = Invoke-AvdArmRequestInternal -Method GET -Path "$rgPath/providers/Microsoft.Authorization/locks?api-version=2020-05-01" -Context $Context -ArmInvoker $ArmInvoker
    foreach ($lk in @(Get-AvdHandlerFieldInternal -InputObject $locksResp -Name 'value' @())) {
        $lkId = [string](Get-AvdHandlerFieldInternal -InputObject $lk -Name 'id' '')
        if (-not [string]::IsNullOrWhiteSpace($lkId)) {
            [void](Invoke-AvdArmRequestInternal -Method DELETE -Path "${lkId}?api-version=2020-05-01" -Context $Context -ArmInvoker $ArmInvoker)
            $removedLocks.Add($lkId)
        }
    }

    # 2. Discover Key Vaults inside the batch RG before RG deletion.
    $vaultCandidates = [System.Collections.Generic.List[object]]::new()
    $kvResp = Invoke-AvdArmRequestInternal -Method GET -Path "$rgPath/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" -Context $Context -ArmInvoker $ArmInvoker
    foreach ($kv in @(Get-AvdHandlerFieldInternal -InputObject $kvResp -Name 'value' @())) {
        $kvProps = Get-AvdHandlerFieldInternal -InputObject $kv -Name 'properties' $null
        $vaultCandidates.Add([pscustomobject]@{
            Name                  = [string](Get-AvdHandlerFieldInternal -InputObject $kv -Name 'name' '')
            Location              = [string](Get-AvdHandlerFieldInternal -InputObject $kv -Name 'location' '')
            Id                    = [string](Get-AvdHandlerFieldInternal -InputObject $kv -Name 'id' '')
            EnablePurgeProtection = [bool](Get-AvdHandlerFieldInternal -InputObject $kvProps -Name 'enablePurgeProtection' $false)
        })
    }

    # 3. Delete batch resource group.
    [void](Invoke-AvdArmRequestInternal -Method DELETE -Path "${rgPath}?api-version=2021-04-01" -Context $Context -ArmInvoker $ArmInvoker)

    # 4. Purge non-purge-protected soft-deleted Key Vaults owned by the batch RG.
    $purgedVaults = [System.Collections.Generic.List[string]]::new()
    $skippedPurgeProtected = [System.Collections.Generic.List[string]]::new()

    $deletedEntries = [System.Collections.Generic.List[object]]::new()
    $nextDeletedUri = "/subscriptions/$SubscriptionId/providers/Microsoft.KeyVault/deletedVaults?api-version=2023-07-01"
    $deletedPageCount = 0
    $maxDeletedPages = 200
    while (-not [string]::IsNullOrWhiteSpace($nextDeletedUri)) {
        $deletedPageCount++
        if ($deletedPageCount -gt $maxDeletedPages) {
            throw "Soft-deleted deletedVaults nextLink pagination exceeded maxDeletedPages ($maxDeletedPages)."
        }
        $deletedListResp = Invoke-AvdArmRequestInternal -Method GET -Path $nextDeletedUri -Context $Context -ArmInvoker $ArmInvoker
        foreach ($entry in @(Get-AvdHandlerFieldInternal -InputObject $deletedListResp -Name 'value' @())) {
            $deletedEntries.Add($entry)
        }
        $nextDeletedUri = [string](Get-AvdHandlerFieldInternal -InputObject $deletedListResp -Name 'nextLink' '')
    }
    foreach ($dv in $deletedEntries) {
        $dvName = [string](Get-AvdHandlerFieldInternal -InputObject $dv -Name 'name' '')
        $dvProps = Get-AvdHandlerFieldInternal -InputObject $dv -Name 'properties' $null
        $dvVaultId = [string](Get-AvdHandlerFieldInternal -InputObject $dvProps -Name 'vaultId' '')
        $dvLoc = [string](Get-AvdHandlerFieldInternal -InputObject $dvProps -Name 'location' '')
        $dvPurgeProt = [bool](Get-AvdHandlerFieldInternal -InputObject $dvProps -Name 'purgeProtectionEnabled' $false)
        $belongsToBatchRg = ($dvVaultId -ilike "$rgPath/*")
        if (-not $belongsToBatchRg -and @($vaultCandidates | Where-Object { $_.Name -ieq $dvName }).Count -eq 0) {
            continue
        }
        if ($dvPurgeProt) {
            $skippedPurgeProtected.Add($dvName)
            continue
        }
        [void](Invoke-AvdArmRequestInternal -Method POST -Path "/subscriptions/$SubscriptionId/providers/Microsoft.KeyVault/locations/$dvLoc/deletedVaults/$dvName/purge?api-version=2023-07-01" -Context $Context -ArmInvoker $ArmInvoker)
        $purgedVaults.Add($dvName)
    }

    return [pscustomobject]@{
        BatchResourceGroupName    = $BatchResourceGroupName
        RemovedLocks              = @($removedLocks.ToArray())
        DeletedRg                 = $true
        PurgedKeyVaults           = @($purgedVaults.ToArray())
        SkippedPurgeProtectedVaults = @($skippedPurgeProtected.ToArray())
    }
}

function Invoke-AvdAzureResourceGraphDiff {

<#
.SYNOPSIS
Captures PreRun baseline or computes PostRun Resource Graph and paginated soft-deleted Key Vault / Managed HSM diff.

.DESCRIPTION
Queries Azure Resource Graph (handling $skipToken pagination) and ARM deletedVaults / deletedManagedHSMs
(following ARM nextLink pagination up to MaxPages). In PreRun phase returns the baseline snapshot; in PostRun
phase compares against BaselineSnapshot and returns leftovers and inventoryOutcome (clean or leftovers).

.PARAMETER Phase
Execution phase: PreRun or PostRun.

.PARAMETER SubscriptionIds
Subscription GUIDs included in the Resource Graph and soft-deleted vault/HSM queries.

.PARAMETER BatchId
Immutable benchmark batch identifier.

.PARAMETER BaselineSnapshot
PreRun baseline snapshot object required when Phase is PostRun.

.PARAMETER MaxPages
Maximum pagination pages permitted per endpoint before failing closed (default 100).

.PARAMETER Context
Optional Azure context override for Resource Graph and ARM requests.

.PARAMETER GraphRequester
Optional scriptblock overriding Azure Resource Graph queries for offline testing.

.PARAMETER VaultListRequester
Optional scriptblock overriding ARM deletedVaults/deletedManagedHSMs pagination for offline testing.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('PreRun', 'PostRun')]
        [string]$Phase,

        [Parameter(Mandatory)]
        [string[]]$SubscriptionIds,

        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter()]
        [object]$BaselineSnapshot = $null,

        [Parameter()]
        [ValidateRange(1, 500)]
        [int]$MaxPages = 100,

        [Parameter()]
        [object]$Context = $null,

        [Parameter()]
        [scriptblock]$GraphRequester = $null,

        [Parameter()]
        [scriptblock]$VaultListRequester = $null
    )

    foreach ($s in @($SubscriptionIds)) {
        if ($s -notmatch $script:GuidRegex) {
            throw "Invalid subscription GUID '$s' in Invoke-AvdAzureResourceGraphDiff."
        }
    }

    $resourceIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $rgIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    $skipToken = $null
    $graphPages = 0
    while ($true) {
        $graphPages++
        if ($graphPages -gt $MaxPages) {
            throw "Resource Graph pagination exceeded MaxPages ($MaxPages)."
        }

        $graphResp = if ($null -ne $GraphRequester) {
            & $GraphRequester ([ordered]@{
                Phase           = $Phase
                SubscriptionIds = @($SubscriptionIds)
                BatchId         = $BatchId
                SkipToken       = $skipToken
                Page            = $graphPages
            })
        } else {
            $body = [ordered]@{
                subscriptions = @($SubscriptionIds)
                query         = "resources | project id, resourceGroup, subscriptionId | union (resourcecontainers | where type == 'microsoft.resources/subscriptions/resourcegroups' | project id, resourceGroup = name, subscriptionId)"
            }
            if (-not [string]::IsNullOrWhiteSpace($skipToken)) {
                $body['options'] = @{ '$skipToken' = $skipToken }
            }
            Invoke-AvdArmRequestInternal -Method POST -Path '/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01' -Payload $body -Context $Context
        }

        foreach ($row in @(Get-AvdHandlerFieldInternal -InputObject $graphResp -Name 'data' @())) {
            $rId = [string](Get-AvdHandlerFieldInternal -InputObject $row -Name 'id' '')
            if ([string]::IsNullOrWhiteSpace($rId)) { continue }
            if ($rId -match $script:ArmRgIdRegex) {
                [void]$rgIds.Add($rId)
            } else {
                [void]$resourceIds.Add($rId)
            }
        }
        foreach ($rId in @(Get-AvdHandlerFieldInternal -InputObject $graphResp -Name 'resourceIds' @())) {
            if (-not [string]::IsNullOrWhiteSpace([string]$rId)) {
                [void]$resourceIds.Add([string]$rId)
            }
        }
        foreach ($rgId in @(Get-AvdHandlerFieldInternal -InputObject $graphResp -Name 'resourceGroupIds' @())) {
            if (-not [string]::IsNullOrWhiteSpace([string]$rgId)) {
                [void]$rgIds.Add([string]$rgId)
            }
        }

        $nextSkip = [string](Get-AvdHandlerFieldInternal -InputObject $graphResp -Name '$skipToken' '')
        if ([string]::IsNullOrWhiteSpace($nextSkip)) {
            $nextSkip = [string](Get-AvdHandlerFieldInternal -InputObject $graphResp -Name 'skipToken' '')
        }
        if ([string]::IsNullOrWhiteSpace($nextSkip)) {
            break
        }
        $skipToken = $nextSkip
    }

    $softDeletedVaultIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $softDeletedHsmIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($subId in @($SubscriptionIds)) {
        foreach ($kind in @(
            @{ Name = 'deletedVaults'; Path = "/subscriptions/$subId/providers/Microsoft.KeyVault/deletedVaults?api-version=2023-07-01"; Target = $softDeletedVaultIds },
            @{ Name = 'deletedManagedHSMs'; Path = "/subscriptions/$subId/providers/Microsoft.KeyVault/deletedManagedHSMs?api-version=2023-07-01"; Target = $softDeletedHsmIds }
        )) {
            $nextUri = $kind.Path
            $pageCount = 0
            while (-not [string]::IsNullOrWhiteSpace($nextUri)) {
                $pageCount++
                if ($pageCount -gt $MaxPages) {
                    throw "Soft-deleted $($kind.Name) nextLink pagination exceeded MaxPages ($MaxPages)."
                }
                $pageResp = if ($null -ne $VaultListRequester) {
                    & $VaultListRequester ([ordered]@{
                        Phase          = $Phase
                        SubscriptionId = $subId
                        Kind           = $kind.Name
                        Uri            = $nextUri
                        Page           = $pageCount
                    })
                } else {
                    Invoke-AvdArmRequestInternal -Method GET -Path $nextUri -Context $Context
                }
                foreach ($item in @(Get-AvdHandlerFieldInternal -InputObject $pageResp -Name 'value' @())) {
                    $itemId = [string](Get-AvdHandlerFieldInternal -InputObject $item -Name 'id' '')
                    if ([string]::IsNullOrWhiteSpace($itemId)) {
                        $itemName = [string](Get-AvdHandlerFieldInternal -InputObject $item -Name 'name' '')
                        if (-not [string]::IsNullOrWhiteSpace($itemName)) {
                            $itemId = "/subscriptions/$subId/providers/Microsoft.KeyVault/$($kind.Name)/$itemName"
                        }
                    }
                    if (-not [string]::IsNullOrWhiteSpace($itemId)) {
                        [void]$kind.Target.Add($itemId)
                    }
                }
                $nextUri = [string](Get-AvdHandlerFieldInternal -InputObject $pageResp -Name 'nextLink' '')
            }
        }
    }

    if ($Phase -eq 'PreRun') {
        return [pscustomobject]@{
            Phase                    = 'PreRun'
            BatchId                  = $BatchId
            ResourceIds              = @($resourceIds)
            ResourceGroupIds         = @($rgIds)
            SoftDeletedVaultIds      = @($softDeletedVaultIds)
            SoftDeletedManagedHsmIds = @($softDeletedHsmIds)
            CapturedAtUtc            = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        }
    }

    if ($null -eq $BaselineSnapshot) {
        throw 'PostRun Resource Graph diff requires non-null BaselineSnapshot (fail-closed).'
    }

    $baseRes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($x in @(Get-AvdHandlerFieldInternal -InputObject $BaselineSnapshot -Name 'ResourceIds' @())) { [void]$baseRes.Add([string]$x) }
    $baseRgs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($x in @(Get-AvdHandlerFieldInternal -InputObject $BaselineSnapshot -Name 'ResourceGroupIds' @())) { [void]$baseRgs.Add([string]$x) }
    $baseVaults = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($x in @(Get-AvdHandlerFieldInternal -InputObject $BaselineSnapshot -Name 'SoftDeletedVaultIds' @())) { [void]$baseVaults.Add([string]$x) }
    $baseHsms = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($x in @(Get-AvdHandlerFieldInternal -InputObject $BaselineSnapshot -Name 'SoftDeletedManagedHsmIds' @())) { [void]$baseHsms.Add([string]$x) }

    $leftovers = [System.Collections.Generic.List[string]]::new()
    foreach ($rg in $rgIds) {
        if (-not $baseRgs.Contains($rg)) { $leftovers.Add($rg) }
    }
    foreach ($r in $resourceIds) {
        if (-not $baseRes.Contains($r)) { $leftovers.Add($r) }
    }

    $softDeletedLeftovers = [System.Collections.Generic.List[string]]::new()
    foreach ($v in $softDeletedVaultIds) {
        if (-not $baseVaults.Contains($v)) {
            $softDeletedLeftovers.Add($v)
            $leftovers.Add($v)
        }
    }
    foreach ($h in $softDeletedHsmIds) {
        if (-not $baseHsms.Contains($h)) {
            $softDeletedLeftovers.Add($h)
            $leftovers.Add($h)
        }
    }

    $invOutcome = if ($leftovers.Count -gt 0) { 'leftovers' } else { 'clean' }
    return [pscustomobject]@{
        Phase                = 'PostRun'
        BatchId              = $BatchId
        inventoryOutcome     = $invOutcome
        leftovers            = @($leftovers.ToArray())
        softDeletedLeftovers = @($softDeletedLeftovers.ToArray())
        ResourceIds          = @($resourceIds)
        ResourceGroupIds     = @($rgIds)
    }
}

function New-AvdAutomationScheduleCoreInternal {
    param(
        [Parameter(Mandatory)][string]$LayerLabel,
        [Parameter(Mandatory)][string]$BatchId,
        [Parameter(Mandatory)][string]$GroupId,
        [Parameter(Mandatory)][string]$GuardSubscriptionId,
        [Parameter(Mandatory)][string]$GuardResourceGroupName,
        [Parameter(Mandatory)][string]$AutomationAccountName,
        [Parameter(Mandatory)][string]$AutomationLocation,
        [Parameter(Mandatory)][string]$FireAtUtc,
        [Parameter(Mandatory)][string]$RunbookName,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Parameters,
        [AllowNull()][object]$Context,
        [AllowNull()][scriptblock]$ArmInvoker
    )

    if ($GuardSubscriptionId -notmatch $script:GuidRegex) {
        throw "Invalid GuardSubscriptionId '$GuardSubscriptionId'."
    }
    if ($AutomationLocation -notmatch '^[a-z0-9]{2,32}$') {
        throw "Invalid AutomationLocation '$AutomationLocation'."
    }
    $fireParsed = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse($FireAtUtc, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$fireParsed)) {
        throw "Invalid FireAtUtc timestamp '$FireAtUtc'."
    }

    # Upfront BasicRegionalAutomationAccounts (2/region) quota check in AutomationLocation.
    $usagePath = "/subscriptions/$GuardSubscriptionId/providers/Microsoft.Automation/locations/$AutomationLocation/usages?api-version=2024-10-23"
    $usageResp = Invoke-AvdArmRequestInternal -Method GET -Path $usagePath -Context $Context -ArmInvoker $ArmInvoker
    $usageEntries = @(Get-AvdHandlerFieldInternal -InputObject $usageResp -Name 'value' @())
    $regionalQuotaEntry = $usageEntries | Where-Object {
        $n = Get-AvdHandlerFieldInternal -InputObject $_ -Name 'name' $null
        $nVal = [string](Get-AvdHandlerFieldInternal -InputObject $n -Name 'value' '')
        $nVal -ieq 'BasicRegionalAutomationAccounts'
    } | Select-Object -First 1

    if ($null -eq $regionalQuotaEntry) {
        throw "BasicRegionalAutomationAccounts quota entry missing for region '$AutomationLocation' (fail-closed)."
    }
    $currVal = [int](Get-AvdHandlerFieldInternal -InputObject $regionalQuotaEntry -Name 'currentValue' 0)
    $limitVal = [int](Get-AvdHandlerFieldInternal -InputObject $regionalQuotaEntry -Name 'limit' 0)
    if ($limitVal -lt 1 -or $currVal -gt $limitVal -or $currVal -gt 2) {
        throw "BasicRegionalAutomationAccounts quota check failed in '$AutomationLocation' (current=$currVal, limit=$limitVal)."
    }

    $aaBase = "/subscriptions/$GuardSubscriptionId/resourceGroups/$GuardResourceGroupName/providers/Microsoft.Automation/automationAccounts/$AutomationAccountName"
    $safeBatch = ($BatchId -replace '[^A-Za-z0-9-]', '-')
    $safeGroup = ($GroupId -replace '[^A-Za-z0-9-]', '-')
    $scheduleName = "sched-$LayerLabel-$safeBatch-$safeGroup"
    if ($scheduleName.Length -gt 120) {
        $scheduleName = $scheduleName.Substring(0, 120)
    }

    $schedPayload = [ordered]@{
        properties = [ordered]@{
            description = "AVD Benchmark $LayerLabel one-shot schedule for $BatchId/$GroupId"
            startTime   = $fireParsed.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            frequency   = 'OneTime'
            timeZone    = 'UTC'
        }
    }
    [void](Invoke-AvdArmRequestInternal -Method PUT -Path "$aaBase/schedules/${scheduleName}?api-version=2023-11-01" -Payload $schedPayload -Context $Context -ArmInvoker $ArmInvoker)

    $seedBytes = [System.Text.Encoding]::UTF8.GetBytes("$GuardSubscriptionId|$AutomationAccountName|$scheduleName|$RunbookName")
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash($seedBytes)
    } finally {
        $sha.Dispose()
    }
    [byte[]]$guidBytes = $hashBytes[0..15]
    $jobScheduleId = [guid]::new($guidBytes).ToString()

    $strParams = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    foreach ($pKey in $Parameters.Keys) {
        $pVal = $Parameters[$pKey]
        $strParams[[string]$pKey] = if ($pVal -is [System.Collections.IList] -or $pVal -is [System.Collections.IDictionary]) {
            ConvertTo-RunnerCanonicalJson -InputObject $pVal
        } else {
            [string]$pVal
        }
    }

    $jobSchedPayload = [ordered]@{
        properties = [ordered]@{
            schedule   = @{ name = $scheduleName }
            runbook    = @{ name = $RunbookName }
            parameters = $strParams
        }
    }
    [void](Invoke-AvdArmRequestInternal -Method PUT -Path "$aaBase/jobSchedules/${jobScheduleId}?api-version=2023-11-01" -Payload $jobSchedPayload -Context $Context -ArmInvoker $ArmInvoker)

    return [ordered]@{
        armed              = $true
        scheduleName       = $scheduleName
        jobScheduleId      = $jobScheduleId
        automationLocation = $AutomationLocation
        quotaChecked       = $true
    }
}

function New-AvdAzureLayer3Schedule {

<#
.SYNOPSIS
Arms a Layer 3 deadline teardown schedule and jobSchedule in aa-avdbm-runs after verifying regional quota.

.DESCRIPTION
Checks BasicRegionalAutomationAccounts (2/region) quota in AutomationLocation using api-version 2024-10-23,
creates a OneTime Azure Automation schedule at FireAtUtc, and binds a deterministic jobSchedule to the
Invoke-AvdBenchmarkDeadline runbook with explicit parameters.

.PARAMETER BatchId
Immutable benchmark batch identifier.

.PARAMETER GroupId
Benchmark group identifier within the batch.

.PARAMETER GuardSubscriptionId
Subscription GUID hosting rg-avdbm-guard and aa-avdbm-runs.

.PARAMETER GuardResourceGroupName
Guard resource group name. Defaults to rg-avdbm-guard.

.PARAMETER AutomationAccountName
Layer 3 Automation Account name. Defaults to aa-avdbm-runs.

.PARAMETER AutomationLocation
Azure region hosting the Automation Account for regional quota validation.

.PARAMETER FireAtUtc
ISO-8601 UTC timestamp D_fire for Layer 3 schedule activation.

.PARAMETER Parameters
Runbook parameter dictionary forwarded to Invoke-AvdBenchmarkDeadline.

.PARAMETER RunbookName
Target Layer 3 runbook name. Defaults to Invoke-AvdBenchmarkDeadline.

.PARAMETER Context
Optional Azure context override for ARM calls.

.PARAMETER ArmInvoker
Optional scriptblock receiving ARM REST calls (Method, Path, Payload) for offline testing.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter(Mandatory)]
        [string]$GroupId,

        [Parameter(Mandatory)]
        [string]$GuardSubscriptionId,

        [Parameter()]
        [string]$GuardResourceGroupName = 'rg-avdbm-guard',

        [Parameter()]
        [string]$AutomationAccountName = 'aa-avdbm-runs',

        [Parameter(Mandatory)]
        [string]$AutomationLocation,

        [Parameter(Mandatory)]
        [string]$FireAtUtc,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Parameters,

        [Parameter()]
        [string]$RunbookName = 'Invoke-AvdBenchmarkDeadline',

        [Parameter()]
        [object]$Context = $null,

        [Parameter()]
        [scriptblock]$ArmInvoker = $null
    )

    return (New-AvdAutomationScheduleCoreInternal `
        -LayerLabel 'l3' `
        -BatchId $BatchId `
        -GroupId $GroupId `
        -GuardSubscriptionId $GuardSubscriptionId `
        -GuardResourceGroupName $GuardResourceGroupName `
        -AutomationAccountName $AutomationAccountName `
        -AutomationLocation $AutomationLocation `
        -FireAtUtc $FireAtUtc `
        -RunbookName $RunbookName `
        -Parameters $Parameters `
        -Context $Context `
        -ArmInvoker $ArmInvoker)
}

function New-AvdAzureLayer4Schedule {

<#
.SYNOPSIS
Arms a Layer 4 stop-only ACI guard schedule and jobSchedule in aa-avdbm-guard after verifying regional quota.

.DESCRIPTION
Checks BasicRegionalAutomationAccounts (2/region) quota in AutomationLocation using api-version 2024-10-23,
creates a OneTime Azure Automation schedule at FireAtUtc, and binds a deterministic jobSchedule to the
Invoke-AvdBenchmarkGuardStop runbook with explicit parameters.

.PARAMETER BatchId
Immutable benchmark batch identifier.

.PARAMETER GroupId
Benchmark group identifier within the batch.

.PARAMETER GuardSubscriptionId
Subscription GUID hosting rg-avdbm-guard and aa-avdbm-guard.

.PARAMETER GuardResourceGroupName
Guard resource group name. Defaults to rg-avdbm-guard.

.PARAMETER AutomationAccountName
Layer 4 Automation Account name. Defaults to aa-avdbm-guard.

.PARAMETER AutomationLocation
Azure region hosting the Automation Account for regional quota validation.

.PARAMETER FireAtUtc
ISO-8601 UTC timestamp T_stop for Layer 4 schedule activation.

.PARAMETER Parameters
Runbook parameter dictionary forwarded to Invoke-AvdBenchmarkGuardStop.

.PARAMETER RunbookName
Target Layer 4 runbook name. Defaults to Invoke-AvdBenchmarkGuardStop.

.PARAMETER Context
Optional Azure context override for ARM calls.

.PARAMETER ArmInvoker
Optional scriptblock receiving ARM REST calls (Method, Path, Payload) for offline testing.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter(Mandatory)]
        [string]$GroupId,

        [Parameter(Mandatory)]
        [string]$GuardSubscriptionId,

        [Parameter()]
        [string]$GuardResourceGroupName = 'rg-avdbm-guard',

        [Parameter()]
        [string]$AutomationAccountName = 'aa-avdbm-guard',

        [Parameter(Mandatory)]
        [string]$AutomationLocation,

        [Parameter(Mandatory)]
        [string]$FireAtUtc,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Parameters,

        [Parameter()]
        [string]$RunbookName = 'Invoke-AvdBenchmarkGuardStop',

        [Parameter()]
        [object]$Context = $null,

        [Parameter()]
        [scriptblock]$ArmInvoker = $null
    )

    return (New-AvdAutomationScheduleCoreInternal `
        -LayerLabel 'l4' `
        -BatchId $BatchId `
        -GroupId $GroupId `
        -GuardSubscriptionId $GuardSubscriptionId `
        -GuardResourceGroupName $GuardResourceGroupName `
        -AutomationAccountName $AutomationAccountName `
        -AutomationLocation $AutomationLocation `
        -FireAtUtc $FireAtUtc `
        -RunbookName $RunbookName `
        -Parameters $Parameters `
        -Context $Context `
        -ArmInvoker $ArmInvoker)
}

function Start-AvdAzureAciContainer {

<#
.SYNOPSIS
Creates and starts a digest-pinned, private-VNet DetachedAci container group with UAMI attached.

.DESCRIPTION
Enforces RestartPolicy=Never, PublicIp=false, non-empty VNet subnetIds and dnsConfig.nameServers, digest-pinned
container image, and zero secret-bearing environment variables before provisioning the ACI container group
with IdentityResourceId attached.

.PARAMETER AciSpec
Container group specification dictionary emitted by Start-AvdDetachedRun.ps1.

.PARAMETER IdentityResourceId
Full ARM resource ID of the user-assigned managed identity id-avdbm-runner.

.PARAMETER SubscriptionId
Optional subscription GUID hosting the runner ACI resource group (extracted from subnet ID if omitted).

.PARAMETER Context
Optional Azure context override for ARM calls.

.PARAMETER AciInvoker
Optional scriptblock overriding ACI ARM creation for offline unit testing.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$AciSpec,

        [Parameter(Mandatory)]
        [string]$IdentityResourceId,

        [Parameter()]
        [string]$SubscriptionId = '',

        [Parameter()]
        [object]$Context = $null,

        [Parameter()]
        [scriptblock]$AciInvoker = $null
    )

    if ($IdentityResourceId -notmatch '^/subscriptions/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/resourceGroups/[A-Za-z0-9._()-]{1,90}/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/[A-Za-z0-9._-]+$') {
        throw "Invalid UserAssigned IdentityResourceId '$IdentityResourceId'."
    }

    $rgName = [string](Get-AvdHandlerFieldInternal -InputObject $AciSpec -Name 'resourceGroupName' '')
    $cgName = [string](Get-AvdHandlerFieldInternal -InputObject $AciSpec -Name 'containerGroupName' '')
    $location = [string](Get-AvdHandlerFieldInternal -InputObject $AciSpec -Name 'location' '')
    $image = [string](Get-AvdHandlerFieldInternal -InputObject $AciSpec -Name 'image' '')
    $restartPolicy = [string](Get-AvdHandlerFieldInternal -InputObject $AciSpec -Name 'restartPolicy' '')
    $publicIp = [bool](Get-AvdHandlerFieldInternal -InputObject $AciSpec -Name 'publicIp' $false)
    $subnetIds = @(Get-AvdHandlerFieldInternal -InputObject $AciSpec -Name 'subnetIds' @())
    $dnsCfg = Get-AvdHandlerFieldInternal -InputObject $AciSpec -Name 'dnsConfig' $null
    $dnsServers = @(Get-AvdHandlerFieldInternal -InputObject $dnsCfg -Name 'nameServers' @())
    $envVars = Get-AvdHandlerFieldInternal -InputObject $AciSpec -Name 'environmentVariables' @{}

    if ([string]::IsNullOrWhiteSpace($rgName) -or [string]::IsNullOrWhiteSpace($cgName) -or [string]::IsNullOrWhiteSpace($location)) {
        throw 'AciSpec must provide resourceGroupName, containerGroupName, and location.'
    }
    if ($image -notmatch '^[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$') {
        throw "AciSpec image must be digest-pinned (@sha256:<64-hex>): '$image'."
    }
    if ($restartPolicy -cne 'Never') {
        throw "AciSpec restartPolicy must be 'Never', got '$restartPolicy'."
    }
    if ($publicIp) {
        throw 'AciSpec publicIp must be false.'
    }
    if ($subnetIds.Count -eq 0 -or $dnsServers.Count -eq 0) {
        throw 'AciSpec must provide non-empty subnetIds and dnsConfig.nameServers.'
    }
    if ([string]::IsNullOrWhiteSpace($SubscriptionId)) {
        if ([string]$subnetIds[0] -match '^/subscriptions/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/') {
            $SubscriptionId = $Matches[1]
        } else {
            throw 'Unable to resolve SubscriptionId for ACI deployment.'
        }
    }

    $envArray = [System.Collections.Generic.List[object]]::new()
    if ($envVars -is [System.Collections.IDictionary]) {
        foreach ($ek in $envVars.Keys) {
            if ([string]$ek -match '(?i)(SECRET|TOKEN|KEY|PASSWORD|SAS|CONNECTION)') {
                throw "Forbidden secret-bearing ACI environment variable '$ek'."
            }
            $envArray.Add([ordered]@{ name = [string]$ek; value = [string]$envVars[$ek] })
        }
    }

    $cgId = "/subscriptions/$SubscriptionId/resourceGroups/$rgName/providers/Microsoft.ContainerInstance/containerGroups/$cgName"
    $aciBody = [ordered]@{
        location = $location
        identity = [ordered]@{
            type                   = 'UserAssigned'
            userAssignedIdentities = @{ $IdentityResourceId = @{} }
        }
        properties = [ordered]@{
            osType        = 'Linux'
            restartPolicy = 'Never'
            subnetIds     = @($subnetIds | ForEach-Object { @{ id = [string]$_ } })
            dnsConfig     = @{ nameServers = @($dnsServers) }
            containers    = @(
                [ordered]@{
                    name       = $cgName
                    properties = [ordered]@{
                        image                = $image
                        environmentVariables = @($envArray.ToArray())
                        resources            = @{
                            requests = @{
                                cpu        = 1
                                memoryInGB = 2
                            }
                        }
                    }
                }
            )
        }
    }

    if ($null -ne $AciInvoker) {
        $aciResp = & $AciInvoker ([ordered]@{
            ContainerGroupId   = $cgId
            SubscriptionId     = $SubscriptionId
            ResourceGroupName  = $rgName
            ContainerGroupName = $cgName
            IdentityResourceId = $IdentityResourceId
            Payload            = $aciBody
        })
        $provState = [string](Get-AvdHandlerFieldInternal -InputObject $aciResp -Name 'provisioningState' 'Succeeded')
        return [ordered]@{
            containerGroupId   = $cgId
            resourceGroupName  = $rgName
            containerGroupName = $cgName
            provisioningState  = $provState
        }
    }

    $rgPutPayload = @{ location = $location }
    [void](Invoke-AvdArmRequestInternal -Method PUT -Path "/subscriptions/$SubscriptionId/resourceGroups/${rgName}?api-version=2021-04-01" -Payload $rgPutPayload -Context $Context)
    $putResp = Invoke-AvdArmRequestInternal -Method PUT -Path "${cgId}?api-version=2023-05-01" -Payload $aciBody -Context $Context
    $putProps = Get-AvdHandlerFieldInternal -InputObject $putResp -Name 'properties' $null
    $provState = [string](Get-AvdHandlerFieldInternal -InputObject $putProps -Name 'provisioningState' 'Creating')

    return [ordered]@{
        containerGroupId   = $cgId
        resourceGroupName  = $rgName
        containerGroupName = $cgName
        provisioningState  = $provState
    }
}

function Wait-AvdAzureHeartbeat {

<#
.SYNOPSIS
Polls Storage detached-logs/<batchId>/<groupId>/heartbeat.json until valid t=0 heartbeat arrives or timeout expires.

.DESCRIPTION
Polls the detached-logs blob container every PollIntervalSeconds up to TimeoutMinutes for
avd-detached-heartbeat/v1 with matching batchId, groupId, and runnerCommit. Returns the validated
heartbeat dictionary or $null when the startup cap expires.

.PARAMETER StorageAccountName
Guard Storage account name hosting LogsContainerName.

.PARAMETER LogsContainerName
Blob container name hosting detached logs and heartbeats. Defaults to detached-logs.

.PARAMETER BatchId
Immutable benchmark batch identifier.

.PARAMETER GroupId
Benchmark group identifier within the batch.

.PARAMETER RunnerCommit
40-character lowercase Git commit SHA expected in heartbeat.json.

.PARAMETER TimeoutMinutes
Maximum startup wait window in minutes (default 15).

.PARAMETER PollIntervalSeconds
Polling cadence in seconds (default 10).

.PARAMETER CloudProfile
Target Azure cloud profile identifier (commercial, usgov, ussec, or usnat). Defaults to commercial.

.PARAMETER AirGapProfile
Air-gapped endpoint override dictionary required for ussec and usnat clouds.

.PARAMETER Context
Optional Azure context override used in endpoint resolution and unit testing.

.PARAMETER RepoRoot
Optional repository root directory containing contracts/cloud-profiles.json.

.PARAMETER BlobReader
Optional scriptblock overriding blob download for offline unit testing.

.PARAMETER TokenProvider
Optional scriptblock returning an OAuth bearer token string for offline testing.

.PARAMETER SleepFn
Optional scriptblock overriding Start-Sleep during polling in offline tests.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$StorageAccountName,

        [Parameter()]
        [string]$LogsContainerName = 'detached-logs',

        [Parameter(Mandatory)]
        [string]$BatchId,

        [Parameter(Mandatory)]
        [string]$GroupId,

        [Parameter(Mandatory)]
        [string]$RunnerCommit,

        [Parameter()]
        [ValidateRange(1, 120)]
        [int]$TimeoutMinutes = 15,

        [Parameter()]
        [ValidateRange(1, 300)]
        [int]$PollIntervalSeconds = 10,

        [Parameter()]
        [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
        [string]$CloudProfile = 'commercial',

        [Parameter()]
        [System.Collections.IDictionary]$AirGapProfile = $null,

        [Parameter()]
        [object]$Context = $null,

        [Parameter()]
        [string]$RepoRoot = '',

        [Parameter()]
        [scriptblock]$BlobReader = $null,

        [Parameter()]
        [scriptblock]$TokenProvider = $null,

        [Parameter()]
        [scriptblock]$SleepFn = $null
    )

    $endpoints = Resolve-AvdCloudEndpoints -CloudProfile $CloudProfile -AirGapProfile $AirGapProfile -StorageAccountName $StorageAccountName -Context $Context -RepoRoot $RepoRoot
    $blobName = "$BatchId/$GroupId/heartbeat.json"
    $uri = "https://$StorageAccountName.$($endpoints.BlobEndpointSuffix)/$LogsContainerName/$blobName"

    $timeoutSeconds = $TimeoutMinutes * 60
    $elapsedSeconds = 0

    while ($true) {
        $rawContent = $null
        if ($null -ne $BlobReader) {
            $readRes = & $BlobReader ([ordered]@{
                StorageAccountName = $StorageAccountName
                ContainerName      = $LogsContainerName
                BlobName           = $blobName
                Uri                = $uri
            })
            if ($null -ne $readRes) {
                if ($readRes -is [string]) {
                    $rawContent = $readRes
                } else {
                    $rawContent = ConvertTo-RunnerCanonicalJson -InputObject $readRes
                }
            }
        } else {
            $token = Get-AvdAccessTokenInternal -ResourceUrl $endpoints.StorageOAuthAudience -Context $Context -TokenProvider $TokenProvider
            $headers = @{
                'Authorization' = "Bearer $token"
                'x-ms-version'  = '2023-11-03'
            }
            $resp = Invoke-WebRequest -Method Get -Uri $uri -Headers $headers -SkipHttpErrorCheck -ErrorAction Stop
            $sc = [int]$resp.StatusCode
            if ($sc -eq 200) {
                $rawContent = [string]$resp.Content
            } elseif ($sc -ne 404) {
                throw "Heartbeat blob GET '$uri' failed with HTTP $sc."
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($rawContent)) {
            $hb = Read-RunnerJsonSafe -RawText $rawContent -MaxBytes 65536 -MaxDepth 12
            if ([string](Get-AvdHandlerFieldInternal -InputObject $hb -Name 'schema' '') -ceq 'avd-detached-heartbeat/v1' -and
                [string](Get-AvdHandlerFieldInternal -InputObject $hb -Name 'batchId' '') -ceq $BatchId -and
                [string](Get-AvdHandlerFieldInternal -InputObject $hb -Name 'groupId' '') -ceq $GroupId -and
                [string](Get-AvdHandlerFieldInternal -InputObject $hb -Name 'runnerCommit' '') -ceq $RunnerCommit) {
                return $hb
            }
        }

        if ($elapsedSeconds -ge $timeoutSeconds) {
            return $null
        }

        $step = [Math]::Min($PollIntervalSeconds, ($timeoutSeconds - $elapsedSeconds))
        Invoke-AvdStepSleepInternal -Seconds $step -SleepFn $SleepFn
        $elapsedSeconds += $step
    }
}

Export-ModuleMember -Function @(
    'Assert-AvdAzureLiveContext',
    'Resolve-AvdCloudEndpoints',
    'Invoke-AvdAzureClaim',
    'Register-AvdAzureStageRgs',
    'Invoke-AvdAzureSutUninstall',
    'Invoke-AvdAzureSutDeallocate',
    'Invoke-AvdAzureKqlCollect',
    'Invoke-AvdAzureBatchRgTeardown',
    'Invoke-AvdAzureResourceGraphDiff',
    'New-AvdAzureLayer3Schedule',
    'New-AvdAzureLayer4Schedule',
    'Start-AvdAzureAciContainer',
    'Wait-AvdAzureHeartbeat'
)
