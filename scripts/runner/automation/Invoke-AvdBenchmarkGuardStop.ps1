#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Layer 4 stop-only ACI guard runbook that stops a hung container group without deleting diagnostics.

.DESCRIPTION
Runs inside aa-avdbm-guard (or locally in test mode) at T_stop after Layer 2 (T_kill) and Layer 3 (D_fire).
Invokes the Azure Container Instances /stop action (never DELETE) with bounded retries on HTTP 409
(ContainerGroupTransitioning or transient Failed), preserving container stdout and status as best-effort
diagnostics. Exits 0 on success or already-stopped state; exits 1 if retries are exhausted or a fatal error occurs.

.PARAMETER SubscriptionId
Subscription GUID containing the detached ACI runner resource group.

.PARAMETER ResourceGroupName
Resource group name containing the detached ACI container group (for example rg-avdbm-runner-*).

.PARAMETER ContainerGroupName
Name of the detached ACI container group to stop.

.PARAMETER MaxRetries
Maximum number of stop attempts before failing when HTTP 409 or transient failures persist. Defaults to 5.

.PARAMETER BaseDelaySeconds
Base backoff interval in seconds multiplied by attempt number (BaseDelaySeconds * attempt). Defaults to 5.

.PARAMETER CloudProfile
Target Azure cloud profile (commercial, usgov, ussec, or usnat). Defaults to commercial.

.PARAMETER MockStopInvoker
Optional scriptblock override used in offline tests to simulate ACI /stop responses and transient 409 conflicts.

.PARAMETER SleepFn
Optional scriptblock override used in offline tests to capture retry backoff delays without sleeping.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$SubscriptionId,

    [Parameter(Mandatory)]
    [string]$ResourceGroupName,

    [Parameter(Mandatory)]
    [string]$ContainerGroupName,

    [Parameter()]
    [ValidateRange(1, 20)]
    [int]$MaxRetries = 5,

    [Parameter()]
    [ValidateRange(0, 300)]
    [int]$BaseDelaySeconds = 5,

    [Parameter()]
    [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
    [string]$CloudProfile = 'commercial',

    [Parameter()]
    [scriptblock]$MockStopInvoker,

    [Parameter()]
    [scriptblock]$SleepFn
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($SubscriptionId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
    throw "Invalid SubscriptionId '$SubscriptionId'."
}
if ($ResourceGroupName -notmatch '^[A-Za-z0-9._()-]{1,90}$') {
    throw "Invalid ResourceGroupName '$ResourceGroupName'."
}
if ($ContainerGroupName -notmatch '^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$') {
    throw "Invalid ContainerGroupName '$ContainerGroupName'."
}

function Get-GuardStopField {
    param(
        $InputObject,
        [string]$Name
    )
    if ($null -eq $InputObject) {
        return [pscustomobject]@{ Found = $false; Value = $null }
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if (([System.Collections.IDictionary]$InputObject).Contains($Name)) {
            return [pscustomobject]@{ Found = $true; Value = $InputObject[$Name] }
        }
        return [pscustomobject]@{ Found = $false; Value = $null }
    }
    $prop = $InputObject.PSObject.Properties[$Name]
    if ($null -ne $prop) {
        return [pscustomobject]@{ Found = $true; Value = $prop.Value }
    }
    return [pscustomobject]@{ Found = $false; Value = $null }
}

function Test-IsRetryableStopFailure {
    param(
        [int]$StatusCode = 0,
        [string]$ErrorCode = '',
        [string]$Message = ''
    )

    if ($StatusCode -eq 409) {
        return $true
    }
    if ($ErrorCode -match '^(?:ContainerGroupTransitioning|Conflict|Failed)$') {
        return $true
    }
    if ($Message -match '(?i)\b409\b|ContainerGroupTransitioning|still transitioning|Conflict') {
        return $true
    }
    return $false
}

function Resolve-GuardStopAzEnvironmentName {
    param([Parameter(Mandatory)][string]$ProfileName)
    switch ($ProfileName.ToLowerInvariant()) {
        'commercial' { return 'AzureCloud' }
        'usgov'      { return 'AzureUSGovernment' }
        'ussec'      { return 'USSEC' }
        'usnat'      { return 'USNat' }
        default      { throw "Unsupported CloudProfile '$ProfileName'." }
    }
}

function Connect-GuardStopManagedIdentityIfNeeded {
    $ctx = Get-AzContext -ErrorAction SilentlyContinue
    $hasAccount = ($null -ne $ctx -and $null -ne $ctx.PSObject.Properties['Account'] -and $null -ne $ctx.Account)
    if (-not $hasAccount) {
        $azEnv = Resolve-GuardStopAzEnvironmentName -ProfileName $CloudProfile
        Connect-AzAccount -Identity -Environment $azEnv -ErrorAction Stop | Out-Null
    }
}

$stopRelativePath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.ContainerInstance/containerGroups/$ContainerGroupName/stop?api-version=2023-05-01"
$lastError = $null
$retryDelays = [System.Collections.Generic.List[int]]::new()

for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
    $statusCode = 0
    $errorCode = ''
    $errMsg = ''
    $succeeded = $false
    $diagSummary = $null

    try {
        if ($MockStopInvoker) {
            $resp = & $MockStopInvoker ([pscustomobject]@{
                Attempt            = $attempt
                SubscriptionId     = $SubscriptionId
                ResourceGroupName  = $ResourceGroupName
                ContainerGroupName = $ContainerGroupName
                CloudProfile       = $CloudProfile
                Method             = 'POST'
                Path               = $stopRelativePath
            })

            if ($null -eq $resp -or ($resp -is [bool] -and $resp)) {
                $succeeded = $true
            } elseif ($resp -is [System.Collections.IDictionary] -or $resp -is [psobject]) {
                $scField = Get-GuardStopField -InputObject $resp -Name 'StatusCode'
                if ($scField.Found -and $null -ne $scField.Value) {
                    $statusCode = [int]$scField.Value
                }
                $ecField = Get-GuardStopField -InputObject $resp -Name 'ErrorCode'
                if ($ecField.Found -and $null -ne $ecField.Value) {
                    $errorCode = [string]$ecField.Value
                }
                $msgField = Get-GuardStopField -InputObject $resp -Name 'Message'
                if ($msgField.Found -and $null -ne $msgField.Value) {
                    $errMsg = [string]$msgField.Value
                }
                $diagField = Get-GuardStopField -InputObject $resp -Name 'Diagnostics'
                if ($diagField.Found) {
                    $diagSummary = $diagField.Value
                }
                $stateField = Get-GuardStopField -InputObject $resp -Name 'State'
                $stateVal = if ($stateField.Found -and $null -ne $stateField.Value) { [string]$stateField.Value } else { '' }
                if ($statusCode -in @(200, 202, 204) -or $stateVal -in @('Stopped', 'Succeeded', 'AlreadyStopped')) {
                    $succeeded = $true
                } elseif ($statusCode -eq 0 -and [string]::IsNullOrEmpty($errorCode) -and [string]::IsNullOrEmpty($errMsg)) {
                    $succeeded = $true
                }
            }
        } else {
            Connect-GuardStopManagedIdentityIfNeeded
            Set-AzContext -SubscriptionId $SubscriptionId -ErrorAction Stop | Out-Null
            $restResp = Invoke-AzRestMethod -Method POST -Path $stopRelativePath -ErrorAction Stop
            $statusCode = [int]$restResp.StatusCode
            if ($statusCode -in @(200, 202, 204)) {
                $succeeded = $true
            } else {
                $errMsg = [string]$restResp.Content
            }
        }
    } catch {
        $errMsg = $_.Exception.Message
        if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) {
            try { $statusCode = [int]$_.Exception.Response.StatusCode } catch {}
        }
    }

    if ($succeeded) {
        $result = [ordered]@{
            schema               = 'avd-guard-stop-result/v1'
            subscriptionId       = $SubscriptionId
            resourceGroupName    = $ResourceGroupName
            containerGroupName   = $ContainerGroupName
            cloudProfile         = $CloudProfile
            action               = 'stop'
            deleted              = $false
            outcome              = 'stopped'
            attempts             = $attempt
            retryDelaysSeconds   = @($retryDelays)
            diagnosticsPreserved = $true
            diagnostics          = $diagSummary
            timestampUtc         = [DateTimeOffset]::UtcNow.ToString('o')
        }
        Write-Output ($result | ConvertTo-Json -Depth 5)
        exit 0
    }

    $lastError = if (-not [string]::IsNullOrWhiteSpace($errMsg)) {
        $errMsg
    } else {
        "HTTP $statusCode ($errorCode)"
    }

    if (-not (Test-IsRetryableStopFailure -StatusCode $statusCode -ErrorCode $errorCode -Message $errMsg)) {
        break
    }

    if ($attempt -lt $MaxRetries) {
        $delaySeconds = $BaseDelaySeconds * $attempt
        $retryDelays.Add($delaySeconds)
        if ($SleepFn) {
            & $SleepFn $delaySeconds
        } else {
            Start-Sleep -Seconds $delaySeconds
        }
    }
}

$failResult = [ordered]@{
    schema               = 'avd-guard-stop-result/v1'
    subscriptionId       = $SubscriptionId
    resourceGroupName    = $ResourceGroupName
    containerGroupName   = $ContainerGroupName
    cloudProfile         = $CloudProfile
    action               = 'stop'
    deleted              = $false
    outcome              = 'failed'
    attempts             = [Math]::Min($attempt, $MaxRetries)
    retryDelaysSeconds   = @($retryDelays)
    diagnosticsPreserved = $true
    lastError            = $lastError
    timestampUtc         = [DateTimeOffset]::UtcNow.ToString('o')
}
Write-Output ($failResult | ConvertTo-Json -Depth 5)
exit 1
