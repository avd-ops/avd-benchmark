#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Layer 3 deadline teardown runbook that immediately deallocates compute and preserves source RGs if redacted export fails.

.DESCRIPTION
Runs inside aa-avdbm-runs (or locally in test/dry-run mode) when a detached benchmark group exceeds D_fire.
Enforces strict anti-weaponization RG admission (immutable ARM ID validation, TargetSubscriptionId check,
never rg-avdbm-guard or avdlz-*, never ExcludedResourceGroupIds, equals avd-bm-batch-<batchId> or
strictly validated AllowedSutRgPrefix, plus positive ownership evidence and absence from pre-run Resource
Graph RG snapshot), bounded untrusted blob downloads (64 KB/blob, 64 rg-<seq> chunks max, 50 MB aggregate
keep-copy max, 30s timeout/blob), immediate VM deallocation, Azure-side avd-deadline-export/v1 keep-copy
export with fail-closed redaction and SHA-256 read-back verification (exiting 3 preserve-and-alert on
failure), and ordered idempotent Step 7.2-7.7 cleanup persisting progress state to Storage.

.PARAMETER BatchId
Immutable benchmark batch identifier (for example b20261226-0900).

.PARAMETER GroupId
Benchmark group identifier within the batch.

.PARAMETER RegisteredResourceGroupIds
Immutable ARM resource group IDs (/subscriptions/<guid>/resourceGroups/<name>) registered at launch time.

.PARAMETER GuardStorageAccountName
Name of the standing guard and recorder Storage account in rg-avdbm-guard.

.PARAMETER GuardSubscriptionId
Subscription GUID hosting rg-avdbm-guard.

.PARAMETER TargetSubscriptionId
Optional target subscription GUID that all admitted batch/SUT resource groups must belong to.

.PARAMETER GuardResourceGroupName
Standing guard resource group name, strictly protected from teardown deletion. Defaults to rg-avdbm-guard.

.PARAMETER RecordsContainerName
Blob container name receiving the redacted keep-copy and deadline manifest. Defaults to records-detached.

.PARAMETER LogsContainerName
Blob container name hosting rg-registry chunks, pre-run snapshots, and deadline progress state. Defaults to detached-logs.

.PARAMETER AllowedSutRgPrefix
Optional strict SUT resource group name prefix allowed alongside avd-bm-batch-<batchId> in chained teardown.

.PARAMETER ExcludedResourceGroupIds
Optional list of protected ARM resource group IDs or names excluded from deadline teardown.

.PARAMETER PreRunResourceGroupIds
Optional pre-run Resource Graph RG IDs baseline used to reject pre-existing resource groups.

.PARAMETER SourceExportPath
Optional local directory or file path containing raw diagnostic/result artifacts to redact and export.

.PARAMETER IncludeChainedFederalAvdTeardown
Enable chained FederalAVD teardown cleanup (locks, Recovery Services backup items, ANF, and verified isLab Key Vault purge).

.PARAMETER CloudProfile
Target Azure cloud profile (commercial, usgov, ussec, or usnat). Defaults to commercial.

.PARAMETER DryRun
Simulate VM deallocation and run local redaction verification without deleting resource groups or uploading to Azure.

.PARAMETER MockComputeOperator
Optional scriptblock override used in offline tests to simulate VM deallocation per resource group.

.PARAMETER MockArtifactExporter
Optional scriptblock override used in offline tests to simulate artifact export and SHA-256 read-back verification.

.PARAMETER MockRgDeleter
Optional scriptblock override used in offline tests to simulate resource group deletion after keep-copy verification.

.PARAMETER MockBlobDownloader
Optional scriptblock override used in offline tests to download bounded untrusted blobs (rg-registry, pre-run snapshot, read-back).

.PARAMETER MockBlobUploader
Optional scriptblock override used in offline tests to upload keep-copy blobs to Storage.

.PARAMETER MockOwnershipChecker
Optional scriptblock override used in offline tests to verify positive RG ownership evidence.

.PARAMETER MockAzInventoryReader
Optional scriptblock override used in offline tests to capture ARM inventory for avd-deadline-export/v1.

.PARAMETER MockProgressWriter
Optional scriptblock override used in offline tests to persist Step 7.2-7.7 deadline progress JSON.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$BatchId,

    [Parameter(Mandatory)]
    [string]$GroupId,

    [Parameter(Mandatory)]
    [object]$RegisteredResourceGroupIds,

    [Parameter(Mandatory)]
    [string]$GuardStorageAccountName,

    [Parameter(Mandatory)]
    [string]$GuardSubscriptionId,

    [Parameter()]
    [string]$TargetSubscriptionId = '',

    [Parameter()]
    [string]$GuardResourceGroupName = 'rg-avdbm-guard',

    [Parameter()]
    [string]$RecordsContainerName = 'records-detached',

    [Parameter()]
    [string]$LogsContainerName = 'detached-logs',

    [Parameter()]
    [string]$AllowedSutRgPrefix = '',

    [Parameter()]
    [object]$ExcludedResourceGroupIds = @(),

    [Parameter()]
    [object]$PreRunResourceGroupIds = @(),

    [Parameter()]
    [string]$SourceExportPath = '',

    [Parameter()]
    [bool]$IncludeChainedFederalAvdTeardown = $false,

    [Parameter()]
    [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
    [string]$CloudProfile = 'commercial',

    [Parameter()]
    [switch]$DryRun,

    [Parameter()]
    [scriptblock]$MockComputeOperator,

    [Parameter()]
    [scriptblock]$MockArtifactExporter,

    [Parameter()]
    [scriptblock]$MockRgDeleter,

    [Parameter()]
    [scriptblock]$MockBlobDownloader,

    [Parameter()]
    [scriptblock]$MockBlobUploader,

    [Parameter()]
    [scriptblock]$MockOwnershipChecker,

    [Parameter()]
    [scriptblock]$MockAzInventoryReader,

    [Parameter()]
    [scriptblock]$MockProgressWriter
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Import shared runner module when executing inside a repository checkout; standalone Azure Automation falls back to built-in helpers.
$script:HasRunnerModule = $false
if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $parentDir = Split-Path -Parent $PSScriptRoot
    if (-not [string]::IsNullOrWhiteSpace($parentDir)) {
        $runnerModulePath = Join-Path $parentDir 'AvdBenchmarkRunner.psm1'
        if (Test-Path -LiteralPath $runnerModulePath -PathType Leaf) {
            Import-Module -Name $runnerModulePath -Force
            $script:HasRunnerModule = $true
        }
    }
}

$script:MaxUntrustedBlobBytes = 65536
$script:MaxRegistryChunks = 64
$script:MaxAggregateKeepCopyBytes = 52428800L
$script:BlobDownloadTimeoutSeconds = 30
$script:MaxJsonDepth = 12
$script:ReservedKeys = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@('__proto__', 'constructor', 'prototype', 'psobject', 'psbase', 'psadapted', 'psextended', 'pstypenames'),
    [System.StringComparer]::OrdinalIgnoreCase
)

function Get-DeadlineSha256Hex {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Bytes)
        return ([System.BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Test-DeadlineReparsePoint {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing reparse point path '$Path'."
    }
}

function ConvertFrom-DeadlineJsonElement {
    param(
        [Parameter(Mandatory)][System.Text.Json.JsonElement]$Element,
        [int]$Depth = 1,
        [int]$MaxDepth = 12
    )
    if ($Depth -gt $MaxDepth) {
        throw "JSON nesting depth exceeded maximum ($MaxDepth)."
    }
    switch ($Element.ValueKind) {
        ([System.Text.Json.JsonValueKind]::Object) {
            $dict = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
            $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($prop in $Element.EnumerateObject()) {
                $k = $prop.Name
                if (-not $seen.Add($k)) {
                    throw "Duplicate JSON key detected (case-insensitive): '$k'."
                }
                if ($script:ReservedKeys.Contains($k)) {
                    throw "Disallowed reserved JSON key '$k'."
                }
                foreach ($ch in $k.ToCharArray()) {
                    $code = [int]$ch
                    if ($code -gt 127 -or $code -lt 0x20 -or ($code -ge 0x7F -and $code -le 0x9F)) {
                        throw 'JSON key contains disallowed non-ASCII or control character.'
                    }
                }
                $dict[$k] = ConvertFrom-DeadlineJsonElement -Element $prop.Value -Depth ($Depth + 1) -MaxDepth $MaxDepth
            }
            return $dict
        }
        ([System.Text.Json.JsonValueKind]::Array) {
            $list = [System.Collections.Generic.List[object]]::new()
            foreach ($item in $Element.EnumerateArray()) {
                $list.Add((ConvertFrom-DeadlineJsonElement -Element $item -Depth ($Depth + 1) -MaxDepth $MaxDepth))
            }
            return ,$list.ToArray()
        }
        ([System.Text.Json.JsonValueKind]::String) { return $Element.GetString() }
        ([System.Text.Json.JsonValueKind]::Number) {
            $l = [long]0
            if ($Element.TryGetInt64([ref]$l)) { return $l }
            $d = $Element.GetDouble()
            if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { throw 'Non-finite number rejected.' }
            return $d
        }
        ([System.Text.Json.JsonValueKind]::True) { return $true }
        ([System.Text.Json.JsonValueKind]::False) { return $false }
        ([System.Text.Json.JsonValueKind]::Null) { return $null }
        default { throw "Unsupported JSON value kind: $($Element.ValueKind)" }
    }
}

function Read-DeadlineJsonStrict {
    param(
        [Parameter(Mandatory)][string]$RawText,
        [int]$MaxBytes = 65536,
        [int]$MaxDepth = 12
    )
    if ($script:HasRunnerModule -and (Get-Command -Name 'Read-RunnerJsonSafe' -ErrorAction SilentlyContinue)) {
        return ,(Read-RunnerJsonSafe -RawText $RawText -MaxBytes $MaxBytes -MaxDepth $MaxDepth)
    }
    $bytes = [System.Text.UTF8Encoding]::new($false, $true).GetBytes($RawText)
    if ($bytes.Length -eq 0 -or $bytes.Length -gt $MaxBytes) {
        throw "JSON payload byte length ($($bytes.Length)) out of bounds (1..$MaxBytes)."
    }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        throw 'UTF-8 BOM rejected in strict JSON.'
    }
    $opts = [System.Text.Json.JsonDocumentOptions]::new()
    $opts.AllowTrailingCommas = $false
    $opts.CommentHandling = [System.Text.Json.JsonCommentHandling]::Disallow
    $opts.MaxDepth = $MaxDepth
    $doc = [System.Text.Json.JsonDocument]::Parse($RawText, $opts)
    try {
        return ,(ConvertFrom-DeadlineJsonElement -Element $doc.RootElement -Depth 1 -MaxDepth $MaxDepth)
    } finally {
        $doc.Dispose()
    }
}

function Resolve-DeadlineAzEnvironmentName {
    param([Parameter(Mandatory)][string]$ProfileName)
    switch ($ProfileName.ToLowerInvariant()) {
        'commercial' { return 'AzureCloud' }
        'usgov'      { return 'AzureUSGovernment' }
        'ussec'      { return 'USSEC' }
        'usnat'      { return 'USNat' }
        default      { throw "Unsupported CloudProfile '$ProfileName'." }
    }
}

function Connect-DeadlineManagedIdentityIfNeeded {
    $ctx = Get-AzContext -ErrorAction SilentlyContinue
    $hasAccount = ($null -ne $ctx -and $null -ne $ctx.PSObject.Properties['Account'] -and $null -ne $ctx.Account)
    if (-not $hasAccount) {
        $azEnv = Resolve-DeadlineAzEnvironmentName -ProfileName $CloudProfile
        Connect-AzAccount -Identity -Environment $azEnv -ErrorAction Stop | Out-Null
    }
}

function Read-DeadlineBoundedBlob {
    param(
        [Parameter(Mandatory)][string]$ContainerName,
        [Parameter(Mandatory)][string]$BlobName,
        [int]$MaxBytes = 65536,
        [int]$TimeoutSeconds = 30,
        [switch]$AllowMissing
    )

    if ($null -ne $MockBlobDownloader) {
        $dlRes = & $MockBlobDownloader ([ordered]@{
            ContainerName  = $ContainerName
            BlobName       = $BlobName
            MaxBytes       = $MaxBytes
            TimeoutSeconds = $TimeoutSeconds
        })
        if ($null -eq $dlRes) {
            if ($AllowMissing) { return $null }
            throw "Blob '$ContainerName/$BlobName' not found."
        }
        $rawBytes = if ($dlRes -is [byte[]]) {
            $dlRes
        } elseif ($dlRes -is [System.Collections.IList] -and ($dlRes.Count -eq 0 -or $dlRes[0] -is [byte])) {
            [byte[]]$dlRes
        } elseif ($dlRes -is [string]) {
            [System.Text.UTF8Encoding]::new($false).GetBytes($dlRes)
        } elseif ($dlRes -is [System.Collections.IDictionary] -and ([System.Collections.IDictionary]$dlRes).Contains('Bytes')) {
            [byte[]]$dlRes['Bytes']
        } elseif ($dlRes -is [System.Collections.IDictionary] -and ([System.Collections.IDictionary]$dlRes).Contains('Content')) {
            [System.Text.UTF8Encoding]::new($false).GetBytes([string]$dlRes['Content'])
        } else {
            [System.Text.UTF8Encoding]::new($false).GetBytes(($dlRes | ConvertTo-Json -Depth 12 -Compress))
        }
        if ($rawBytes.Length -gt $MaxBytes) {
            throw "Downloaded blob '$ContainerName/$BlobName' exceeded max size ($($rawBytes.Length) > $MaxBytes bytes)."
        }
        return $rawBytes
    }

    Connect-DeadlineManagedIdentityIfNeeded
    Set-AzContext -SubscriptionId $GuardSubscriptionId -ErrorAction Stop | Out-Null
    $storageCtx = New-AzStorageContext -StorageAccountName $GuardStorageAccountName -UseConnectedAccount -ErrorAction Stop
    $blobItem = Get-AzStorageBlob -Container $ContainerName -Blob $BlobName -Context $storageCtx -ErrorAction SilentlyContinue
    if ($null -eq $blobItem) {
        if ($AllowMissing) { return $null }
        throw "Blob '$ContainerName/$BlobName' does not exist in '$GuardStorageAccountName'."
    }
    if ($blobItem.Length -gt $MaxBytes) {
        throw "Blob '$ContainerName/$BlobName' size ($($blobItem.Length) bytes) exceeds bounded limit ($MaxBytes bytes)."
    }

    $tmpBlobPath = Join-Path ([IO.Path]::GetTempPath()) ("avdbm-blob-" + [guid]::NewGuid().ToString('N'))
    try {
        $cts = [System.Threading.CancellationTokenSource]::new([timespan]::FromSeconds($TimeoutSeconds))
        try {
            $blobBaseProp = $blobItem.PSObject.Properties['BlobBaseClient']
            $icloudProp = $blobItem.PSObject.Properties['ICloudBlob']
            if ($null -ne $blobBaseProp -and $null -ne $blobBaseProp.Value) {
                $task = $blobBaseProp.Value.DownloadToAsync($tmpBlobPath, $cts.Token)
                $null = $task.GetAwaiter().GetResult()
            } elseif ($null -ne $icloudProp -and $null -ne $icloudProp.Value) {
                $task = $icloudProp.Value.DownloadToFileAsync($tmpBlobPath, [System.IO.FileMode]::Create, $cts.Token)
                $null = $task.GetAwaiter().GetResult()
            } else {
                Get-AzStorageBlobContent -Container $ContainerName -Blob $BlobName -Destination $tmpBlobPath -Context $storageCtx -Force -ErrorAction Stop | Out-Null
            }
        } finally {
            $cts.Dispose()
        }
        $bytes = [System.IO.File]::ReadAllBytes($tmpBlobPath)
        if ($bytes.Length -gt $MaxBytes) {
            throw "Downloaded blob '$ContainerName/$BlobName' exceeded bounded limit ($MaxBytes bytes)."
        }
        return $bytes
    } finally {
        if (Test-Path -LiteralPath $tmpBlobPath) {
            Remove-Item -LiteralPath $tmpBlobPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Write-DeadlineStorageBlob {
    param(
        [Parameter(Mandatory)][string]$ContainerName,
        [Parameter(Mandatory)][string]$BlobName,
        [Parameter(Mandatory)][byte[]]$Bytes
    )
    if ($Bytes.Length -gt $script:MaxAggregateKeepCopyBytes) {
        throw "Upload blob '$ContainerName/$BlobName' exceeded max aggregate limit ($($script:MaxAggregateKeepCopyBytes) bytes)."
    }
    if ($null -ne $MockBlobUploader) {
        $null = & $MockBlobUploader ([ordered]@{
            ContainerName = $ContainerName
            BlobName      = $BlobName
            Bytes         = $Bytes
            Content       = [System.Text.Encoding]::UTF8.GetString($Bytes)
            Sha256        = (Get-DeadlineSha256Hex -Bytes $Bytes)
        })
        return
    }
    Connect-DeadlineManagedIdentityIfNeeded
    Set-AzContext -SubscriptionId $GuardSubscriptionId -ErrorAction Stop | Out-Null
    $storageCtx = New-AzStorageContext -StorageAccountName $GuardStorageAccountName -UseConnectedAccount -ErrorAction Stop
    $tmpUp = Join-Path ([IO.Path]::GetTempPath()) ("avdbm-up-" + [guid]::NewGuid().ToString('N'))
    try {
        [System.IO.File]::WriteAllBytes($tmpUp, $Bytes)
        Set-AzStorageBlobContent -Container $ContainerName -File $tmpUp -Blob $BlobName -Context $storageCtx -Force -ErrorAction Stop | Out-Null
    } finally {
        if (Test-Path -LiteralPath $tmpUp) {
            Remove-Item -LiteralPath $tmpUp -Force -ErrorAction SilentlyContinue
        }
    }
}

function Protect-DeadlineText {
    param([AllowEmptyString()][string]$Text)

    if ($script:HasRunnerModule -and (Get-Command -Name 'Protect-RunnerRedactedText' -ErrorAction SilentlyContinue)) {
        return (Protect-RunnerRedactedText -Text $Text)
    }

    if ([string]::IsNullOrEmpty($Text)) {
        return ''
    }

    $scrubbed = $Text
    $scrubbed = [regex]::Replace($scrubbed, '\x1B\[[0-9;?]*[ -/]*[@-~]', '')
    $scrubbed = [regex]::Replace($scrubbed, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]', '')
    $scrubbed = [regex]::Replace($scrubbed, '(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----', '[REDACTED-PEM-KEY]')
    $scrubbed = [regex]::Replace($scrubbed, '(?i)Bearer\s+[A-Za-z0-9\-._~+/]+=*', 'Bearer [REDACTED-TOKEN]')
    $scrubbed = [regex]::Replace($scrubbed, '\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b', '[REDACTED-JWT]')
    $scrubbed = [regex]::Replace($scrubbed, '(?i)(?:sig|se|sv|st|sp|spr|srt|ss|SharedAccessSignature)=[^&\s"''`]+', '[REDACTED-SAS]')
    $scrubbed = [regex]::Replace($scrubbed, '(?i)(?:AccountKey|SharedAccessKey|AccessKey)\s*=\s*[^;\s"''`]+', 'AccountKey=[REDACTED-KEY]')
    $scrubbed = [regex]::Replace($scrubbed, '(?i)[A-Za-z0-9._-]+\.(?:core\.(?:windows\.net|usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)|vault\.(?:azure\.net|usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)|opinsights\.azure\.(?:com|us|microsoft\.scloud|eaglex\.ic\.gov)|wvd\.(?:microsoft\.com|azure\.us|azure\.microsoft\.scloud|azure\.eaglex\.ic\.gov)|azurecr\.(?:io|us)|azurewebsites\.(?:net|us)|database\.(?:windows\.net|usgovcloudapi\.net)|servicebus\.(?:windows\.net|usgovcloudapi\.net)|cloudapp\.(?:azure\.com|usgovcloudapi\.net)|onmicrosoft\.(?:com|us))', '[REDACTED-FQDN]')
    $scrubbed = [regex]::Replace($scrubbed, '(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', '[REDACTED-UPN]')
    $scrubbed = [regex]::Replace($scrubbed, '\bS-1-5-(?:\d+-)+\d+\b', '[REDACTED-SID]')
    $scrubbed = [regex]::Replace($scrubbed, '(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b', '[REDACTED-GUID]')
    $scrubbed = [regex]::Replace($scrubbed, '\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b', '[REDACTED-IPV4]')
    $scrubbed = [regex]::Replace($scrubbed, '(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b', '[REDACTED-IPV6]')
    $scrubbed = [regex]::Replace($scrubbed, '(?i)/subscriptions/[^/\s"''`]+(?:/resourceGroups/[^/\s"''`]+)?', '/subscriptions/[REDACTED-SUB]/resourceGroups/[REDACTED-RG]')
    $scrubbed = [regex]::Replace($scrubbed, '\\\\[A-Za-z0-9._$-]+\\[^\s"''`]+', '[REDACTED-UNC]')
    $scrubbed = [regex]::Replace($scrubbed, '(?i)[A-Za-z]:\\Users\\[^\\\s"''`]+', 'C:\Users\[REDACTED-USER]')
    $scrubbed = [regex]::Replace($scrubbed, '(?:/Users/|/home/)[^/\s"''`]+', '/home/[REDACTED-USER]')

    return $scrubbed
}

function Test-DeadlineRedactedBytes {
    param(
        [byte[]]$Bytes,
        [string]$ContextLabel = 'deadline-redacted'
    )

    if ($script:HasRunnerModule -and (Get-Command -Name 'Test-RunnerRedactedBytes' -ErrorAction SilentlyContinue)) {
        $rbCheck = Test-RunnerRedactedBytes -Bytes $Bytes -ContextLabel $ContextLabel
        if ($rbCheck -is [bool] -and -not $rbCheck) {
            throw "Fail-closed redaction check '$ContextLabel' returned false."
        }
        return
    }

    if ($null -eq $Bytes -or $Bytes.Length -eq 0) {
        return
    }

    $encoding = [System.Text.UTF8Encoding]::new($false, $true)
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) {
        $encoding = [System.Text.UnicodeEncoding]::new($false, $true, $true)
    } elseif ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) {
        $encoding = [System.Text.UnicodeEncoding]::new($true, $true, $true)
    } elseif ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        $encoding = [System.Text.UTF8Encoding]::new($true, $true)
    }

    $decoded = $encoding.GetString($Bytes)
    $patterns = @(
        @{ Name = 'pem-key'; Regex = '(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' }
        @{ Name = 'bearer-token'; Regex = '(?i)Bearer\s+(?!\[REDACTED-TOKEN\])[A-Za-z0-9\-._~+/=]{8,}' }
        @{ Name = 'jwt'; Regex = '\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b' }
        @{ Name = 'sas-token'; Regex = '(?i)(?:sig|SharedAccessSignature)=(?!\[REDACTED-SAS\])[^&\s"''`]+' }
        @{ Name = 'account-key'; Regex = '(?i)(?:AccountKey|SharedAccessKey)\s*=\s*(?!\[REDACTED-KEY\])[^;\s"''`]+' }
        @{ Name = 'azure-endpoint'; Regex = '(?i)\.(?:core\.(?:windows\.net|usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)|vault\.(?:azure\.net|usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)|onmicrosoft\.(?:com|us))\b' }
        @{ Name = 'email-upn'; Regex = '(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b' }
        @{ Name = 'windows-sid'; Regex = '\bS-1-5-(?:\d+-)+\d+\b' }
        @{ Name = 'guid'; Regex = '(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b' }
        @{ Name = 'ipv4'; Regex = '\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b' }
    )
    foreach ($p in $patterns) {
        if ([regex]::IsMatch($decoded, $p.Regex)) {
            throw "Fail-closed redaction check '$ContextLabel' detected surviving '$($p.Name)' pattern."
        }
    }
}

function Copy-DeadlineAllowlistedRedacted {
    param(
        [string]$SourceDir,
        [string]$DestDir
    )

    if ($script:HasRunnerModule -and (Get-Command -Name 'Invoke-RunnerArchiveRedaction' -ErrorAction SilentlyContinue)) {
        return (Invoke-RunnerArchiveRedaction -SourceDirectory $SourceDir -OutputDirectory $DestDir)
    }

    $allowedExts = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ext in @('.json', '.jsonl', '.txt', '.log', '.md', '.csv', '.kql')) {
        [void]$allowedExts.Add($ext)
    }

    $maxArchiveBytes = $script:MaxAggregateKeepCopyBytes
    $maxDepth = 4
    $unpackRoot = Join-Path ([IO.Path]::GetTempPath()) ("avdbm-unpack-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $unpackRoot -Force | Out-Null

    try {
        $queue = [System.Collections.Generic.Queue[object]]::new()
        $queue.Enqueue([pscustomobject]@{ Dir = $SourceDir; Prefix = ''; Depth = 0 })

        $writtenFiles = [System.Collections.Generic.List[string]]::new()
        $totalUnpackedBytes = 0L

        while ($queue.Count -gt 0) {
            $node = $queue.Dequeue()
            Test-DeadlineReparsePoint -Path $node.Dir
            $items = @(Get-ChildItem -LiteralPath $node.Dir -Force)
            foreach ($item in $items) {
                Test-DeadlineReparsePoint -Path $item.FullName
                if ($item.PSIsContainer) {
                    $subPrefix = if ([string]::IsNullOrEmpty($node.Prefix)) { $item.Name } else { "$($node.Prefix)/$($item.Name)" }
                    $queue.Enqueue([pscustomobject]@{ Dir = $item.FullName; Prefix = $subPrefix; Depth = $node.Depth })
                    continue
                }

                $ext = $item.Extension
                $relPath = if ([string]::IsNullOrEmpty($node.Prefix)) { $item.Name } else { "$($node.Prefix)/$($item.Name)" }

                if ($ext -ieq '.zip') {
                    if ($node.Depth -ge $maxDepth) {
                        throw "Archive nesting exceeded max depth ($maxDepth) for '$relPath'."
                    }
                    $extractDir = Join-Path $unpackRoot ([guid]::NewGuid().ToString('N'))
                    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
                    $archive = [System.IO.Compression.ZipFile]::OpenRead($item.FullName)
                    try {
                        foreach ($entry in $archive.Entries) {
                            if ([string]::IsNullOrEmpty($entry.Name)) { continue }
                            $totalUnpackedBytes += $entry.Length
                            if ($totalUnpackedBytes -gt $maxArchiveBytes) {
                                throw "Archive uncompressed size exceeded limit ($maxArchiveBytes bytes)."
                            }
                            $destEntryFull = [System.IO.Path]::GetFullPath((Join-Path $extractDir $entry.FullName))
                            $extractRootFull = [System.IO.Path]::GetFullPath($extractDir).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
                            if (-not $destEntryFull.StartsWith($extractRootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
                                throw "Zip-slip traversal detected in '$relPath': '$($entry.FullName)'."
                            }
                            $parentDir = Split-Path -Parent $destEntryFull
                            if (-not (Test-Path -LiteralPath $parentDir)) {
                                New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
                            }
                            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $destEntryFull, $true)
                        }
                    } finally {
                        $archive.Dispose()
                    }
                    $queue.Enqueue([pscustomobject]@{ Dir = $extractDir; Prefix = $relPath; Depth = ($node.Depth + 1) })
                    continue
                }

                if ($ext -ieq '.gz') {
                    if ($node.Depth -ge $maxDepth) {
                        throw "Archive nesting exceeded max depth ($maxDepth) for '$relPath'."
                    }
                    $innerName = [System.IO.Path]::GetFileNameWithoutExtension($item.Name)
                    $extractDir = Join-Path $unpackRoot ([guid]::NewGuid().ToString('N'))
                    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
                    $innerPath = Join-Path $extractDir $innerName
                    $inStream = [System.IO.File]::OpenRead($item.FullName)
                    try {
                        $gzStream = [System.IO.Compression.GZipStream]::new($inStream, [System.IO.Compression.CompressionMode]::Decompress)
                        try {
                            $outStream = [System.IO.File]::Create($innerPath)
                            try {
                                $buf = [byte[]]::new(8192)
                                while (($read = $gzStream.Read($buf, 0, $buf.Length)) -gt 0) {
                                    $totalUnpackedBytes += $read
                                    if ($totalUnpackedBytes -gt $maxArchiveBytes) {
                                        throw "GZip uncompressed size exceeded limit ($maxArchiveBytes bytes)."
                                    }
                                    $outStream.Write($buf, 0, $read)
                                }
                            } finally {
                                $outStream.Dispose()
                            }
                        } finally {
                            $gzStream.Dispose()
                        }
                    } finally {
                        $inStream.Dispose()
                    }
                    $queue.Enqueue([pscustomobject]@{ Dir = $extractDir; Prefix = $node.Prefix; Depth = ($node.Depth + 1) })
                    continue
                }

                if (-not $allowedExts.Contains($ext)) {
                    continue
                }

                $rawBytes = [System.IO.File]::ReadAllBytes($item.FullName)
                $textEncoding = [System.Text.UTF8Encoding]::new($false, $true)
                if ($rawBytes.Length -ge 2 -and $rawBytes[0] -eq 0xFF -and $rawBytes[1] -eq 0xFE) {
                    $textEncoding = [System.Text.UnicodeEncoding]::new($false, $true, $true)
                } elseif ($rawBytes.Length -ge 2 -and $rawBytes[0] -eq 0xFE -and $rawBytes[1] -eq 0xFF) {
                    $textEncoding = [System.Text.UnicodeEncoding]::new($true, $true, $true)
                } elseif ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF) {
                    $textEncoding = [System.Text.UTF8Encoding]::new($true, $true)
                }
                $rawText = $textEncoding.GetString($rawBytes)
                $redactedText = Protect-DeadlineText -Text $rawText
                $redactedBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($redactedText)
                Test-DeadlineRedactedBytes -Bytes $redactedBytes -ContextLabel $relPath

                $safeRel = $relPath.Replace('\', '/').TrimStart('/')
                $targetPath = Join-Path $DestDir $safeRel
                $targetParent = Split-Path -Parent $targetPath
                if (-not (Test-Path -LiteralPath $targetParent)) {
                    New-Item -ItemType Directory -Path $targetParent -Force | Out-Null
                }
                [System.IO.File]::WriteAllBytes($targetPath, $redactedBytes)
                $writtenFiles.Add($safeRel)
            }
        }

        return [pscustomobject]@{
            RedactedFiles = @($writtenFiles)
        }
    } catch {
        if (Test-Path -LiteralPath $DestDir) {
            Get-ChildItem -LiteralPath $DestDir -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        }
        throw
    } finally {
        if (Test-Path -LiteralPath $unpackRoot) {
            Remove-Item -LiteralPath $unpackRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-ObjectField {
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
        foreach ($k in $InputObject.Keys) {
            if ([string]$k -ieq $Name) {
                return [pscustomobject]@{ Found = $true; Value = $InputObject[$k] }
            }
        }
        return [pscustomobject]@{ Found = $false; Value = $null }
    }
    $prop = $InputObject.PSObject.Properties[$Name]
    if ($null -ne $prop) {
        return [pscustomobject]@{ Found = $true; Value = $prop.Value }
    }
    foreach ($p in $InputObject.PSObject.Properties) {
        if ($p.Name -ieq $Name) {
            return [pscustomobject]@{ Found = $true; Value = $p.Value }
        }
    }
    return [pscustomobject]@{ Found = $false; Value = $null }
}

function Resolve-DeadlineStringArrayParam {
    param(
        [AllowNull()][object[]]$Values = @()
    )
    $resolved = [System.Collections.Generic.List[string]]::new()
    foreach ($val in @($Values)) {
        if ($null -eq $val) { continue }
        $s = ([string]$val).Trim()
        if ([string]::IsNullOrWhiteSpace($s)) { continue }
        if ($s.StartsWith('[') -and $s.EndsWith(']')) {
            $parsed = Read-DeadlineJsonStrict -RawText $s -MaxBytes $script:MaxUntrustedBlobBytes -MaxDepth 4
            if ($parsed -is [System.Collections.IList]) {
                foreach ($item in $parsed) {
                    $itemStr = ([string]$item).Trim()
                    if (-not [string]::IsNullOrWhiteSpace($itemStr)) {
                        $resolved.Add($itemStr)
                    }
                }
            }
        } elseif ($s.Contains(',')) {
            foreach ($part in ($s -split ',')) {
                $partStr = $part.Trim()
                if (-not [string]::IsNullOrWhiteSpace($partStr)) {
                    $resolved.Add($partStr)
                }
            }
        } else {
            $resolved.Add($s)
        }
    }
    return ,$resolved.ToArray()
}

function Save-DeadlineProgress {
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$ProgressState
    )
    $ProgressState['updatedAtUtc'] = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $json = ($ProgressState | ConvertTo-Json -Depth 8)
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($json + "`n")
    if ($null -ne $MockProgressWriter) {
        $null = & $MockProgressWriter $ProgressState
        return
    }
    if (-not $DryRun -and $null -eq $MockRgDeleter) {
        Write-DeadlineStorageBlob -ContainerName $LogsContainerName -BlobName "$BatchId/$GroupId/deadline-progress.json" -Bytes $bytes
    }
}

# Step 1: Validate parameters & load bounded rg-registry / pre-run snapshot + enforce anti-weaponization RG admission.
if ($BatchId -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$') {
    throw "Invalid BatchId '$BatchId'."
}
if ($GroupId -notmatch '^[a-z0-9][a-z0-9._-]{1,47}$') {
    throw "Invalid GroupId '$GroupId'."
}
if ($GuardSubscriptionId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
    throw "Invalid GuardSubscriptionId '$GuardSubscriptionId'."
}
if (-not [string]::IsNullOrWhiteSpace($TargetSubscriptionId) -and $TargetSubscriptionId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
    throw "Invalid TargetSubscriptionId '$TargetSubscriptionId'."
}
if ($GuardStorageAccountName -notmatch '^[a-z0-9]{3,24}$') {
    throw "Invalid GuardStorageAccountName '$GuardStorageAccountName'."
}
if ($LogsContainerName -notmatch '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$') {
    throw "Invalid LogsContainerName '$LogsContainerName'."
}
if ($RecordsContainerName -notmatch '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$') {
    throw "Invalid RecordsContainerName '$RecordsContainerName'."
}
if (-not [string]::IsNullOrWhiteSpace($AllowedSutRgPrefix)) {
    if ($AllowedSutRgPrefix -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$' -or
        $AllowedSutRgPrefix -ieq $GuardResourceGroupName -or
        $AllowedSutRgPrefix -ieq 'rg-avdbm-guard' -or
        $AllowedSutRgPrefix -imatch '^avdlz-') {
        throw "Invalid AllowedSutRgPrefix '$AllowedSutRgPrefix'."
    }
}

# Read bounded rg-registry/rg-<seq>.json chunks (max 64 chunks, max 64 KB each, 30s timeout/blob).
$registryEntries = [System.Collections.Generic.Dictionary[string, bool]]::new([System.StringComparer]::OrdinalIgnoreCase)
$allCandidateRgIds = [System.Collections.Generic.List[string]]::new()
foreach ($rgId in (Resolve-DeadlineStringArrayParam -Values $RegisteredResourceGroupIds)) {
    $allCandidateRgIds.Add($rgId)
}

$isLiveAzureMode = (-not $DryRun -and $null -eq $MockComputeOperator -and $null -eq $MockArtifactExporter -and $null -eq $MockRgDeleter)
$shouldQueryRegistry = ($null -ne $MockBlobDownloader) -or $isLiveAzureMode
if ($isLiveAzureMode) {
    Connect-DeadlineManagedIdentityIfNeeded
}
if ($shouldQueryRegistry) {
    for ($seq = 0; $seq -le $script:MaxRegistryChunks; $seq++) {
        $chunkBlob = "$BatchId/$GroupId/rg-registry/rg-$seq.json"
        $chunkBytes = Read-DeadlineBoundedBlob -ContainerName $LogsContainerName -BlobName $chunkBlob -MaxBytes $script:MaxUntrustedBlobBytes -TimeoutSeconds $script:BlobDownloadTimeoutSeconds -AllowMissing
        if ($null -eq $chunkBytes) {
            break
        }
        if ($seq -ge $script:MaxRegistryChunks) {
            throw "rg-registry chunk count exceeded maximum ($($script:MaxRegistryChunks))."
        }
        $chunkText = [System.Text.UTF8Encoding]::new($false, $true).GetString($chunkBytes)
        $chunkDoc = Read-DeadlineJsonStrict -RawText $chunkText -MaxBytes $script:MaxUntrustedBlobBytes -MaxDepth $script:MaxJsonDepth
        $schemaField = Get-ObjectField -InputObject $chunkDoc -Name 'schema'
        if (-not $schemaField.Found -or [string]$schemaField.Value -cne 'avd-rg-registry/v1') {
            throw "Invalid rg-registry chunk schema in '$chunkBlob'."
        }
        $isCandidate = $true
        $candField = Get-ObjectField -InputObject $chunkDoc -Name 'candidate'
        if ($candField.Found) {
            $isCandidate = [bool]$candField.Value
        }
        $rgsField = Get-ObjectField -InputObject $chunkDoc -Name 'resourceGroupIds'
        if ($rgsField.Found) {
            foreach ($chunkRg in @($rgsField.Value)) {
                $chunkRgStr = [string]$chunkRg
                if ([string]::IsNullOrWhiteSpace($chunkRgStr)) { continue }
                $allCandidateRgIds.Add($chunkRgStr)
                if (-not $registryEntries.ContainsKey($chunkRgStr)) {
                    $registryEntries[$chunkRgStr] = (-not $isCandidate)
                } elseif (-not $isCandidate) {
                    $registryEntries[$chunkRgStr] = $true
                }
            }
        }
    }
}

if ($allCandidateRgIds.Count -eq 0) {
    throw 'RegisteredResourceGroupIds must contain at least one immutable ARM resource group ID.'
}

# Load pre-run Resource Graph RG snapshot baseline.
$hasPreRunSnapshot = $PSBoundParameters.ContainsKey('PreRunResourceGroupIds')
$preRunIdSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$preRunNameSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($pr in (Resolve-DeadlineStringArrayParam -Values $PreRunResourceGroupIds)) {
    [void]$preRunIdSet.Add($pr)
    if ($pr -match '/resourceGroups/([^/]+)$') {
        [void]$preRunNameSet.Add($Matches[1])
    } else {
        [void]$preRunNameSet.Add($pr)
    }
}

if (($preRunIdSet.Count -eq 0 -or -not $hasPreRunSnapshot) -and $shouldQueryRegistry) {
    $snapBytes = Read-DeadlineBoundedBlob -ContainerName $LogsContainerName -BlobName "$BatchId/$GroupId/pre-run-rg-snapshot.json" -MaxBytes $script:MaxUntrustedBlobBytes -TimeoutSeconds $script:BlobDownloadTimeoutSeconds -AllowMissing
    if ($null -ne $snapBytes) {
        $snapText = [System.Text.UTF8Encoding]::new($false, $true).GetString($snapBytes)
        $snapDoc = Read-DeadlineJsonStrict -RawText $snapText -MaxBytes $script:MaxUntrustedBlobBytes -MaxDepth $script:MaxJsonDepth
        $snapRgsField = Get-ObjectField -InputObject $snapDoc -Name 'resourceGroupIds'
        if (-not $snapRgsField.Found) {
            $snapRgsField = Get-ObjectField -InputObject $snapDoc -Name 'preRunResourceGroupIds'
        }
        if ($snapRgsField.Found) {
            foreach ($pr in @($snapRgsField.Value)) {
                $prStr = [string]$pr
                if ([string]::IsNullOrWhiteSpace($prStr)) { continue }
                [void]$preRunIdSet.Add($prStr)
                if ($prStr -match '/resourceGroups/([^/]+)$') {
                    [void]$preRunNameSet.Add($Matches[1])
                }
            }
            $hasPreRunSnapshot = $true
        }
    }
}

$excludedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($ex in (Resolve-DeadlineStringArrayParam -Values $ExcludedResourceGroupIds)) {
    [void]$excludedSet.Add($ex)
}

$strictAdmission = (-not [string]::IsNullOrWhiteSpace($TargetSubscriptionId)) -or
    [bool]$IncludeChainedFederalAvdTeardown -or
    (-not [string]::IsNullOrWhiteSpace($AllowedSutRgPrefix)) -or
    $PSBoundParameters.ContainsKey('PreRunResourceGroupIds') -or
    ($null -ne $MockOwnershipChecker) -or
    ($null -ne $MockBlobDownloader) -or
    $isLiveAzureMode

if ($isLiveAzureMode -and -not $hasPreRunSnapshot) {
    throw 'Pre-run Resource Graph RG snapshot baseline is required in live deadline mode (fail-closed).'
}

$rgIdPattern = '^/subscriptions/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/resourceGroups/([A-Za-z0-9._()-]{1,90})$'
$parsedRgs = [System.Collections.Generic.List[object]]::new()
$alreadyAbsentRgs = [System.Collections.Generic.List[string]]::new()
$seenRgIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

foreach ($rgId in $allCandidateRgIds) {
    if ([string]::IsNullOrWhiteSpace($rgId) -or $rgId -notmatch $rgIdPattern) {
        throw "Invalid immutable ARM resource group ID '$rgId'. Tag-only discovery is prohibited."
    }
    $subId = $Matches[1]
    $rgName = $Matches[2]

    if (-not [string]::IsNullOrWhiteSpace($TargetSubscriptionId) -and $subId -ine $TargetSubscriptionId) {
        throw "Refusing RG '$rgId': subscription '$subId' mismatches TargetSubscriptionId '$TargetSubscriptionId'."
    }
    if ($rgName -ieq $GuardResourceGroupName -or $rgName -ieq 'rg-avdbm-guard' -or $rgName -imatch '^avdlz-') {
        throw "Refusing protected resource group '$rgName' for deadline teardown."
    }
    if ($excludedSet.Contains($rgId) -or $excludedSet.Contains($rgName)) {
        throw "Refusing excluded resource group '$rgId' for deadline teardown."
    }

    $matchesBatchRg = ($rgName -ceq "avd-bm-batch-$BatchId")
    $matchesSutPrefix = (-not [string]::IsNullOrWhiteSpace($AllowedSutRgPrefix) -and $rgName.StartsWith($AllowedSutRgPrefix, [System.StringComparison]::OrdinalIgnoreCase))
    if ($strictAdmission) {
        if (-not ($matchesBatchRg -or $matchesSutPrefix)) {
            throw "Refusing RG '$rgId': name '$rgName' neither equals 'avd-bm-batch-$BatchId' nor matches AllowedSutRgPrefix."
        }
    } else {
        if (-not ($rgName.StartsWith('avd-bm-batch-', [System.StringComparison]::OrdinalIgnoreCase) -or $matchesSutPrefix)) {
            throw "Refusing RG '$rgId': name '$rgName' is outside allowed batch/SUT prefixes."
        }
    }

    if ($hasPreRunSnapshot -and ($preRunIdSet.Contains($rgId) -or $preRunNameSet.Contains($rgName))) {
        throw "Refusing pre-existing resource group '$rgId' present in pre-run Resource Graph snapshot (anti-weaponization fail-closed)."
    }

    # Positive ownership verification (candidate-only rg-registry entries alone are never sufficient).
    if ($null -ne $MockOwnershipChecker) {
        $ownRes = & $MockOwnershipChecker ([ordered]@{
            ResourceGroupId   = $rgId
            SubscriptionId    = $subId
            ResourceGroupName = $rgName
            BatchId           = $BatchId
            GroupId           = $GroupId
            HasVerifiedChunk  = ($registryEntries.ContainsKey($rgId) -and $registryEntries[$rgId])
        })
        $isOwned = if ($ownRes -is [bool]) {
            $ownRes
        } else {
            $ownedField = Get-ObjectField -InputObject $ownRes -Name 'owned'
            ($ownedField.Found -and [bool]$ownedField.Value)
        }
        if (-not $isOwned) {
            throw "Refusing RG '$rgId': failed positive ownership evidence verification."
        }
    } elseif ($isLiveAzureMode) {
        Set-AzContext -SubscriptionId $subId -ErrorAction Stop | Out-Null
        $rgObj = $null
        try {
            $rgObj = Get-AzResourceGroup -Name $rgName -ErrorAction Stop
        } catch {
            $statusCode = $null
            $respProp = $_.Exception.PSObject.Properties['Response']
            if ($null -ne $respProp -and $null -ne $respProp.Value) {
                $scProp = $respProp.Value.PSObject.Properties['StatusCode']
                if ($null -ne $scProp -and $null -ne $scProp.Value) {
                    $statusCode = [int]$scProp.Value
                }
            }
            if ($statusCode -eq 404 -or $_.Exception.Message -imatch 'ResourceGroupNotFound|Provided resource group does not exist') {
                if ($seenRgIds.Add($rgId)) {
                    $alreadyAbsentRgs.Add($rgId)
                }
                continue
            }
            throw
        }
        if ($null -eq $rgObj) {
            if ($seenRgIds.Add($rgId)) {
                $alreadyAbsentRgs.Add($rgId)
            }
            continue
        }
        $tags = $rgObj.Tags
        $hasOwnershipTag = ($null -ne $tags -and (
            ($tags.ContainsKey('avdops-batch-id') -and $tags['avdops-batch-id'] -ceq $BatchId) -or
            ($tags.ContainsKey('avdops-lab-run') -and -not [string]::IsNullOrWhiteSpace([string]$tags['avdops-lab-run'])) -or
            ($tags.ContainsKey('avdbm-batch-id') -and $tags['avdbm-batch-id'] -ceq $BatchId)
        ))
        $hasVerifiedRegistry = ($registryEntries.ContainsKey($rgId) -and $registryEntries[$rgId])
        if (-not ($hasOwnershipTag -or $hasVerifiedRegistry)) {
            throw "Refusing RG '$rgId': missing positive ownership evidence (tag or verified non-candidate rg-registry entry)."
        }
    } elseif ($strictAdmission -and $null -ne $MockBlobDownloader -and $registryEntries.ContainsKey($rgId) -and -not $registryEntries[$rgId]) {
        throw "Refusing RG '$rgId': candidate-only rg-registry entry lacks positive ownership evidence."
    }

    if ($seenRgIds.Add($rgId)) {
        $parsedRgs.Add([pscustomobject]@{
            ResourceGroupId   = $rgId
            SubscriptionId    = $subId
            ResourceGroupName = $rgName
        })
    }
}

# Step 2: Immediately deallocate compute VMs across all admitted RGs to stop hourly burn.
$deallocationActions = [System.Collections.Generic.List[object]]::new()
foreach ($rg in $parsedRgs) {
    if ($MockComputeOperator) {
        $opRes = & $MockComputeOperator $rg
        $deallocationActions.Add([pscustomobject]@{
            resourceGroupId = $rg.ResourceGroupId
            mode            = 'mock'
            result          = $opRes
        })
    } elseif ($DryRun) {
        $deallocationActions.Add([pscustomobject]@{
            resourceGroupId = $rg.ResourceGroupId
            mode            = 'dry-run'
            deallocated     = $true
        })
    } else {
        Set-AzContext -SubscriptionId $rg.SubscriptionId -ErrorAction Stop | Out-Null
        $vms = @(Get-AzVM -ResourceGroupName $rg.ResourceGroupName -ErrorAction SilentlyContinue)
        foreach ($vm in $vms) {
            Stop-AzVM -ResourceGroupName $rg.ResourceGroupName -Name $vm.Name -Force -ErrorAction Stop | Out-Null
        }
        $deallocationActions.Add([pscustomobject]@{
            resourceGroupId = $rg.ResourceGroupId
            mode            = 'azure'
            vmCount         = $vms.Count
        })
    }
}

# Step 3: Export (including Azure-side avd-deadline-export/v1 pre-Step-C tombstone & ARM inventory snapshot),
# run allowlisted fail-closed redaction, enforce 50 MB aggregate keep-copy limit, upload & SHA-256 read-back verify.
$workRoot = Join-Path ([IO.Path]::GetTempPath()) ("avdbm-deadline-" + [guid]::NewGuid().ToString('N'))
$rawStageDir = Join-Path $workRoot 'raw'
$redactedStageDir = Join-Path $workRoot 'redacted'
$keepCopyPath = Join-Path $workRoot 'deadline-keep-copy.json'
$readBackPath = Join-Path $workRoot 'deadline-keep-copy.readback.json'
New-Item -ItemType Directory -Path $rawStageDir, $redactedStageDir -Force | Out-Null

$keepCopyVerified = $false
$redactedArtifactSha256 = $null
$exportFailureReason = $null
$deletedRgs = [System.Collections.Generic.List[string]]::new()
$preservedRgs = [System.Collections.Generic.List[string]]::new()

try {
    $mockExportResult = $null
    if ($MockArtifactExporter) {
        $mockExportResult = & $MockArtifactExporter ([pscustomobject]@{
            BatchId                    = $BatchId
            GroupId                    = $GroupId
            RegisteredResourceGroupIds = @($parsedRgs | ForEach-Object { $_.ResourceGroupId })
            RawStagingDirectory        = $rawStageDir
            SourceExportPath           = $SourceExportPath
        })
        if ($mockExportResult -is [bool] -and -not $mockExportResult) {
            throw 'MockArtifactExporter returned false.'
        }
        if ($mockExportResult -is [System.Collections.IDictionary] -or $mockExportResult -is [psobject]) {
            $successField = Get-ObjectField -InputObject $mockExportResult -Name 'Success'
            if ($successField.Found -and -not [bool]$successField.Value) {
                throw 'MockArtifactExporter reported Success=false.'
            }
            $failField = Get-ObjectField -InputObject $mockExportResult -Name 'ExportFailed'
            if ($failField.Found -and [bool]$failField.Value) {
                throw 'MockArtifactExporter reported ExportFailed=true.'
            }
            $artifactField = Get-ObjectField -InputObject $mockExportResult -Name 'ArtifactPath'
            if ($artifactField.Found -and -not [string]::IsNullOrWhiteSpace([string]$artifactField.Value)) {
                $ap = [string]$artifactField.Value
                if (-not (Test-Path -LiteralPath $ap)) {
                    throw "MockArtifactExporter ArtifactPath '$ap' does not exist."
                }
                Copy-Item -LiteralPath $ap -Destination $rawStageDir -Recurse -Force
            }
            $contentField = Get-ObjectField -InputObject $mockExportResult -Name 'Content'
            if ($contentField.Found -and $null -ne $contentField.Value) {
                $rawContentPath = Join-Path $rawStageDir 'exported-artifact.txt'
                [System.IO.File]::WriteAllText($rawContentPath, [string]$contentField.Value, [System.Text.UTF8Encoding]::new($false))
            }
        }
        if (@(Get-ChildItem -LiteralPath $rawStageDir -Recurse -File).Count -eq 0) {
            $defaultExport = [ordered]@{
                schema       = 'avd-deadline-export/v1'
                batchId      = $BatchId
                groupId      = $GroupId
                cloudProfile = $CloudProfile
                tombstone    = 'pre-step-c-mock'
                exportedAt   = [DateTimeOffset]::UtcNow.ToString('o')
            } | ConvertTo-Json -Depth 5
            [System.IO.File]::WriteAllText((Join-Path $rawStageDir 'deadline-export.json'), $defaultExport, [System.Text.UTF8Encoding]::new($false))
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($SourceExportPath)) {
        if (-not (Test-Path -LiteralPath $SourceExportPath)) {
            throw "SourceExportPath '$SourceExportPath' does not exist."
        }
        Test-DeadlineReparsePoint -Path $SourceExportPath
        $srcItem = Get-Item -LiteralPath $SourceExportPath -Force
        if ($srcItem.PSIsContainer) {
            Copy-Item -Path (Join-Path $SourceExportPath '*') -Destination $rawStageDir -Recurse -Force
        } else {
            Copy-Item -LiteralPath $SourceExportPath -Destination (Join-Path $rawStageDir $srcItem.Name) -Force
        }
    } elseif ($DryRun) {
        $dryExport = [ordered]@{
            schema       = 'avd-deadline-export/v1'
            batchId      = $BatchId
            groupId      = $GroupId
            cloudProfile = $CloudProfile
            tombstone    = 'pre-step-c-dry-run'
            dryRun       = $true
        } | ConvertTo-Json -Depth 5
        [System.IO.File]::WriteAllText((Join-Path $rawStageDir 'deadline-dryrun.json'), $dryExport, [System.Text.UTF8Encoding]::new($false))
    } else {
        # Azure-side keep-copy export path: pre-Step-C tombstone & ARM inventory snapshot.
        $armInventory = [System.Collections.Generic.List[object]]::new()
        foreach ($rg in $parsedRgs) {
            if ($null -ne $MockAzInventoryReader) {
                $invItem = & $MockAzInventoryReader $rg
                $armInventory.Add($invItem)
            } else {
                Set-AzContext -SubscriptionId $rg.SubscriptionId -ErrorAction Stop | Out-Null
                $rgResources = @(Get-AzResource -ResourceGroupName $rg.ResourceGroupName -ErrorAction Stop | ForEach-Object {
                    [ordered]@{
                        id       = [string]$_.ResourceId
                        name     = [string]$_.Name
                        type     = [string]$_.ResourceType
                        location = [string]$_.Location
                    }
                })
                $armInventory.Add([ordered]@{
                    resourceGroupId = $rg.ResourceGroupId
                    resources       = @($rgResources)
                })
            }
        }
        $azureExport = [ordered]@{
            schema              = 'avd-deadline-export/v1'
            batchId             = $BatchId
            groupId             = $GroupId
            cloudProfile        = $CloudProfile
            tombstone           = 'pre-step-c-deadline'
            deallocationActions = @($deallocationActions.ToArray())
            armInventory        = @($armInventory.ToArray())
            exportedAtUtc       = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        } | ConvertTo-Json -Depth 10
        [System.IO.File]::WriteAllText((Join-Path $rawStageDir 'deadline-export.json'), $azureExport, [System.Text.UTF8Encoding]::new($false))
    }

    $null = Copy-DeadlineAllowlistedRedacted -SourceDir $rawStageDir -DestDir $redactedStageDir

    $redactedFileEntries = [System.Collections.Generic.List[object]]::new()
    $redactedRootFull = [System.IO.Path]::GetFullPath($redactedStageDir).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    $allRedactedFiles = @(Get-ChildItem -LiteralPath $redactedStageDir -Recurse -File | Sort-Object FullName)
    $aggregateBytes = 0L
    foreach ($rf in $allRedactedFiles) {
        $full = [System.IO.Path]::GetFullPath($rf.FullName)
        $rel = $full.Substring($redactedRootFull.Length).Replace('\', '/')
        $fileBytes = [System.IO.File]::ReadAllBytes($rf.FullName)
        $aggregateBytes += $fileBytes.Length
        if ($aggregateBytes -gt $script:MaxAggregateKeepCopyBytes) {
            throw "Aggregate keep-copy size exceeded limit ($($script:MaxAggregateKeepCopyBytes) bytes)."
        }
        Test-DeadlineRedactedBytes -Bytes $fileBytes -ContextLabel $rel
        $redactedFileEntries.Add([ordered]@{
            path    = $rel
            sha256  = (Get-DeadlineSha256Hex -Bytes $fileBytes)
            content = [System.Text.Encoding]::UTF8.GetString($fileBytes)
        })
    }

    $keepCopyEnvelope = [ordered]@{
        schema       = 'avd-deadline-keep-copy/v1'
        batchId      = $BatchId
        groupId      = $GroupId
        cloudProfile = $CloudProfile
        files        = @($redactedFileEntries)
    } | ConvertTo-Json -Depth 10
    $keepCopyBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($keepCopyEnvelope)
    if ($keepCopyBytes.Length -gt $script:MaxAggregateKeepCopyBytes) {
        throw "Serialized keep-copy envelope exceeded limit ($($script:MaxAggregateKeepCopyBytes) bytes)."
    }
    Test-DeadlineRedactedBytes -Bytes $keepCopyBytes -ContextLabel 'deadline-keep-copy.json'
    [System.IO.File]::WriteAllBytes($keepCopyPath, $keepCopyBytes)
    $redactedArtifactSha256 = Get-DeadlineSha256Hex -Bytes $keepCopyBytes

    if ($MockArtifactExporter) {
        if ($null -ne $mockExportResult -and ($mockExportResult -is [System.Collections.IDictionary] -or $mockExportResult -is [psobject])) {
            $rbFailField = Get-ObjectField -InputObject $mockExportResult -Name 'ReadBackFailed'
            if ($rbFailField.Found -and [bool]$rbFailField.Value) {
                throw 'MockArtifactExporter reported ReadBackFailed=true.'
            }
            $rbShaField = Get-ObjectField -InputObject $mockExportResult -Name 'ReadBackSha256'
            if ($rbShaField.Found -and -not [string]::IsNullOrWhiteSpace([string]$rbShaField.Value)) {
                if ([string]$rbShaField.Value -ne $redactedArtifactSha256) {
                    throw "Keep-copy SHA-256 read-back mismatch: expected '$redactedArtifactSha256', got '$($rbShaField.Value)'."
                }
            }
        }
        $localReadBackBytes = [System.IO.File]::ReadAllBytes($keepCopyPath)
        Test-DeadlineRedactedBytes -Bytes $localReadBackBytes -ContextLabel 'deadline-keep-copy.readback'
        $readBackSha = Get-DeadlineSha256Hex -Bytes $localReadBackBytes
        if ($readBackSha -ne $redactedArtifactSha256) {
            throw "Keep-copy local read-back SHA-256 mismatch: expected '$redactedArtifactSha256', got '$readBackSha'."
        }
        $keepCopyVerified = $true
    } elseif ($DryRun) {
        $localReadBackBytes = [System.IO.File]::ReadAllBytes($keepCopyPath)
        $readBackSha = Get-DeadlineSha256Hex -Bytes $localReadBackBytes
        if ($readBackSha -ne $redactedArtifactSha256) {
            throw 'Dry-run keep-copy SHA-256 read-back mismatch.'
        }
        $keepCopyVerified = $true
    } else {
        $keepCopyBlobName = "$BatchId/$GroupId/deadline-keep-copy.json"
        Write-DeadlineStorageBlob -ContainerName $RecordsContainerName -BlobName $keepCopyBlobName -Bytes $keepCopyBytes
        if ($null -ne $MockBlobDownloader) {
            $downloadedBytes = Read-DeadlineBoundedBlob -ContainerName $RecordsContainerName -BlobName $keepCopyBlobName -MaxBytes ([int][Math]::Min([int]::MaxValue, $script:MaxAggregateKeepCopyBytes)) -TimeoutSeconds $script:BlobDownloadTimeoutSeconds
        } else {
            Set-AzContext -SubscriptionId $GuardSubscriptionId -ErrorAction Stop | Out-Null
            $storageCtx = New-AzStorageContext -StorageAccountName $GuardStorageAccountName -UseConnectedAccount -ErrorAction Stop
            Get-AzStorageBlobContent -Container $RecordsContainerName -Blob $keepCopyBlobName -Destination $readBackPath -Context $storageCtx -Force -ErrorAction Stop | Out-Null
            $downloadedBytes = [System.IO.File]::ReadAllBytes($readBackPath)
        }
        $readBackSha = Get-DeadlineSha256Hex -Bytes $downloadedBytes
        if ($readBackSha -ne $redactedArtifactSha256) {
            throw "Azure Storage read-back SHA-256 mismatch: expected '$redactedArtifactSha256', got '$readBackSha'."
        }
        $keepCopyVerified = $true
    }
} catch {
    $keepCopyVerified = $false
    $exportFailureReason = $_.Exception.Message
}

# Step 4: Preserve-and-alert if export or SHA-256 read-back failed (NEVER delete last copy).
if (-not $keepCopyVerified) {
    foreach ($rg in $parsedRgs) {
        $preservedRgs.Add($rg.ResourceGroupId)
    }
    $alertRecord = [ordered]@{
        schema                  = 'avd-deadline-reaper-result/v1'
        batchId                 = $BatchId
        groupId                 = $GroupId
        outcome                 = 'preserve-and-alert'
        computeDeallocated      = $true
        keepCopyVerified        = $false
        redactedArtifactSha256  = $null
        preservedResourceGroups     = @($preservedRgs)
        deletedResourceGroups       = @()
        alreadyAbsentResourceGroups = @($alreadyAbsentRgs)
        standingDiskBurnAlert       = $true
        operatorActionRequired  = $true
        reason                  = $exportFailureReason
        timestampUtc            = [DateTimeOffset]::UtcNow.ToString('o')
    }
    Write-Output ($alertRecord | ConvertTo-Json -Depth 6)
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    exit 3
}

# Step 5: Ordered idempotent Step 7.2-7.7 cleanup ONLY after keepCopyVerified == true, persisting progress to Storage.
$progressState = [ordered]@{
    schema                  = 'avd-deadline-progress/v1'
    batchId                 = $BatchId
    groupId                 = $GroupId
    keepCopyVerified        = $true
    redactedArtifactSha256  = $redactedArtifactSha256
    completedSteps          = [System.Collections.Generic.List[string]]::new()
    deletedResourceGroups   = @()
    purgedKeyVaults         = @()
    skippedPurgeProtectedKv = @()
    updatedAtUtc            = ''
}

try {
    if ($DryRun) {
        foreach ($rg in $parsedRgs) {
            $preservedRgs.Add($rg.ResourceGroupId)
        }
    } elseif ($MockRgDeleter) {
        foreach ($stepId in @('step7_2_locks', 'step7_3_backup_and_anf', 'step7_4_avd_and_la')) {
            $progressState['completedSteps'].Add($stepId)
            Save-DeadlineProgress -ProgressState $progressState
        }
        foreach ($rg in $parsedRgs) {
            $null = & $MockRgDeleter ([pscustomobject]@{
                ResourceGroupId                  = $rg.ResourceGroupId
                SubscriptionId                   = $rg.SubscriptionId
                ResourceGroupName                = $rg.ResourceGroupName
                IncludeChainedFederalAvdTeardown = [bool]$IncludeChainedFederalAvdTeardown
            })
            $deletedRgs.Add($rg.ResourceGroupId)
        }
        $progressState['deletedResourceGroups'] = @($deletedRgs)
        $progressState['completedSteps'].Add('step7_5_delete_rgs')
        Save-DeadlineProgress -ProgressState $progressState

        foreach ($stepId in @('step7_6_purge_kv', 'step7_7_policies_and_rbac')) {
            $progressState['completedSteps'].Add($stepId)
            Save-DeadlineProgress -ProgressState $progressState
        }
    } else {
        # Step 7.2: Remove resource locks idempotently.
        foreach ($rg in $parsedRgs) {
            Set-AzContext -SubscriptionId $rg.SubscriptionId -ErrorAction Stop | Out-Null
            if ($IncludeChainedFederalAvdTeardown) {
                $locks = @(Get-AzResourceLock -ResourceGroupName $rg.ResourceGroupName -ErrorAction SilentlyContinue)
                foreach ($lk in $locks) {
                    Remove-AzResourceLock -LockId $lk.LockId -Force -ErrorAction SilentlyContinue | Out-Null
                }
            }
        }
        $progressState['completedSteps'].Add('step7_2_locks')
        Save-DeadlineProgress -ProgressState $progressState

        # Step 7.3: Chained Recovery Services / DataProtection backup items & ANF cleanup (idempotent).
        if ($IncludeChainedFederalAvdTeardown) {
            foreach ($rg in $parsedRgs) {
                Set-AzContext -SubscriptionId $rg.SubscriptionId -ErrorAction Stop | Out-Null
                $rsvList = @(Get-AzResource -ResourceGroupName $rg.ResourceGroupName -ResourceType 'Microsoft.RecoveryServices/vaults' -ErrorAction SilentlyContinue)
                foreach ($rsv in $rsvList) {
                    $null = Invoke-AzRestMethod -Method DELETE -Path "$($rsv.ResourceId)?api-version=2023-06-01" -ErrorAction SilentlyContinue
                }
                $dpList = @(Get-AzResource -ResourceGroupName $rg.ResourceGroupName -ResourceType 'Microsoft.DataProtection/backupVaults' -ErrorAction SilentlyContinue)
                foreach ($dp in $dpList) {
                    $null = Invoke-AzRestMethod -Method DELETE -Path "$($dp.ResourceId)?api-version=2023-05-01" -ErrorAction SilentlyContinue
                }
                $anfList = @(Get-AzResource -ResourceGroupName $rg.ResourceGroupName -ResourceType 'Microsoft.NetApp/netAppAccounts' -ErrorAction SilentlyContinue)
                foreach ($anf in $anfList) {
                    $null = Invoke-AzRestMethod -Method DELETE -Path "$($anf.ResourceId)?api-version=2023-07-01" -ErrorAction SilentlyContinue
                }
            }
        }
        $progressState['completedSteps'].Add('step7_3_backup_and_anf')
        Save-DeadlineProgress -ProgressState $progressState

        # Step 7.4: Chained AVD host pools / app groups / scaling plans / Log Analytics cleanup (idempotent).
        if ($IncludeChainedFederalAvdTeardown) {
            foreach ($rg in $parsedRgs) {
                Set-AzContext -SubscriptionId $rg.SubscriptionId -ErrorAction Stop | Out-Null
                foreach ($rType in @(
                    @{ Type = 'Microsoft.DesktopVirtualization/scalingPlans'; Api = '2024-04-03' },
                    @{ Type = 'Microsoft.DesktopVirtualization/applicationGroups'; Api = '2024-04-03' },
                    @{ Type = 'Microsoft.DesktopVirtualization/hostPools'; Api = '2024-04-03' },
                    @{ Type = 'Microsoft.OperationalInsights/workspaces'; Api = '2023-09-01' }
                )) {
                    $resList = @(Get-AzResource -ResourceGroupName $rg.ResourceGroupName -ResourceType $rType.Type -ErrorAction SilentlyContinue)
                    foreach ($resItem in $resList) {
                        $null = Invoke-AzRestMethod -Method DELETE -Path "$($resItem.ResourceId)?api-version=$($rType.Api)" -ErrorAction SilentlyContinue
                    }
                }
            }
        }
        $progressState['completedSteps'].Add('step7_4_avd_and_la')
        Save-DeadlineProgress -ProgressState $progressState

        # Step 7.5: Delete admitted batch & chained SUT resource groups (idempotent; tolerate 404).
        $vaultSnapshot = [System.Collections.Generic.List[object]]::new()
        foreach ($rg in $parsedRgs) {
            Set-AzContext -SubscriptionId $rg.SubscriptionId -ErrorAction Stop | Out-Null
            if ($IncludeChainedFederalAvdTeardown) {
                $kvs = @(Get-AzKeyVault -ResourceGroupName $rg.ResourceGroupName -ErrorAction SilentlyContinue)
                foreach ($kv in $kvs) {
                    $vaultSnapshot.Add([pscustomobject]@{
                        SubscriptionId = $rg.SubscriptionId
                        ResourceGroup  = $rg.ResourceGroupName
                        VaultName      = $kv.VaultName
                        Location       = $kv.Location
                    })
                }
            }
            $existingRg = Get-AzResourceGroup -Name $rg.ResourceGroupName -ErrorAction SilentlyContinue
            if ($null -ne $existingRg) {
                Remove-AzResourceGroup -Name $rg.ResourceGroupName -Force -ErrorAction Stop | Out-Null
            }
            $deletedRgs.Add($rg.ResourceGroupId)
        }
        $progressState['deletedResourceGroups'] = @($deletedRgs)
        $progressState['completedSteps'].Add('step7_5_delete_rgs')
        Save-DeadlineProgress -ProgressState $progressState

        # Step 7.6: Purge non-purge-protected soft-deleted Key Vaults from deleted RGs.
        $purgedKvs = [System.Collections.Generic.List[string]]::new()
        $skippedKvs = [System.Collections.Generic.List[string]]::new()
        if ($IncludeChainedFederalAvdTeardown) {
            foreach ($vs in $vaultSnapshot) {
                Set-AzContext -SubscriptionId $vs.SubscriptionId -ErrorAction Stop | Out-Null
                $delKv = Get-AzKeyVault -VaultName $vs.VaultName -Location $vs.Location -InRemovedState -ErrorAction SilentlyContinue
                if ($null -ne $delKv) {
                    if ($delKv.EnablePurgeProtection) {
                        $skippedKvs.Add($vs.VaultName)
                    } else {
                        Remove-AzKeyVault -VaultName $vs.VaultName -Location $vs.Location -InRemovedState -Force -ErrorAction SilentlyContinue | Out-Null
                        $purgedKvs.Add($vs.VaultName)
                    }
                }
            }
        }
        $progressState['purgedKeyVaults'] = @($purgedKvs)
        $progressState['skippedPurgeProtectedKv'] = @($skippedKvs)
        $progressState['completedSteps'].Add('step7_6_purge_kv')
        Save-DeadlineProgress -ProgressState $progressState

        # Step 7.7: Clean up orphaned batch/vmapp policy assignments and definitions.
        if ($IncludeChainedFederalAvdTeardown) {
            foreach ($rg in $parsedRgs) {
                Set-AzContext -SubscriptionId $rg.SubscriptionId -ErrorAction Stop | Out-Null
                $pas = @(Get-AzPolicyAssignment -Scope $rg.ResourceGroupId -ErrorAction SilentlyContinue)
                foreach ($pa in $pas) {
                    if ($pa.Name -imatch '(?:avd-sh-vm-applications|AvdBenchmarkGuest|avdbm)') {
                        Remove-AzPolicyAssignment -Id $pa.Id -ErrorAction SilentlyContinue | Out-Null
                    }
                }
            }
        }
        $progressState['completedSteps'].Add('step7_7_policies_and_rbac')
        Save-DeadlineProgress -ProgressState $progressState
    }

    $resultRecord = [ordered]@{
        schema                  = 'avd-deadline-reaper-result/v1'
        batchId                 = $BatchId
        groupId                 = $GroupId
        outcome                 = if ($DryRun) { 'dry-run' } else { 'reaped' }
        computeDeallocated      = $true
        keepCopyVerified        = $true
        redactedArtifactSha256  = $redactedArtifactSha256
        preservedResourceGroups     = @($preservedRgs)
        deletedResourceGroups       = @($deletedRgs)
        alreadyAbsentResourceGroups = @($alreadyAbsentRgs)
        completedSteps              = @($progressState['completedSteps'])
        standingDiskBurnAlert   = $false
        operatorActionRequired  = $false
        timestampUtc            = [DateTimeOffset]::UtcNow.ToString('o')
    }
    Write-Output ($resultRecord | ConvertTo-Json -Depth 6)
    exit 0
} finally {
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
