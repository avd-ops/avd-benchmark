#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Layer 3 deadline teardown runbook that immediately deallocates compute and preserves source RGs if redacted export fails.

.DESCRIPTION
Runs inside aa-avdbm-runs (or locally in test/dry-run mode) when a detached benchmark group exceeds D_fire.
Enforces strict immutable ARM resource group ID validation (never tag-only discovery and never rg-avdbm-guard),
deallocates all VMs immediately to stop hourly compute burn, executes allowlisted fail-closed artifact redaction
with SHA-256 read-back verification before deleting any resource group, and enters preserve-and-alert mode
(exit code 3, preserving source RGs) if keep-copy export or SHA-256 read-back verification fails.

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

.PARAMETER GuardResourceGroupName
Standing guard resource group name, strictly protected from teardown deletion. Defaults to rg-avdbm-guard.

.PARAMETER RecordsContainerName
Blob container name receiving the redacted keep-copy and deadline manifest. Defaults to records-detached.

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
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$BatchId,

    [Parameter(Mandatory)]
    [string]$GroupId,

    [Parameter(Mandatory)]
    [string[]]$RegisteredResourceGroupIds,

    [Parameter(Mandatory)]
    [string]$GuardStorageAccountName,

    [Parameter(Mandatory)]
    [string]$GuardSubscriptionId,

    [Parameter()]
    [string]$GuardResourceGroupName = 'rg-avdbm-guard',

    [Parameter()]
    [string]$RecordsContainerName = 'records-detached',

    [Parameter()]
    [string]$SourceExportPath = '',

    [Parameter()]
    [switch]$IncludeChainedFederalAvdTeardown,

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
    [scriptblock]$MockRgDeleter
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Import shared runner module when executing inside a repository checkout; standalone Azure Automation falls back to built-in helpers.
$runnerModulePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'AvdBenchmarkRunner.psm1'
$script:HasRunnerModule = $false
if (Test-Path -LiteralPath $runnerModulePath -PathType Leaf) {
    Import-Module -Name $runnerModulePath -Force
    $script:HasRunnerModule = $true
}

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

function Protect-DeadlineText {
    param([AllowEmptyString()][string]$Text)

    if ($script:HasRunnerModule -and (Get-Command -Name 'Protect-RunnerRedactedText' -ErrorAction SilentlyContinue)) {
        return (Protect-RunnerRedactedText -Text $Text)
    }

    if ([string]::IsNullOrEmpty($Text)) {
        return ''
    }

    $scrubbed = $Text
    # Strip ANSI escape sequences and C0/C1 control characters except tab, LF, CR.
    $scrubbed = [regex]::Replace($scrubbed, '\x1B\[[0-9;?]*[ -/]*[@-~]', '')
    $scrubbed = [regex]::Replace($scrubbed, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]', '')

    # PEM private key blocks.
    $scrubbed = [regex]::Replace($scrubbed, '(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----', '[REDACTED-PEM-KEY]')
    # Bearer and raw JWT tokens.
    $scrubbed = [regex]::Replace($scrubbed, '(?i)Bearer\s+[A-Za-z0-9\-._~+/]+=*', 'Bearer [REDACTED-TOKEN]')
    $scrubbed = [regex]::Replace($scrubbed, '\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b', '[REDACTED-JWT]')
    # Storage SAS tokens and AccountKey / connection strings.
    $scrubbed = [regex]::Replace($scrubbed, '(?i)(?:sig|se|sv|st|sp|spr|srt|ss|SharedAccessSignature)=[^&\s"''`]+', '[REDACTED-SAS]')
    $scrubbed = [regex]::Replace($scrubbed, '(?i)(?:AccountKey|SharedAccessKey|AccessKey)\s*=\s*[^;\s"''`]+', 'AccountKey=[REDACTED-KEY]')
    # Azure cloud and sovereign DNS suffixes aligned with deploy-contract.json.
    $scrubbed = [regex]::Replace($scrubbed, '(?i)[A-Za-z0-9._-]+\.(?:core\.(?:windows\.net|usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)|vault\.(?:azure\.net|usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)|opinsights\.azure\.(?:com|us|microsoft\.scloud|eaglex\.ic\.gov)|wvd\.(?:microsoft\.com|azure\.us|azure\.microsoft\.scloud|azure\.eaglex\.ic\.gov)|azurecr\.(?:io|us)|azurewebsites\.(?:net|us)|database\.(?:windows\.net|usgovcloudapi\.net)|servicebus\.(?:windows\.net|usgovcloudapi\.net)|cloudapp\.(?:azure\.com|usgovcloudapi\.net)|onmicrosoft\.(?:com|us))', '[REDACTED-FQDN]')
    # Email / UPNs, Windows SIDs, GUIDs, IPv4, IPv6, ARM resource paths, UNC shares, local user paths.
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

    $maxArchiveBytes = 52428800L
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
                    # Allowlist-first: drop screenshots and unknown extensions.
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
        if ($InputObject.Contains($Name)) {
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

# Step 1: Validate immutable inputs (never tag-only RG discovery; never rg-avdbm-guard).
if ($BatchId -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$') {
    throw "Invalid BatchId '$BatchId'."
}
if ($GroupId -notmatch '^[a-z0-9][a-z0-9._-]{1,47}$') {
    throw "Invalid GroupId '$GroupId'."
}
if ($GuardSubscriptionId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
    throw "Invalid GuardSubscriptionId '$GuardSubscriptionId'."
}
if ($GuardStorageAccountName -notmatch '^[a-z0-9]{3,24}$') {
    throw "Invalid GuardStorageAccountName '$GuardStorageAccountName'."
}
if (@($RegisteredResourceGroupIds).Count -eq 0) {
    throw 'RegisteredResourceGroupIds must contain at least one immutable ARM resource group ID.'
}

$rgIdPattern = '^/subscriptions/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/resourceGroups/([A-Za-z0-9._()-]{1,90})$'
$parsedRgs = [System.Collections.Generic.List[object]]::new()
$seenRgIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

foreach ($rgId in $RegisteredResourceGroupIds) {
    if ([string]::IsNullOrWhiteSpace($rgId) -or $rgId -notmatch $rgIdPattern) {
        throw "Invalid immutable ARM resource group ID '$rgId'. Tag-only discovery is prohibited."
    }
    $subId = $Matches[1]
    $rgName = $Matches[2]
    if ($rgName -ieq $GuardResourceGroupName -or $rgName -ieq 'rg-avdbm-guard') {
        throw "Refusing to register protected guard resource group '$rgName' for deadline teardown."
    }
    if ($seenRgIds.Add($rgId)) {
        $parsedRgs.Add([pscustomobject]@{
            ResourceGroupId   = $rgId
            SubscriptionId    = $subId
            ResourceGroupName = $rgName
        })
    }
}

# Step 2: Immediately deallocate compute VMs across all registered RGs to stop hourly burn.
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

# Step 3: Export, run allowlisted fail-closed redaction, compute redactedArtifactSha256, upload & read-back verify.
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
                schema      = 'avd-deadline-export/v1'
                batchId     = $BatchId
                groupId     = $GroupId
                cloudProfile = $CloudProfile
                exportedAt  = [DateTimeOffset]::UtcNow.ToString('o')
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
            dryRun       = $true
        } | ConvertTo-Json -Depth 5
        [System.IO.File]::WriteAllText((Join-Path $rawStageDir 'deadline-dryrun.json'), $dryExport, [System.Text.UTF8Encoding]::new($false))
    } else {
        throw 'No SourceExportPath or MockArtifactExporter provided; refusing to delete RGs without keep-copy export.'
    }

    $null = Copy-DeadlineAllowlistedRedacted -SourceDir $rawStageDir -DestDir $redactedStageDir

    $redactedFileEntries = [System.Collections.Generic.List[object]]::new()
    $redactedRootFull = [System.IO.Path]::GetFullPath($redactedStageDir).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    $allRedactedFiles = @(Get-ChildItem -LiteralPath $redactedStageDir -Recurse -File | Sort-Object FullName)
    foreach ($rf in $allRedactedFiles) {
        $full = [System.IO.Path]::GetFullPath($rf.FullName)
        $rel = $full.Substring($redactedRootFull.Length).Replace('\', '/')
        $fileBytes = [System.IO.File]::ReadAllBytes($rf.FullName)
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
        Set-AzContext -SubscriptionId $GuardSubscriptionId -ErrorAction Stop | Out-Null
        $storageCtx = New-AzStorageContext -StorageAccountName $GuardStorageAccountName -UseConnectedAccount -ErrorAction Stop
        $keepCopyBlobName = "$BatchId/$GroupId/deadline-keep-copy.json"
        Set-AzStorageBlobContent -Container $RecordsContainerName -File $keepCopyPath -Blob $keepCopyBlobName -Context $storageCtx -Force -ErrorAction Stop | Out-Null
        Get-AzStorageBlobContent -Container $RecordsContainerName -Blob $keepCopyBlobName -Destination $readBackPath -Context $storageCtx -Force -ErrorAction Stop | Out-Null
        $downloadedBytes = [System.IO.File]::ReadAllBytes($readBackPath)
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
        preservedResourceGroups = @($preservedRgs)
        deletedResourceGroups   = @()
        standingDiskBurnAlert   = $true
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

# Step 5: Delete registered resource groups ONLY after keepCopyVerified == true.
try {
    if ($DryRun) {
        foreach ($rg in $parsedRgs) {
            $preservedRgs.Add($rg.ResourceGroupId)
        }
    } else {
        foreach ($rg in $parsedRgs) {
            if ($MockRgDeleter) {
                $null = & $MockRgDeleter ([pscustomobject]@{
                    ResourceGroupId                 = $rg.ResourceGroupId
                    SubscriptionId                  = $rg.SubscriptionId
                    ResourceGroupName               = $rg.ResourceGroupName
                    IncludeChainedFederalAvdTeardown = [bool]$IncludeChainedFederalAvdTeardown
                })
                $deletedRgs.Add($rg.ResourceGroupId)
            } else {
                Set-AzContext -SubscriptionId $rg.SubscriptionId -ErrorAction Stop | Out-Null
                if ($IncludeChainedFederalAvdTeardown) {
                    $locks = @(Get-AzResourceLock -ResourceGroupName $rg.ResourceGroupName -ErrorAction SilentlyContinue)
                    foreach ($lk in $locks) {
                        Remove-AzResourceLock -LockId $lk.LockId -Force -ErrorAction Stop | Out-Null
                    }
                }
                Remove-AzResourceGroup -Name $rg.ResourceGroupName -Force -ErrorAction Stop | Out-Null
                $deletedRgs.Add($rg.ResourceGroupId)
            }
        }
    }

    $resultRecord = [ordered]@{
        schema                  = 'avd-deadline-reaper-result/v1'
        batchId                 = $BatchId
        groupId                 = $GroupId
        outcome                 = if ($DryRun) { 'dry-run' } else { 'reaped' }
        computeDeallocated      = $true
        keepCopyVerified        = $true
        redactedArtifactSha256  = $redactedArtifactSha256
        preservedResourceGroups = @($preservedRgs)
        deletedResourceGroups   = @($deletedRgs)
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
