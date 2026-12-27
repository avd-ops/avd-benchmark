# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Installs, verifies, or removes the transient avd-benchmark guest bundle for FederalAVD lab hosts.
.DESCRIPTION
    Windows PowerShell 5.1+ and PowerShell 7.2+ compatible, zero external module dependencies, strictly ASCII.
    Verifies manifest.sha256.json and rejects reparse points across all parent and child paths before copying into %ProgramFiles%\AvdBenchmark.
    Retains FullControl write lock on Administrators and SYSTEM while granting read-only ReadAndExecute
    to standard session users on InstallRoot so non-admin AVD sessions can launch verified twin binaries without modifying them.
    Creates %ProgramData%\AvdBenchmark\Secrets and %SystemDrive%\AvdBmTmp strictly ACL'd to SYSTEM and Administrators only.
    Use -Action Uninstall after benchmarking so zero permanent golden-image footprint remains.
.PARAMETER Action
    Operation to perform: Install, Verify, or Uninstall.
.PARAMETER SourcePath
    Directory containing the offline bundle and manifest.sha256.json. Defaults to the script directory.
.PARAMETER InstallRoot
    Target binary installation folder on the guest host. Defaults to %ProgramFiles%\AvdBenchmark.
.PARAMETER ScratchRoot
    Host-local harness scratch root outside FSLogix containers. Defaults to %SystemDrive%\AvdBmTmp.
.PARAMETER SecretsRoot
    SYSTEM and Administrators only secrets/certificate keystore folder. Defaults to %ProgramData%\AvdBenchmark\Secrets.
.PARAMETER SessionUserGroup
    Security group granted read-only ReadAndExecute on InstallRoot during Install. Defaults to BUILTIN\Users.
.PARAMETER UserTwinLocalAppDataFolder
    Optional per-user AppData\Local folder removed from user profiles during Uninstall when FSLogix soak was used.
.PARAMETER UserProfilesRoot
    Root directory containing user profile folders inspected for cleanup during Uninstall. Defaults to %SystemDrive%\Users.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateSet('Install', 'Verify', 'Uninstall')]
    [string]$Action = 'Verify',

    [Parameter()]
    [string]$SourcePath = $PSScriptRoot,

    [Parameter()]
    [string]$InstallRoot = "$env:ProgramFiles\AvdBenchmark",

    [Parameter()]
    [string]$ScratchRoot = "$env:SystemDrive\AvdBmTmp",

    [Parameter()]
    [string]$SecretsRoot = "$env:ProgramData\AvdBenchmark\Secrets",

    [Parameter()]
    [string]$SessionUserGroup = 'BUILTIN\Users',

    [Parameter()]
    [string]$UserTwinLocalAppDataFolder = 'AvdBenchmarkTwin',

    [Parameter()]
    [string]$UserProfilesRoot = "$env:SystemDrive\Users"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-SafePath {
    param(
        [Parameter(Mandatory)][string]$RelativePath
    )
    if ([string]::IsNullOrWhiteSpace($RelativePath)) { return $false }
    if ($RelativePath -match '^(\\\\|/|[A-Za-z]:)') { return $false }
    if ($RelativePath -match '(^|[\\/])\.\.([\\/]|$)') { return $false }
    return ($RelativePath -match '^[A-Za-z0-9._/\-\\]{1,128}$')
}

function Test-ReparsePoint {
    param([Parameter(Mandatory)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force
    return (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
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
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing reparse point in $Label path chain: $cur"
            }
        }
    }
    return $full
}

function Test-IsWindowsPlatform {
    return ($PSVersionTable.PSEdition -eq 'Desktop') -or ($env:OS -eq 'Windows_NT')
}

function Test-IsElevatedWindows {
    if (-not (Test-IsWindowsPlatform)) { return $true }
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($id)
    return $id.IsSystem -or $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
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

function Get-SafeSubtreeDirectoriesNoReparse {
    param([Parameter(Mandatory)][string]$DirectoryPath)
    $rootItem = Get-Item -LiteralPath $DirectoryPath -Force -ErrorAction SilentlyContinue
    if ($null -eq $rootItem) {
        return @()
    }
    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to traverse or delete reparse point: $DirectoryPath"
    }
    $dirs = [System.Collections.Generic.List[string]]::new()
    if (($rootItem.Attributes -band [IO.FileAttributes]::Directory) -eq 0) {
        return @()
    }
    $queue = [System.Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($rootItem.FullName)
    while ($queue.Count -gt 0) {
        $curDir = $queue.Dequeue()
        $dirs.Add($curDir)
        $di = New-Object System.IO.DirectoryInfo($curDir)
        foreach ($entry in $di.EnumerateFileSystemInfos()) {
            if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing reparse point in subtree: $($entry.FullName)"
            }
            if (($entry.Attributes -band [IO.FileAttributes]::Directory) -ne 0) {
                $queue.Enqueue($entry.FullName)
            }
        }
    }
    return @($dirs.ToArray())
}

function Remove-SafeDirectory {
    param([Parameter(Mandatory)][string]$DirectoryPath)
    $safeDir = Assert-SafeDirectoryChain -Path $DirectoryPath -Label 'CleanupTarget'
    $rootItem = Get-Item -LiteralPath $safeDir -Force -ErrorAction SilentlyContinue
    if ($null -eq $rootItem) {
        return
    }
    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to delete reparse point: $safeDir"
    }
    $subtreeDirs = @(Get-SafeSubtreeDirectoriesNoReparse -DirectoryPath $safeDir)
    try {
        [System.IO.Directory]::Delete($safeDir, $true)
    } catch {
        $errText = $_.ToString()
        $isAccessDenied = ($_.Exception -is [System.UnauthorizedAccessException]) -or
            ($null -ne $_.Exception.InnerException -and $_.Exception.InnerException -is [System.UnauthorizedAccessException]) -or
            ($errText -match 'Access to the path.*is denied')
        if ($isAccessDenied -and (Test-IsWindowsPlatform) -and -not (Test-IsElevatedWindows)) {
            $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
            $prop = [System.Security.AccessControl.PropagationFlags]::None
            $ownerAcl = New-Object System.Security.AccessControl.DirectorySecurity
            $ownerAcl.SetAccessRuleProtection($true, $false)
            $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            $ownerAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'FullControl', $inherit, $prop, 'Allow')))
            foreach ($dirToFix in $subtreeDirs) {
                if (Test-ReparsePoint -Path $dirToFix) {
                    throw "Refusing to delete reparse point: $dirToFix"
                }
                Set-DirectoryAclCompat -DirectoryPath $dirToFix -Acl $ownerAcl
            }
            $null = Get-SafeSubtreeDirectoriesNoReparse -DirectoryPath $safeDir
            [System.IO.Directory]::Delete($safeDir, $true)
        } else {
            throw
        }
    }
}

function Assert-ManifestValid {
    param([Parameter(Mandatory)][string]$RootPath)
    $safeRoot = Assert-SafeDirectoryChain -Path $RootPath -Label 'ManifestRoot'
    $manifestPath = Join-Path $safeRoot 'manifest.sha256.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "Manifest not found: $manifestPath"
    }
    if (Test-ReparsePoint -Path $manifestPath) {
        throw 'Manifest cannot be a reparse point.'
    }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($null -eq $manifest.files -or @($manifest.files).Count -eq 0) {
        throw 'Manifest contains zero entries.'
    }
    foreach ($entry in $manifest.files) {
        if (-not (Test-SafePath -RelativePath $entry.path)) {
            throw "Unsafe relative path in manifest: $($entry.path)"
        }
        if ($entry.sha256 -notmatch '^[0-9a-fA-F]{64}$') {
            throw "Invalid SHA-256 format in manifest: $($entry.path)"
        }
        $candidate = Join-Path $safeRoot $entry.path
        $null = Assert-SafeDirectoryChain -Path $candidate -Label "BundleEntry($($entry.path))"
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            throw "Missing manifest file: $($entry.path)"
        }
        if (Test-ReparsePoint -Path $candidate) {
            throw "Reparse point disallowed in bundle: $($entry.path)"
        }
        $actual = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $entry.sha256.ToLowerInvariant()) {
            throw "SHA-256 mismatch for $($entry.path)"
        }
    }
    return $manifest
}

switch ($Action) {
    'Verify' {
        $target = if (Test-Path -LiteralPath (Join-Path $SourcePath 'manifest.sha256.json') -PathType Leaf) { $SourcePath } else { $InstallRoot }
        $null = Assert-ManifestValid -RootPath $target
        if (Test-Path -LiteralPath $SecretsRoot) {
            $null = Assert-SafeDirectoryChain -Path $SecretsRoot -Label 'SecretsRoot'
        }
        if (Test-Path -LiteralPath $ScratchRoot) {
            $null = Assert-SafeDirectoryChain -Path $ScratchRoot -Label 'ScratchRoot'
        }
        Write-Output 'VERIFIED'
    }

    'Install' {
        $safeSource = Assert-SafeDirectoryChain -Path $SourcePath -Label 'SourcePath'
        $safeInstall = Assert-SafeDirectoryChain -Path $InstallRoot -Label 'InstallRoot'
        $safeScratch = Assert-SafeDirectoryChain -Path $ScratchRoot -Label 'ScratchRoot'
        $safeSecrets = Assert-SafeDirectoryChain -Path $SecretsRoot -Label 'SecretsRoot'

        $manifest = Assert-ManifestValid -RootPath $safeSource
        if (-not (Test-Path -LiteralPath $safeInstall -PathType Container)) {
            New-Item -ItemType Directory -Path $safeInstall -Force | Out-Null
        }
        if (Test-ReparsePoint -Path $safeInstall) {
            throw 'InstallRoot cannot be a reparse point.'
        }

        if ([string]::IsNullOrWhiteSpace($SessionUserGroup)) {
            throw 'SessionUserGroup cannot be empty.'
        }

        foreach ($entry in $manifest.files) {
            $srcFile = Join-Path $safeSource $entry.path
            $dstFile = Join-Path $safeInstall $entry.path
            $dstDir = Split-Path -Parent $dstFile
            $null = Assert-SafeDirectoryChain -Path $dstDir -Label "InstallSubdir($($entry.path))"
            if (-not (Test-Path -LiteralPath $dstDir -PathType Container)) {
                New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
            }
            if (Test-Path -LiteralPath $dstFile) {
                if (Test-ReparsePoint -Path $dstFile) {
                    throw "Refusing to overwrite reparse point: $dstFile"
                }
            }
            Copy-Item -LiteralPath $srcFile -Destination $dstFile -Force
        }
        Copy-Item -LiteralPath (Join-Path $safeSource 'manifest.sha256.json') -Destination (Join-Path $safeInstall 'manifest.sha256.json') -Force

        if (Test-IsWindowsPlatform) {
            $acl = New-Object System.Security.AccessControl.DirectorySecurity
            $acl.SetAccessRuleProtection($true, $false)
            $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
            $prop = [System.Security.AccessControl.PropagationFlags]::None
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', $inherit, $prop, 'Allow')))
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', $inherit, $prop, 'Allow')))
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($SessionUserGroup, 'ReadAndExecute', $inherit, $prop, 'Allow')))
            Set-DirectoryAclCompat -DirectoryPath $safeInstall -Acl $acl
        }

        if (-not (Test-Path -LiteralPath $safeSecrets -PathType Container)) {
            New-Item -ItemType Directory -Path $safeSecrets -Force | Out-Null
        }
        $null = Assert-SafeDirectoryChain -Path $safeSecrets -Label 'SecretsRoot'
        Set-AdminSystemOnlyAcl -DirectoryPath $safeSecrets

        if (-not (Test-Path -LiteralPath $safeScratch -PathType Container)) {
            New-Item -ItemType Directory -Path $safeScratch -Force | Out-Null
        }
        $null = Assert-SafeDirectoryChain -Path $safeScratch -Label 'ScratchRoot'
        Set-AdminSystemOnlyAcl -DirectoryPath $safeScratch

        $null = Assert-ManifestValid -RootPath $safeInstall
        Write-Output 'INSTALLED'
    }

    'Uninstall' {
        foreach ($procName in @('ghosts', 'msedgedriver', 'chromedriver')) {
            $lingering = Get-Process -Name $procName -ErrorAction SilentlyContinue
            if ($null -ne $lingering) {
                foreach ($proc in @($lingering)) {
                    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                }
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($UserTwinLocalAppDataFolder) -and ($UserTwinLocalAppDataFolder -notmatch '^[A-Za-z0-9._-]{1,64}$')) {
            throw "Unsafe UserTwinLocalAppDataFolder name: $UserTwinLocalAppDataFolder"
        }
        if (-not [string]::IsNullOrWhiteSpace($UserProfilesRoot) -and (Test-Path -LiteralPath $UserProfilesRoot -PathType Container)) {
            $safeProfilesRoot = Assert-SafeDirectoryChain -Path $UserProfilesRoot -Label 'UserProfilesRoot'
            $profiles = Get-ChildItem -LiteralPath $safeProfilesRoot -Directory -Force -ErrorAction SilentlyContinue
            foreach ($profile in @($profiles)) {
                if (Test-ReparsePoint -Path $profile.FullName) { continue }
                $localTwin = Join-Path (Join-Path (Join-Path $profile.FullName 'AppData') 'Local') $UserTwinLocalAppDataFolder
                $twinItem = Get-Item -LiteralPath $localTwin -Force -ErrorAction SilentlyContinue
                if ($null -ne $twinItem) {
                    Remove-SafeDirectory -DirectoryPath $localTwin
                }
            }
        }
        foreach ($dir in @($SecretsRoot, $ScratchRoot, $InstallRoot)) {
            if (-not [string]::IsNullOrWhiteSpace($dir)) {
                $dirItem = Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue
                if ($null -ne $dirItem) {
                    Remove-SafeDirectory -DirectoryPath $dir
                }
            }
        }
        Write-Output 'UNINSTALLED'
    }
}
