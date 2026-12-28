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
.PARAMETER CngPurgeHandler
    Optional dependency-injected scriptblock invoked during Uninstall to purge the persisted CNG machine key ($CngMeta, $SecretsRoot, $EnrollmentMeta) for offline testing.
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
    [string]$UserProfilesRoot = "$env:SystemDrive\Users",

    [Parameter()]
    [scriptblock]$CngPurgeHandler = $null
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

if ((Test-IsWindowsPlatform) -and -not ('AvdBm.EnrollReparseGuard' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AvdBm {
    public static class EnrollReparseGuard {
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_READ_ATTRIBUTES = 0x0080;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_ALL = 0x00000007;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint FILE_ATTRIBUTE_DIRECTORY = 0x0010;
        private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x0400;
        private const int ERROR_FILE_NOT_FOUND = 2;
        private const int ERROR_PATH_NOT_FOUND = 3;
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION {
            public uint dwFileAttributes;
            public FILETIME ftCreationTime;
            public FILETIME ftLastAccessTime;
            public FILETIME ftLastWriteTime;
            public uint dwVolumeSerialNumber;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint nNumberOfLinks;
            public uint nFileIndexHigh;
            public uint nFileIndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(
            IntPtr hFile,
            out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static void AssertNotReparsePoint(string path) {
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
                if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
                    return;
                }
                throw new InvalidOperationException("Failed safe open on path (" + err + "): " + path);
            }
            try {
                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(handle, out info)) {
                    int err = Marshal.GetLastWin32Error();
                    throw new InvalidOperationException("Failed handle inspection on path (" + err + "): " + path);
                }
                if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    throw new InvalidOperationException("Refusing reparse point in path: " + path);
                }
            }
            finally {
                CloseHandle(handle);
            }
        }

        public static string ReadUtf8TextSafe(string path) {
            IntPtr handle = CreateFileW(
                path,
                GENERIC_READ,
                FILE_SHARE_READ,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                IntPtr.Zero);
            if (handle == INVALID_HANDLE_VALUE) {
                int err = Marshal.GetLastWin32Error();
                throw new InvalidOperationException("Failed safe read open on path (" + err + "): " + path);
            }
            BY_HANDLE_FILE_INFORMATION info;
            try {
                if (!GetFileInformationByHandle(handle, out info)) {
                    int err = Marshal.GetLastWin32Error();
                    throw new InvalidOperationException("Failed handle inspection on file (" + err + "): " + path);
                }
                if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    throw new InvalidOperationException("Refusing reparse point in path: " + path);
                }
                if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                    throw new InvalidOperationException("Expected file but found directory: " + path);
                }
            }
            catch {
                CloseHandle(handle);
                throw;
            }
            using (var safeHandle = new SafeFileHandle(handle, true))
            using (var fs = new FileStream(safeHandle, FileAccess.Read))
            using (var sr = new StreamReader(fs, Encoding.UTF8, true)) {
                return sr.ReadToEnd();
            }
        }
    }
}
'@
}

function Read-GuestUtf8TextSafe {
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$Label = 'MetadataFile'
    )
    $safeFile = Assert-SafeDirectoryChain -Path $Path -Label $Label
    if (Test-IsWindowsPlatform) {
        return [AvdBm.EnrollReparseGuard]::ReadUtf8TextSafe($safeFile)
    }
    $item = Get-Item -LiteralPath $safeFile -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing reparse point in ${Label}: $safeFile"
    }
    if (($item.Attributes -band [IO.FileAttributes]::Directory) -ne 0) {
        throw "Expected file but found directory for ${Label}: $safeFile"
    }
    return [System.IO.File]::ReadAllText($safeFile, [System.Text.Encoding]::UTF8)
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
        foreach ($procName in @('ghosts', 'msedgedriver', 'chromedriver', 'msedge')) {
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
        if (-not [string]::IsNullOrWhiteSpace($SecretsRoot)) {
            $secretsItem = Get-Item -LiteralPath $SecretsRoot -Force -ErrorAction SilentlyContinue
            if ($null -ne $secretsItem) {
                $safeSecrets = Assert-SafeDirectoryChain -Path $SecretsRoot -Label 'SecretsRoot'
                if (Test-ReparsePoint -Path $safeSecrets) {
                    throw "Refusing reparse point in SecretsRoot: $safeSecrets"
                }
                $enrollmentMeta = $null
                $enrollmentPath = Join-Path $safeSecrets 'sut-enrollment.json'
                if ($null -ne (Get-Item -LiteralPath $enrollmentPath -Force -ErrorAction SilentlyContinue)) {
                    $enrollRaw = Read-GuestUtf8TextSafe -Path $enrollmentPath -Label 'SutEnrollmentMetadata'
                    if ([string]::IsNullOrWhiteSpace($enrollRaw)) {
                        throw "Malformed empty enrollment metadata: $enrollmentPath"
                    }
                    $enrollmentMeta = $enrollRaw | ConvertFrom-Json
                    if ($null -eq $enrollmentMeta -or [string]$enrollmentMeta.schema -cne 'avdbm-mtls-enrollment/v1') {
                        throw "Malformed or unsupported sut-enrollment.json schema in $enrollmentPath"
                    }
                    if ([string]$enrollmentMeta.role -cne 'sut' -or [string]::IsNullOrWhiteSpace([string]$enrollmentMeta.batchId)) {
                        throw "Malformed sut-enrollment.json fields in $enrollmentPath"
                    }
                }

                $cngMetaPath = Join-Path $safeSecrets 'sut.cng.json'
                if ($null -ne (Get-Item -LiteralPath $cngMetaPath -Force -ErrorAction SilentlyContinue)) {
                    $cngRaw = Read-GuestUtf8TextSafe -Path $cngMetaPath -Label 'SutCngMetadata'
                    if ([string]::IsNullOrWhiteSpace($cngRaw)) {
                        throw "Malformed empty CNG metadata: $cngMetaPath"
                    }
                    $cngMeta = $cngRaw | ConvertFrom-Json
                    if ($null -eq $cngMeta -or [string]$cngMeta.schema -cne 'avdbm-cng-key-ref/v1') {
                        throw "Refusing uninstall purge for unsupported sut.cng.json schema."
                    }
                    if ([string]$cngMeta.provider -cne 'Microsoft Software Key Storage Provider') {
                        throw "Refusing uninstall purge for unexpected CNG provider '$($cngMeta.provider)'."
                    }
                    if ([string]$cngMeta.keyName -cnotmatch '^avdbm-[a-z0-9-]+$') {
                        throw "Refusing uninstall purge for invalid CNG keyName '$($cngMeta.keyName)'."
                    }
                    if ([string]$cngMeta.role -cne 'sut' -or [string]::IsNullOrWhiteSpace([string]$cngMeta.batchId)) {
                        throw "Malformed sut.cng.json role or batchId in $cngMetaPath"
                    }

                    if ($null -ne $CngPurgeHandler) {
                        $purgeOut = & $CngPurgeHandler $cngMeta $safeSecrets $enrollmentMeta
                        if ($purgeOut -is [bool] -and -not $purgeOut) {
                            throw "CNG purge handler returned false for '$($cngMeta.keyName)'."
                        }
                        if ($null -ne $purgeOut -and $purgeOut.PSObject.Properties['Purged'] -and -not [bool]$purgeOut.Purged) {
                            throw "CNG purge handler reported Purged=false for '$($cngMeta.keyName)'."
                        }
                        if (Test-IsWindowsPlatform) {
                            $cngProv = [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
                            $cngOpts = [System.Security.Cryptography.CngKeyOpenOptions]::MachineKey
                            if ([System.Security.Cryptography.CngKey]::Exists([string]$cngMeta.keyName, $cngProv, $cngOpts)) {
                                throw "Purge failed closed: CNG machine key '$($cngMeta.keyName)' still exists after CngPurgeHandler."
                            }
                        }
                    }
                    else {
                        $enrollScript = $null
                        foreach ($candDir in @($PSScriptRoot, $SourcePath)) {
                            if ([string]::IsNullOrWhiteSpace($candDir)) { continue }
                            $candPath = Join-Path $candDir 'Enroll-AvdAutomatedHostMtls.ps1'
                            if (Test-Path -LiteralPath $candPath -PathType Leaf) {
                                $enrollScript = Assert-SafeDirectoryChain -Path $candPath -Label 'EnrollScript'
                                break
                            }
                        }
                        if ([string]::IsNullOrWhiteSpace($enrollScript)) {
                            throw 'Enroll-AvdAutomatedHostMtls.ps1 not found for CNG machine key purge.'
                        }
                        $null = & $enrollScript -Purge -BatchId ([string]$cngMeta.batchId) -SecretsRoot $safeSecrets -KeyStorageMode 'CngMachineKey'
                    }
                }

                $phase2bIsoPath = Join-Path $safeSecrets 'phase2b-isolation.json'
                if ($null -ne (Get-Item -LiteralPath $phase2bIsoPath -Force -ErrorAction SilentlyContinue)) {
                    $isoRaw = Read-GuestUtf8TextSafe -Path $phase2bIsoPath -Label 'Phase2bIsolationMetadata'
                    if ([string]::IsNullOrWhiteSpace($isoRaw)) {
                        throw "Malformed empty Phase 2b isolation metadata: $phase2bIsoPath"
                    }
                    $isoMeta = $isoRaw | ConvertFrom-Json
                    if ($null -eq $isoMeta -or [string]$isoMeta.schema -cne 'avdbm-phase2b-isolation/v1') {
                        throw "Malformed or unsupported phase2b-isolation.json schema in $phase2bIsoPath"
                    }
                    if ([string]$isoMeta.batchId -cnotmatch '^[A-Za-z0-9-]{1,32}$') {
                        throw "Malformed batchId in phase2b-isolation.json: $($isoMeta.batchId)"
                    }

                    if ($null -ne $isoMeta.edgePolicyBackup -and $isoMeta.edgePolicyBackup.PSObject.Properties['values'] -and @($isoMeta.edgePolicyBackup.values).Count -gt 0) {
                        $regPathStr = [string]$isoMeta.edgePolicyBackup.registryPath
                        if ($regPathStr -cne 'HKLM:\SOFTWARE\Policies\Microsoft\Edge') {
                            throw "Refusing unexpected Edge policy backup registry path: $regPathStr"
                        }
                        if (Test-IsWindowsPlatform) {
                            $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
                            try {
                                $edgeSubPath = 'SOFTWARE\Policies\Microsoft\Edge'
                                $keyExistedBefore = [bool]$isoMeta.edgePolicyBackup.keyExistedBefore
                                $sub = $hklm.OpenSubKey($edgeSubPath, $true)
                                if ($null -eq $sub -and $keyExistedBefore) {
                                    $sub = $hklm.CreateSubKey($edgeSubPath, $true)
                                }
                                if ($null -ne $sub) {
                                    try {
                                        foreach ($entry in @($isoMeta.edgePolicyBackup.values)) {
                                            $valName = [string]$entry.name
                                            if ([bool]$entry.existed) {
                                                $kind = [System.Enum]::Parse([Microsoft.Win32.RegistryValueKind], [string]$entry.kind)
                                                $val = if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) { [int]$entry.value } else { $entry.value }
                                                $sub.SetValue($valName, $val, $kind)
                                            } else {
                                                if ($sub.GetValueNames() -contains $valName) {
                                                    $sub.DeleteValue($valName, $false)
                                                }
                                            }
                                        }
                                        $remainingCount = $sub.GetValueNames().Count + $sub.GetSubKeyNames().Count
                                    } finally {
                                        $sub.Dispose()
                                    }
                                    if (-not $keyExistedBefore -and $remainingCount -eq 0) {
                                        $hklm.DeleteSubKey($edgeSubPath, $false)
                                    }
                                }
                            } finally {
                                $hklm.Dispose()
                            }
                        }
                    }

                    if ($null -ne $isoMeta.hostsBackup -and [bool]$isoMeta.hostsBackup.applied) {
                        $safeHosts = Assert-SafeDirectoryChain -Path ([string]$isoMeta.hostsBackup.hostsPath) -Label 'HostsBackupPath'
                        if ([bool]$isoMeta.hostsBackup.existedBefore) {
                            if ($isoMeta.hostsBackup.PSObject.Properties['originalContentBase64'] -and $null -ne $isoMeta.hostsBackup.originalContentBase64) {
                                $origBytes = [System.Convert]::FromBase64String([string]$isoMeta.hostsBackup.originalContentBase64)
                                [System.IO.File]::WriteAllBytes($safeHosts, $origBytes)
                            }
                        } elseif (Test-Path -LiteralPath $safeHosts -PathType Leaf) {
                            Remove-Item -LiteralPath $safeHosts -Force
                        }
                    }

                    if ($isoMeta.PSObject.Properties['rootCaThumbprint'] -and -not [string]::IsNullOrWhiteSpace([string]$isoMeta.rootCaThumbprint)) {
                        $recordedTp = ([string]$isoMeta.rootCaThumbprint).ToUpperInvariant()
                        if ($recordedTp -notmatch '^[0-9A-F]{40}$') {
                            throw "Invalid rootCaThumbprint in phase2b-isolation.json: $recordedTp"
                        }
                        if (Test-IsWindowsPlatform) {
                            $caStore = New-Object System.Security.Cryptography.X509Certificates.X509Store([System.Security.Cryptography.X509Certificates.StoreName]::Root, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
                            try {
                                $caStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
                                $matching = @($caStore.Certificates | Where-Object { $_.Thumbprint.ToUpperInvariant() -eq $recordedTp })
                                $caStore.Close()
                                if ($matching.Count -gt 0) {
                                    $caStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                                    foreach ($cert in $matching) {
                                        $caStore.Remove($cert)
                                    }
                                }
                            } finally {
                                $caStore.Close()
                            }
                        }
                    }
                }
            }
        }
        if (Test-IsWindowsPlatform) {
            if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) {
                $residualFwRules = @(Get-NetFirewallRule -Name 'AvdBm-UserTwin-*' -ErrorAction SilentlyContinue)
                if ($residualFwRules.Count -gt 0) {
                    $residualFwRules | Remove-NetFirewallRule
                }
            }
            $sweepStore = New-Object System.Security.Cryptography.X509Certificates.X509Store([System.Security.Cryptography.X509Certificates.StoreName]::Root, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
            try {
                $sweepStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
                $residualCas = @($sweepStore.Certificates | Where-Object { $_.Subject -cmatch '^CN=AvdBenchmark-Batch-[A-Za-z0-9-]{1,32}-CA$' })
                $sweepStore.Close()
                if ($residualCas.Count -gt 0) {
                    $sweepStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                    foreach ($ca in $residualCas) {
                        $sweepStore.Remove($ca)
                    }
                }
            } finally {
                $sweepStore.Close()
            }
        }
        foreach ($dir in @($SecretsRoot, $ScratchRoot)) {
            if (-not [string]::IsNullOrWhiteSpace($dir)) {
                $dirItem = Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue
                if ($null -ne $dirItem) {
                    Remove-SafeDirectory -DirectoryPath $dir
                }
            }
        }
        $tempWorkDir = if (-not [string]::IsNullOrWhiteSpace($env:TEMP) -and (Test-Path -LiteralPath $env:TEMP -PathType Container)) {
            $env:TEMP
        } else {
            [System.IO.Path]::GetTempPath()
        }
        Set-Location -LiteralPath $tempWorkDir
        if (-not [string]::IsNullOrWhiteSpace($InstallRoot)) {
            $instItem = Get-Item -LiteralPath $InstallRoot -Force -ErrorAction SilentlyContinue
            if ($null -ne $instItem) {
                Remove-SafeDirectory -DirectoryPath $InstallRoot
            }
        }
        Write-Output 'UNINSTALLED'
    }
}
