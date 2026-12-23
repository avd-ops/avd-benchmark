# Personal project, not for production, as is; not affiliated with the author's employer, Liquidware or Microsoft. MIT.

<#
.SYNOPSIS
    Installs, verifies, or removes the transient avd-benchmark guest bundle for FederalAVD lab hosts.
.DESCRIPTION
    Windows PowerShell 5.1+ compatible, zero external module dependencies, strictly ASCII.
    Verifies manifest.sha256.json and rejects reparse points before copying into %ProgramFiles%\AvdBenchmark.
    Retains FullControl write lock on Administrators and SYSTEM while granting read-only ReadAndExecute
    to standard session users so non-admin AVD sessions can launch verified twin binaries without modifying them.
    Use -Action Uninstall after benchmarking so zero permanent golden-image footprint remains.
.PARAMETER Action
    Operation to perform: Install, Verify, or Uninstall.
.PARAMETER SourcePath
    Directory containing the offline bundle and manifest.sha256.json. Defaults to the script directory.
.PARAMETER InstallRoot
    Target binary installation folder on the guest host. Defaults to %ProgramFiles%\AvdBenchmark.
.PARAMETER ScratchRoot
    Host-local harness scratch root outside FSLogix containers. Defaults to %SystemDrive%\AvdBmTmp.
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

function Assert-ManifestValid {
    param([Parameter(Mandatory)][string]$RootPath)
    $manifestPath = Join-Path $RootPath 'manifest.sha256.json'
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
        $candidate = Join-Path $RootPath $entry.path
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
        Write-Output 'VERIFIED'
    }

    'Install' {
        $manifest = Assert-ManifestValid -RootPath $SourcePath
        if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
            New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
        }
        if (Test-ReparsePoint -Path $InstallRoot) {
            throw 'InstallRoot cannot be a reparse point.'
        }

        if ([string]::IsNullOrWhiteSpace($SessionUserGroup)) {
            throw 'SessionUserGroup cannot be empty.'
        }
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $prop = [System.Security.AccessControl.PropagationFlags]::None
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', $inherit, $prop, 'Allow')))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', $inherit, $prop, 'Allow')))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($SessionUserGroup, 'ReadAndExecute', $inherit, $prop, 'Allow')))
        Set-Acl -LiteralPath $InstallRoot -AclObject $acl

        foreach ($entry in $manifest.files) {
            $srcFile = Join-Path $SourcePath $entry.path
            $dstFile = Join-Path $InstallRoot $entry.path
            $dstDir = Split-Path -Parent $dstFile
            if (-not (Test-Path -LiteralPath $dstDir -PathType Container)) {
                New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
            }
            Copy-Item -LiteralPath $srcFile -Destination $dstFile -Force
        }
        Copy-Item -LiteralPath (Join-Path $SourcePath 'manifest.sha256.json') -Destination (Join-Path $InstallRoot 'manifest.sha256.json') -Force
        $null = Assert-ManifestValid -RootPath $InstallRoot
        Write-Output 'INSTALLED'
    }

    'Uninstall' {
        $lingering = Get-Process -Name 'ghosts' -ErrorAction SilentlyContinue
        if ($null -ne $lingering) {
            foreach ($proc in @($lingering)) {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($UserTwinLocalAppDataFolder) -and ($UserTwinLocalAppDataFolder -notmatch '^[A-Za-z0-9._-]{1,64}$')) {
            throw "Unsafe UserTwinLocalAppDataFolder name: $UserTwinLocalAppDataFolder"
        }
        if (-not [string]::IsNullOrWhiteSpace($UserProfilesRoot) -and (Test-Path -LiteralPath $UserProfilesRoot -PathType Container)) {
            if (Test-ReparsePoint -Path $UserProfilesRoot) {
                throw "Refusing to traverse reparse point: $UserProfilesRoot"
            }
            $profiles = Get-ChildItem -LiteralPath $UserProfilesRoot -Directory -Force -ErrorAction SilentlyContinue
            foreach ($profile in @($profiles)) {
                if (Test-ReparsePoint -Path $profile.FullName) { continue }
                $localTwin = Join-Path (Join-Path (Join-Path $profile.FullName 'AppData') 'Local') $UserTwinLocalAppDataFolder
                if (Test-Path -LiteralPath $localTwin) {
                    if (Test-ReparsePoint -Path $localTwin) {
                        throw "Refusing to delete reparse point: $localTwin"
                    }
                    Remove-Item -LiteralPath $localTwin -Recurse -Force
                }
            }
        }
        foreach ($dir in @($ScratchRoot, $InstallRoot)) {
            if (Test-Path -LiteralPath $dir) {
                if (Test-ReparsePoint -Path $dir) {
                    throw "Refusing to delete reparse point: $dir"
                }
                Remove-Item -LiteralPath $dir -Recurse -Force
            }
        }
        Write-Output 'UNINSTALLED'
    }
}
