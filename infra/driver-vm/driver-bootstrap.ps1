#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
Bootstraps and orchestrates a hardened ephemeral Wave 2 driver VM console session.

.DESCRIPTION
Implements the Track A driver VM fleet harness for avd-benchmark Wave 2:
  - Enforces 1 interactive session per driver VM (sessionsPerDriverVm = 1).
  - Provisions the disposable, least-privilege local bmdriver account (zero domain/network reuse).
  - Fetches the batch password solely via Managed Identity from the batch Key Vault (never plaintext CLI args),
    configures Winlogon AutoAdminLogon (bounded AutoLogonCount), and stores DefaultPassword in
    LsaStorePrivateData (never in the Winlogon registry key).
  - Protects %SystemDrive%\AvdBmTmp and %ProgramData%\AvdBenchmark\Secrets with SYSTEM/Administrators ACLs,
    strict per-SID child directories, and FILE_FLAG_OPEN_REPARSE_POINT / reparse-point refusal.
  - Verifies interactive console session (SessionId > 0 and OpenInputDesktop == "Default"), manages
    scheduled-task Start/Poll/Collect inside a Win32 Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE),
    and evaluates PerfMon self-saturation against SKU caps (driverSaturated: true on >= 30 s breach).
  - Supports dependency-injected scriptblocks for $0 offline verification.

.PARAMETER Action
Harness action to run: Bootstrap, ConfigureAutoLogon, PrepareScratch, RegisterTask, Start, Poll, Collect, CheckSaturation, or Cleanup.

.PARAMETER LocalUsername
Disposable local driver account name. Strictly restricted to 'bmdriver'.

.PARAMETER AutoLogonCount
Bounded Winlogon AutoLogonCount value within 1..10. Defaults to 2.

.PARAMETER SessionsPerDriverVm
Interactive sessions per driver VM. Strictly enforced as 1.

.PARAMETER DriverVmSku
Approved C32 driver VM SKU used by the PerfMon self-saturation guard.

.PARAMETER ScratchRoot
Host-local scratch root directory. Defaults to %SystemDrive%\AvdBmTmp.

.PARAMETER DriverSid
Windows SID of the local bmdriver user used for strict per-SID scratch directory isolation.

.PARAMETER SecretsRoot
Host-local secrets directory protected by SYSTEM/Administrators-only ACLs. Defaults to %ProgramData%\AvdBenchmark\Secrets.

.PARAMETER BatchId
Optional sandbox batch identifier (avd-bm-batch-*) correlated in progress and saturation telemetry.

.PARAMETER KeyVaultName
Ephemeral batch Key Vault name used for Managed Identity secret retrieval over Private Endpoint.

.PARAMETER KeyVaultSecretName
Key Vault secret name containing the disposable bmdriver password. Defaults to 'bmdriver-password'.

.PARAMETER CloudProfile
Target Azure cloud profile (commercial, usgov, ussec, usnat) used to resolve the Key Vault DNS suffix.

.PARAMETER ClientExecutablePath
Path to the RDP/remoting client executable launched inside the interactive console session.

.PARAMETER ScenarioRunnerPath
Path to the scenario driver executable or script invoked inside the interactive console session.

.PARAMETER TaskName
Name of the interactive scheduled task registered for driver session execution.

.PARAMETER MaxWaitSeconds
Maximum wait / execution time limit in seconds for the scheduled task and polling.

.PARAMETER SampleCpuPct
Sampled driver CPU utilization percentage (0..100) for CheckSaturation.

.PARAMETER SampleGpuDecodePct
Sampled driver GPU video decode utilization percentage (0..100) for CheckSaturation on GPU SKUs.

.PARAMETER SampleAvailMemoryMiB
Sampled driver available memory in MiB for CheckSaturation.

.PARAMETER SampleEgressMbps
Sampled driver NIC egress throughput in Mbps for CheckSaturation.

.PARAMETER SustainedBreachSeconds
Duration in seconds that a driver saturation threshold has been continuously breached (>= 30 sets driverSaturated).

.PARAMETER TelemetryOutputPath
Optional JSON output path for CheckSaturation telemetry.

.PARAMETER KeyVaultSecretFetcher
Optional dependency-injected scriptblock returning the Key Vault secret (SecureString or string) for $0 offline testing.

.PARAMETER LocalAccountProvisioner
Optional dependency-injected scriptblock provisioning or removing the local bmdriver account for $0 offline testing.

.PARAMETER RegistryWriter
Optional dependency-injected scriptblock writing or clearing Winlogon registry values for $0 offline testing.

.PARAMETER LsaSecretWriter
Optional dependency-injected scriptblock storing or clearing the DefaultPassword LSA secret for $0 offline testing.

.PARAMETER SessionValidator
Optional dependency-injected scriptblock returning SessionId and InputDesktopName for $0 offline testing.

.PARAMETER TaskOperator
Optional dependency-injected scriptblock handling scheduled task Register/Start/Poll/Collect/Cleanup for $0 offline testing.

.PARAMETER JobProcessRunner
Optional dependency-injected scriptblock executing the driver workload inside a Job Object for $0 offline testing.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateSet('Bootstrap', 'ConfigureAutoLogon', 'PrepareScratch', 'RegisterTask', 'Start', 'Poll', 'Collect', 'CheckSaturation', 'Cleanup')]
    [string]$Action = 'Bootstrap',

    [Parameter()]
    [ValidatePattern('^bmdriver$')]
    [string]$LocalUsername = 'bmdriver',

    [Parameter()]
    [ValidateRange(1, 10)]
    [int]$AutoLogonCount = 2,

    [Parameter()]
    [ValidateRange(1, 1)]
    [int]$SessionsPerDriverVm = 1,

    [Parameter()]
    [ValidateSet('Standard_D4s_v5', 'Standard_D8s_v5', 'Standard_D4as_v6', 'Standard_D8as_v6', 'Standard_NV4ads_V710_v5', 'Standard_NV6ads_A10_v5')]
    [string]$DriverVmSku = 'Standard_D4s_v5',

    [Parameter()]
    [string]$ScratchRoot = "$env:SystemDrive\AvdBmTmp",

    [Parameter()]
    [string]$DriverSid = '',

    [Parameter()]
    [string]$SecretsRoot = "$env:ProgramData\AvdBenchmark\Secrets",

    [Parameter()]
    [string]$BatchId = '',

    [Parameter()]
    [string]$KeyVaultName = '',

    [Parameter()]
    [string]$KeyVaultSecretName = 'bmdriver-password',

    [Parameter()]
    [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
    [string]$CloudProfile = 'commercial',

    [Parameter()]
    [string]$ClientExecutablePath = '',

    [Parameter()]
    [string]$ScenarioRunnerPath = '',

    [Parameter()]
    [string]$TaskName = 'AvdBenchmarkDriverSession',

    [Parameter()]
    [ValidateRange(1, 86400)]
    [int]$MaxWaitSeconds = 300,

    [Parameter()]
    [double]$SampleCpuPct = 0,

    [Parameter()]
    [double]$SampleGpuDecodePct = 0,

    [Parameter()]
    [double]$SampleAvailMemoryMiB = 8192,

    [Parameter()]
    [double]$SampleEgressMbps = 0,

    [Parameter()]
    [double]$SustainedBreachSeconds = 0,

    [Parameter()]
    [string]$TelemetryOutputPath = '',

    [Parameter()]
    [scriptblock]$KeyVaultSecretFetcher,

    [Parameter()]
    [scriptblock]$LocalAccountProvisioner,

    [Parameter()]
    [scriptblock]$RegistryWriter,

    [Parameter()]
    [scriptblock]$LsaSecretWriter,

    [Parameter()]
    [scriptblock]$SessionValidator,

    [Parameter()]
    [scriptblock]$TaskOperator,

    [Parameter()]
    [scriptblock]$JobProcessRunner
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:DriverSkuCatalog = @{
    'Standard_D4s_v5'         = @{ vcpu = 4; memoryGiB = 16; egressMbps = 12500; gpuDecode = $false }
    'Standard_D8s_v5'         = @{ vcpu = 8; memoryGiB = 32; egressMbps = 12500; gpuDecode = $false }
    'Standard_D4as_v6'        = @{ vcpu = 4; memoryGiB = 16; egressMbps = 12500; gpuDecode = $false }
    'Standard_D8as_v6'        = @{ vcpu = 8; memoryGiB = 32; egressMbps = 12500; gpuDecode = $false }
    'Standard_NV4ads_V710_v5' = @{ vcpu = 4; memoryGiB = 16; egressMbps = 4000;  gpuDecode = $true }
    'Standard_NV6ads_A10_v5'  = @{ vcpu = 6; memoryGiB = 55; egressMbps = 4000;  gpuDecode = $true }
}

$script:WinlogonRegistryPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'

function Initialize-DriverWin32Interop {
    if (-not ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop')) {
        return
    }
    if ('AvdDriverWin32.NativeMethods' -as [type]) {
        return
    }

    $csharp = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace AvdDriverWin32
{
    [StructLayout(LayoutKind.Sequential)]
    public struct FILETIME
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public FILETIME CreationTime;
        public FILETIME LastAccessTime;
        public FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct LSA_UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct LSA_OBJECT_ATTRIBUTES
    {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    public static class NativeMethods
    {
        public const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x0400;
        public const uint FILE_SHARE_READ = 0x00000001;
        public const uint FILE_SHARE_WRITE = 0x00000002;
        public const uint FILE_SHARE_DELETE = 0x00000004;
        public const uint OPEN_EXISTING = 3;
        public const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;

        public const uint POLICY_CREATE_SECRET = 0x00000020;
        public const uint DESKTOP_READOBJECTS = 0x0001;
        public const int UOI_NAME = 2;
        public const int JobObjectExtendedLimitInformation = 9;
        public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetFileInformationByHandle(
            IntPtr hFile,
            out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern uint LsaOpenPolicy(
            IntPtr SystemName,
            ref LSA_OBJECT_ATTRIBUTES ObjectAttributes,
            uint DesiredAccess,
            out IntPtr PolicyHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern uint LsaStorePrivateData(
            IntPtr PolicyHandle,
            ref LSA_UNICODE_STRING KeyName,
            ref LSA_UNICODE_STRING PrivateData);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern uint LsaStorePrivateData(
            IntPtr PolicyHandle,
            ref LSA_UNICODE_STRING KeyName,
            IntPtr PrivateData);

        [DllImport("advapi32.dll")]
        public static extern uint LsaClose(IntPtr ObjectHandle);

        [DllImport("advapi32.dll")]
        public static extern uint LsaNtStatusToWinError(uint Status);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr OpenInputDesktop(uint dwFlags, [MarshalAs(UnmanagedType.Bool)] bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetUserObjectInformationW(
            IntPtr hObj,
            int nIndex,
            StringBuilder pvInfo,
            uint nLength,
            out uint lpnLengthNeeded);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetInformationJobObject(
            IntPtr hJob,
            int JobObjectInformationClass,
            IntPtr lpJobObjectInformation,
            uint cbJobObjectInformationLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);
    }
}
'@
    Add-Type -TypeDefinition $csharp -Language CSharp
}

function Assert-DriverSafePathNoReparse {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Path,

        [Parameter()]
        [string]$Purpose = 'DriverPath'
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "$Purpose cannot be empty."
    }

    foreach ($ch in $Path.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 0x20 -or ($code -ge 0x7F -and $code -le 0x9F)) {
            throw "$Purpose contains disallowed control characters."
        }
    }

    if ($Path.StartsWith('\\') -or $Path.StartsWith('//')) {
        throw "$Purpose rejects UNC or device paths: '$Path'."
    }
    if ($Path -match '\A\\\?\?\\' -or $Path -match '\A/dev(?:/|\z)' -or $Path -match '\A/proc(?:/|\z)') {
        throw "$Purpose rejects pseudo-filesystem or device paths: '$Path'."
    }

    $colonCheck = $Path
    if ($colonCheck -match '\A[A-Za-z]:(.*)$') {
        $colonCheck = $Matches[1]
    }
    if ($colonCheck.Contains(':')) {
        throw "$Purpose rejects alternate data streams or embedded colons: '$Path'."
    }

    $segments = $Path -split '[\\/]+'
    foreach ($seg in $segments) {
        if ($seg -eq '..' -or $seg -eq '.') {
            throw "$Purpose rejects relative traversal segment '$seg' in '$Path'."
        }
    }

    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $rootPart = [System.IO.Path]::GetPathRoot($fullPath)
    $relPart = $fullPath.Substring($rootPart.Length)
    $parts = @($relPart -split '[\\/]+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

    $probePath = $rootPart.TrimEnd('\', '/')
    if ($probePath -match '^[A-Za-z]:$') {
        $probePath = "$probePath\"
    } elseif ([string]::IsNullOrEmpty($probePath)) {
        $probePath = '/'
    }

    $canUseWin32 = ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop') -and ($null -ne ('AvdDriverWin32.NativeMethods' -as [type]))

    foreach ($part in $parts) {
        $probePath = if ($probePath.EndsWith('\') -or $probePath.EndsWith('/')) {
            "$probePath$part"
        } else {
            Join-Path $probePath $part
        }

        $item = Get-Item -LiteralPath $probePath -Force -ErrorAction SilentlyContinue
        if ($null -eq $item) {
            continue
        }

        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing reparse point / symlink / junction at '$probePath'."
        }

        if ($canUseWin32) {
            $flags = [AvdDriverWin32.NativeMethods]::FILE_FLAG_OPEN_REPARSE_POINT -bor [AvdDriverWin32.NativeMethods]::FILE_FLAG_BACKUP_SEMANTICS
            $share = [AvdDriverWin32.NativeMethods]::FILE_SHARE_READ -bor [AvdDriverWin32.NativeMethods]::FILE_SHARE_WRITE -bor [AvdDriverWin32.NativeMethods]::FILE_SHARE_DELETE
            $handle = [AvdDriverWin32.NativeMethods]::CreateFileW(
                $probePath,
                0,
                $share,
                [IntPtr]::Zero,
                [AvdDriverWin32.NativeMethods]::OPEN_EXISTING,
                $flags,
                [IntPtr]::Zero
            )
            if ($handle -eq [IntPtr]::new(-1)) {
                $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
                throw "Failed FILE_FLAG_OPEN_REPARSE_POINT check on '$probePath' (Win32 error $err)."
            }
            try {
                $info = New-Object AvdDriverWin32.BY_HANDLE_FILE_INFORMATION
                $ok = [AvdDriverWin32.NativeMethods]::GetFileInformationByHandle($handle, [ref]$info)
                if (-not $ok) {
                    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
                    throw "GetFileInformationByHandle failed on '$probePath' (Win32 error $err)."
                }
                if (($info.FileAttributes -band [AvdDriverWin32.NativeMethods]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0) {
                    throw "Refusing reparse point detected via FILE_FLAG_OPEN_REPARSE_POINT at '$probePath'."
                }
            } finally {
                [void][AvdDriverWin32.NativeMethods]::CloseHandle($handle)
            }
        }
    }

    return $fullPath
}

function Get-DriverKeyVaultSuffix {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Cloud
    )

    $profilesPath = Join-Path $PSScriptRoot '..' '..' 'contracts' 'cloud-profiles.json'
    if (Test-Path -LiteralPath $profilesPath -PathType Leaf) {
        $catalog = Get-Content -LiteralPath $profilesPath -Raw | ConvertFrom-Json -AsHashtable
        if ($catalog.ContainsKey('clouds') -and $catalog['clouds'].ContainsKey($Cloud)) {
            $suffix = [string]$catalog['clouds'][$Cloud]['keyVaultSuffix']
            if (-not [string]::IsNullOrWhiteSpace($suffix)) {
                return $suffix.TrimStart('.')
            }
        }
    }

    switch ($Cloud) {
        'commercial' { return 'vault.azure.net' }
        'usgov'      { return 'vault.usgovcloudapi.net' }
        'ussec'      { return 'vault.microsoft.scloud' }
        'usnat'      { return 'vault.eaglex.ic.gov' }
        default      { throw "Unsupported CloudProfile '$Cloud'." }
    }
}

function ConvertTo-DriverSecureString {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$PlainText
    )

    if ([string]::IsNullOrEmpty($PlainText)) {
        throw 'Retrieved Key Vault secret cannot be empty.'
    }
    $sec = [System.Security.SecureString]::new()
    foreach ($ch in $PlainText.ToCharArray()) {
        $sec.AppendChar($ch)
    }
    $sec.MakeReadOnly()
    return $sec
}

function Get-DriverSecretFromKeyVault {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$VaultName,
        [Parameter(Mandatory)][string]$SecretName,
        [Parameter(Mandatory)][string]$Cloud,
        [Parameter()][scriptblock]$Fetcher
    )

    if ($VaultName -notmatch '^[a-zA-Z0-9-]{3,24}$') {
        throw "Invalid KeyVaultName '$VaultName'. Expected 3..24 alphanumeric/hyphen characters."
    }
    if ($SecretName -notmatch '^[a-zA-Z0-9-]{1,127}$') {
        throw "Invalid KeyVaultSecretName '$SecretName'."
    }

    $kvSuffix = Get-DriverKeyVaultSuffix -Cloud $Cloud
    $secretUri = "https://${VaultName}.${kvSuffix}/secrets/${SecretName}?api-version=7.4"

    $rawSecret = $null
    if ($null -ne $Fetcher) {
        $rawSecret = & $Fetcher $VaultName $SecretName $kvSuffix $secretUri
    } else {
        $resourceUri = [System.Uri]::EscapeDataString("https://${kvSuffix}")
        $imdsUri = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=${resourceUri}"
        $tokenResponse = Invoke-RestMethod -Method Get -Uri $imdsUri -Headers @{ Metadata = 'true' } -TimeoutSec 15
        if ($null -eq $tokenResponse -or [string]::IsNullOrWhiteSpace([string]$tokenResponse.access_token)) {
            throw 'Managed Identity IMDS token response did not include an access_token.'
        }
        $secretResponse = Invoke-RestMethod -Method Get -Uri $secretUri -Headers @{
            Authorization = "Bearer $($tokenResponse.access_token)"
        } -TimeoutSec 15
        if ($null -eq $secretResponse -or [string]::IsNullOrWhiteSpace([string]$secretResponse.value)) {
            throw "Key Vault secret '$SecretName' returned an empty payload."
        }
        $rawSecret = $secretResponse.value
    }

    if ($rawSecret -is [System.Security.SecureString]) {
        return $rawSecret
    }
    return (ConvertTo-DriverSecureString -PlainText ([string]$rawSecret))
}

function Set-DriverProtectedDirectoryAcl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$DirectoryPath,
        [Parameter()][string]$ExtraFullControlSid = ''
    )

    if (-not ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop')) {
        return
    }

    $dirInfo = [System.IO.DirectoryInfo]::new($DirectoryPath)
    $acl = [System.IO.FileSystemAclExtensions]::GetAccessControl($dirInfo, [System.Security.AccessControl.AccessControlSections]::Access)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($existingRule in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        [void]$acl.RemoveAccessRuleSpecific($existingRule)
    }

    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None

    $systemSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)

    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($systemSid, 'FullControl', $inherit, $prop, 'Allow'))
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($adminSid, 'FullControl', $inherit, $prop, 'Allow'))

    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
    $isSystem = ($null -ne $identity.User -and $identity.User.Value -eq 'S-1-5-18')
    $isElevated = $isSystem -or $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isElevated -and $null -ne $identity.User) {
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($identity.User, 'FullControl', $inherit, $prop, 'Allow'))
    }

    if (-not [string]::IsNullOrWhiteSpace($ExtraFullControlSid)) {
        if ($ExtraFullControlSid -notmatch '^S-1-5-(?:\d+-){2,}\d+$') {
            throw "Invalid Windows SID format for per-SID isolation: '$ExtraFullControlSid'."
        }
        $driverSidObj = [System.Security.Principal.SecurityIdentifier]::new($ExtraFullControlSid)
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($driverSidObj, 'FullControl', $inherit, $prop, 'Allow'))
    }

    [System.IO.FileSystemAclExtensions]::SetAccessControl($dirInfo, $acl)
}

function Invoke-DriverLsaSecretOperation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SecretKey,
        [Parameter()][System.Security.SecureString]$SecretValue,
        [Parameter()][switch]$Clear,
        [Parameter()][scriptblock]$Writer
    )

    if ($null -ne $Writer) {
        if ($Clear) {
            & $Writer $SecretKey $null
        } else {
            $plainVal = if ($null -ne $SecretValue) {
                [System.Net.NetworkCredential]::new('', $SecretValue).Password
            } else {
                $null
            }
            & $Writer $SecretKey $plainVal
        }
        return
    }

    if (-not ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop')) {
        throw 'LsaStorePrivateData requires Windows or an injected -LsaSecretWriter.'
    }

    $objAttrs = New-Object AvdDriverWin32.LSA_OBJECT_ATTRIBUTES
    $objAttrs.Length = [System.Runtime.InteropServices.Marshal]::SizeOf([type][AvdDriverWin32.LSA_OBJECT_ATTRIBUTES])
    $policyHandle = [IntPtr]::Zero

    $status = [AvdDriverWin32.NativeMethods]::LsaOpenPolicy(
        [IntPtr]::Zero,
        [ref]$objAttrs,
        [AvdDriverWin32.NativeMethods]::POLICY_CREATE_SECRET,
        [ref]$policyHandle
    )
    if ($status -ne 0) {
        $winErr = [AvdDriverWin32.NativeMethods]::LsaNtStatusToWinError($status)
        throw "LsaOpenPolicy failed with NTSTATUS 0x$($status.ToString('X8')) (Win32 $winErr)."
    }

    $keyBuf = [IntPtr]::Zero
    $valBuf = [IntPtr]::Zero
    try {
        $keyBuf = [System.Runtime.InteropServices.Marshal]::StringToHGlobalUni($SecretKey)
        $keyStruct = New-Object AvdDriverWin32.LSA_UNICODE_STRING
        $keyByteLen = [uint16]($SecretKey.Length * 2)
        $keyStruct.Length = $keyByteLen
        $keyStruct.MaximumLength = [uint16]($keyByteLen + 2)
        $keyStruct.Buffer = $keyBuf

        if ($Clear) {
            $storeStatus = [AvdDriverWin32.NativeMethods]::LsaStorePrivateData($policyHandle, [ref]$keyStruct, [IntPtr]::Zero)
        } else {
            if ($null -eq $SecretValue) {
                throw 'SecretValue is required when storing an LSA private data secret.'
            }
            $valBuf = [System.Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($SecretValue)
            $valStruct = New-Object AvdDriverWin32.LSA_UNICODE_STRING
            $valByteLen = [uint16]($SecretValue.Length * 2)
            $valStruct.Length = $valByteLen
            $valStruct.MaximumLength = [uint16]($valByteLen + 2)
            $valStruct.Buffer = $valBuf
            $storeStatus = [AvdDriverWin32.NativeMethods]::LsaStorePrivateData($policyHandle, [ref]$keyStruct, [ref]$valStruct)
        }

        if ($storeStatus -ne 0) {
            $winErr = [AvdDriverWin32.NativeMethods]::LsaNtStatusToWinError($storeStatus)
            throw "LsaStorePrivateData failed for '$SecretKey' with NTSTATUS 0x$($storeStatus.ToString('X8')) (Win32 $winErr)."
        }
    } finally {
        if ($keyBuf -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::FreeHGlobal($keyBuf)
        }
        if ($valBuf -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($valBuf)
        }
        if ($policyHandle -ne [IntPtr]::Zero) {
            [void][AvdDriverWin32.NativeMethods]::LsaClose($policyHandle)
        }
    }
}

function Invoke-DriverProvisionLocalAccount {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][System.Security.SecureString]$Password,
        [Parameter()][scriptblock]$Provisioner
    )

    if ($null -ne $Provisioner) {
        $result = & $Provisioner $Username 'Ensure' $Password
        $candidateSid = ''
        if ($result -is [System.Collections.IDictionary]) {
            if ($result.Contains('Sid')) { $candidateSid = [string]$result['Sid'] }
            elseif ($result.Contains('sid')) { $candidateSid = [string]$result['sid'] }
        } elseif ($null -ne $result -and $result.PSObject.Properties['Sid']) {
            $candidateSid = [string]$result.Sid
        } elseif ($result -is [string]) {
            $candidateSid = $result
        }
        if ($candidateSid -match '^S-1-5-(?:\d+-){2,}\d+$') {
            return $candidateSid
        }
        return ''
    }

    $existing = Get-LocalUser -Name $Username -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        $userObj = New-LocalUser -Name $Username -Password $Password -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword -Description 'Ephemeral AVD benchmark driver session account'
    } else {
        Set-LocalUser -Name $Username -Password $Password -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword $true
        $userObj = $existing
    }

    if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) {
        $members = @(Get-LocalGroupMember -Group 'Users' -ErrorAction SilentlyContinue)
        $isMember = @($members | Where-Object { $_.SID -and $_.SID.Value -eq $userObj.SID.Value }).Count -gt 0
        if (-not $isMember) {
            Add-LocalGroupMember -Group 'Users' -Member $Username
        }
    }
    return [string]$userObj.SID.Value
}

function Set-DriverWinlogonRegistry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Values,
        [Parameter()][scriptblock]$Writer
    )

    if ($Values.ContainsKey('DefaultPassword')) {
        throw 'DefaultPassword must never be written to the Winlogon registry key; use LsaStorePrivateData.'
    }

    if ($null -ne $Writer) {
        & $Writer $script:WinlogonRegistryPath $Values
        return
    }

    if (-not (Test-Path -LiteralPath $script:WinlogonRegistryPath)) {
        throw "Winlogon registry key not found: $($script:WinlogonRegistryPath)"
    }
    foreach ($k in $Values.Keys) {
        $val = $Values[$k]
        $propType = if ($val -is [int]) { 'DWord' } else { 'String' }
        $null = New-ItemProperty -LiteralPath $script:WinlogonRegistryPath -Name $k -Value $val -PropertyType $propType -Force
    }
}

function Invoke-DriverPrepareScratch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ScratchPath,
        [Parameter(Mandatory)][string]$SecretsPath,
        [Parameter()][string]$Sid = ''
    )

    $safeSecrets = Assert-DriverSafePathNoReparse -Path $SecretsPath -Purpose 'SecretsRoot'
    if (-not (Test-Path -LiteralPath $safeSecrets -PathType Container)) {
        New-Item -ItemType Directory -Path $safeSecrets -Force | Out-Null
    }
    $safeSecrets = Assert-DriverSafePathNoReparse -Path $safeSecrets -Purpose 'SecretsRoot'
    Set-DriverProtectedDirectoryAcl -DirectoryPath $safeSecrets

    $safeScratch = Assert-DriverSafePathNoReparse -Path $ScratchPath -Purpose 'ScratchRoot'
    if (-not (Test-Path -LiteralPath $safeScratch -PathType Container)) {
        New-Item -ItemType Directory -Path $safeScratch -Force | Out-Null
    }
    $safeScratch = Assert-DriverSafePathNoReparse -Path $safeScratch -Purpose 'ScratchRoot'
    Set-DriverProtectedDirectoryAcl -DirectoryPath $safeScratch

    $sessionDir = ''
    if (-not [string]::IsNullOrWhiteSpace($Sid)) {
        if ($Sid -notmatch '^S-1-5-(?:\d+-){2,}\d+$') {
            throw "Invalid DriverSid '$Sid'. Expected Windows SID format S-1-5-..."
        }
        $candidate = Join-Path $safeScratch $Sid
        $sessionDir = Assert-DriverSafePathNoReparse -Path $candidate -Purpose 'DriverSidScratchDir'
        if (-not (Test-Path -LiteralPath $sessionDir -PathType Container)) {
            New-Item -ItemType Directory -Path $sessionDir -Force | Out-Null
        }
        $sessionDir = Assert-DriverSafePathNoReparse -Path $sessionDir -Purpose 'DriverSidScratchDir'
        Set-DriverProtectedDirectoryAcl -DirectoryPath $sessionDir -ExtraFullControlSid $Sid
    }

    return [pscustomobject]@{
        ScratchRoot       = $safeScratch
        SecretsRoot       = $safeSecrets
        PerSidScratchPath = $sessionDir
    }
}

function Test-DriverInteractiveSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$ExpectedSessionsPerVm,
        [Parameter()][scriptblock]$Validator
    )

    if ($ExpectedSessionsPerVm -ne 1) {
        throw "sessionsPerDriverVm must equal 1 (got $ExpectedSessionsPerVm)."
    }

    $sessionId = -1
    $desktopName = ''

    if ($null -ne $Validator) {
        $res = & $Validator
        if ($res -is [System.Collections.IDictionary]) {
            if ($res.Contains('SessionId')) { $sessionId = [int]$res['SessionId'] }
            elseif ($res.Contains('sessionId')) { $sessionId = [int]$res['sessionId'] }

            if ($res.Contains('InputDesktopName')) { $desktopName = [string]$res['InputDesktopName'] }
            elseif ($res.Contains('desktopName')) { $desktopName = [string]$res['desktopName'] }
        } else {
            if ($res.PSObject.Properties['SessionId']) { $sessionId = [int]$res.SessionId }
            if ($res.PSObject.Properties['InputDesktopName']) { $desktopName = [string]$res.InputDesktopName }
            elseif ($res.PSObject.Properties['desktopName']) { $desktopName = [string]$res.desktopName }
        }
    } else {
        $sessionId = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
        if ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop') {
            $hDesk = [AvdDriverWin32.NativeMethods]::OpenInputDesktop(0, $false, [AvdDriverWin32.NativeMethods]::DESKTOP_READOBJECTS)
            if ($hDesk -eq [IntPtr]::Zero) {
                $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
                throw "OpenInputDesktop failed (Win32 error $err); interactive console desktop unavailable."
            }
            try {
                $sb = [System.Text.StringBuilder]::new(256)
                [uint32]$needed = 0
                $ok = [AvdDriverWin32.NativeMethods]::GetUserObjectInformationW(
                    $hDesk,
                    [AvdDriverWin32.NativeMethods]::UOI_NAME,
                    $sb,
                    [uint32]$sb.Capacity,
                    [ref]$needed
                )
                if (-not $ok) {
                    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
                    throw "GetUserObjectInformationW failed (Win32 error $err)."
                }
                $desktopName = $sb.ToString()
            } finally {
                [void][AvdDriverWin32.NativeMethods]::CloseDesktop($hDesk)
            }
        }
    }

    if ($sessionId -le 0) {
        throw "Driver workload refused in non-interactive SessionId $sessionId (expected SessionId > 0)."
    }
    if ($desktopName -cne 'Default') {
        throw "Driver workload refused on input desktop '$desktopName' (expected OpenInputDesktop == 'Default')."
    }

    return [pscustomobject]@{
        SessionId           = $sessionId
        InputDesktopName    = $desktopName
        SessionsPerDriverVm = $ExpectedSessionsPerVm
        InteractiveVerified = $true
    }
}

function Invoke-DriverWithKillOnCloseJob {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$ExecutablePath,
        [Parameter()][string[]]$Arguments = @(),
        [Parameter()][int]$TimeoutSeconds = 300,
        [Parameter()][scriptblock]$Runner
    )

    $jobMeta = [ordered]@{
        jobLimitFlags  = '0x00002000'
        killOnJobClose = $true
        executablePath = $ExecutablePath
    }

    if ($null -ne $Runner) {
        $runResult = & $Runner $ExecutablePath $Arguments $TimeoutSeconds $jobMeta
        return [pscustomobject]@{
            ExitCode       = if ($null -ne $runResult -and $runResult.PSObject.Properties['ExitCode']) { [int]$runResult.ExitCode } else { 0 }
            KillOnJobClose = $true
            JobLimitFlags  = '0x00002000'
            Details        = $runResult
        }
    }

    if (-not ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop')) {
        throw 'Win32 Job Object execution requires Windows or an injected -JobProcessRunner.'
    }

    $safeExe = Assert-DriverSafePathNoReparse -Path $ExecutablePath -Purpose 'JobExecutablePath'
    if (-not (Test-Path -LiteralPath $safeExe -PathType Leaf)) {
        throw "Executable not found: $safeExe"
    }

    $hJob = [AvdDriverWin32.NativeMethods]::CreateJobObjectW([IntPtr]::Zero, $null)
    if ($hJob -eq [IntPtr]::Zero) {
        $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "CreateJobObjectW failed (Win32 error $err)."
    }

    $ptr = [IntPtr]::Zero
    $proc = $null
    try {
        $ext = New-Object AvdDriverWin32.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        $ext.BasicLimitInformation.LimitFlags = [AvdDriverWin32.NativeMethods]::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        $size = [System.Runtime.InteropServices.Marshal]::SizeOf([type][AvdDriverWin32.JOBOBJECT_EXTENDED_LIMIT_INFORMATION])
        $ptr = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($size)
        [System.Runtime.InteropServices.Marshal]::StructureToPtr($ext, $ptr, $false)

        $setOk = [AvdDriverWin32.NativeMethods]::SetInformationJobObject(
            $hJob,
            [AvdDriverWin32.NativeMethods]::JobObjectExtendedLimitInformation,
            $ptr,
            [uint32]$size
        )
        if (-not $setOk) {
            $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
            throw "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed (Win32 error $err)."
        }

        $psi = [System.Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $safeExe
        foreach ($arg in $Arguments) {
            [void]$psi.ArgumentList.Add($arg)
        }
        $psi.UseShellExecute = $false
        $proc = [System.Diagnostics.Process]::Start($psi)
        if ($null -eq $proc) {
            throw "Failed to start driver process '$safeExe'."
        }

        $assignOk = [AvdDriverWin32.NativeMethods]::AssignProcessToJobObject($hJob, $proc.Handle)
        if (-not $assignOk) {
            $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
            $proc.Kill($true)
            throw "AssignProcessToJobObject failed (Win32 error $err)."
        }

        $exited = $proc.WaitForExit($TimeoutSeconds * 1000)
        if (-not $exited) {
            throw "Driver process exceeded MaxWaitSeconds ($TimeoutSeconds s) and will be terminated on job close."
        }

        return [pscustomobject]@{
            ExitCode       = $proc.ExitCode
            KillOnJobClose = $true
            JobLimitFlags  = '0x00002000'
            Details        = [pscustomobject]@{ ProcessId = $proc.Id }
        }
    } finally {
        if ($null -ne $proc) { $proc.Dispose() }
        if ($ptr -ne [IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::FreeHGlobal($ptr) }
        [void][AvdDriverWin32.NativeMethods]::CloseHandle($hJob)
    }
}

function Invoke-DriverCheckSaturation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Sku,
        [Parameter(Mandatory)][int]$SessionsCount,
        [Parameter(Mandatory)][double]$CpuPct,
        [Parameter(Mandatory)][double]$GpuDecodePct,
        [Parameter(Mandatory)][double]$AvailMemoryMiB,
        [Parameter(Mandatory)][double]$EgressMbps,
        [Parameter(Mandatory)][double]$BreachSeconds,
        [Parameter()][string]$OutPath = ''
    )

    if (-not $script:DriverSkuCatalog.ContainsKey($Sku)) {
        throw "Unsupported DriverVmSku '$Sku'."
    }
    $spec = $script:DriverSkuCatalog[$Sku]
    $ramMiB = [double]$spec.memoryGiB * 1024.0
    $memFloorMiB = $ramMiB * 0.15
    $egressCap80Pct = [double]$spec.egressMbps * 0.80

    $reasons = [System.Collections.Generic.List[string]]::new()
    if ($CpuPct -ge 80.0) { $reasons.Add('driver-cpu-saturated') }
    if ($spec.gpuDecode -and $GpuDecodePct -ge 85.0) { $reasons.Add('driver-gpu-decode-saturated') }
    if ($AvailMemoryMiB -lt $memFloorMiB) { $reasons.Add('driver-memory-saturated') }
    if ($EgressMbps -ge $egressCap80Pct) { $reasons.Add('driver-egress-saturated') }

    $thresholdBreached = ($reasons.Count -gt 0)
    $driverSaturated = ($thresholdBreached -and $BreachSeconds -ge 30.0)

    $telemetry = [ordered]@{
        schema                 = 'avdbm-driver-saturation/v1'
        batchId                = $BatchId
        driverVmSku            = $Sku
        sessionsPerDriverVm    = $SessionsCount
        cpuPct                 = [Math]::Round($CpuPct, 2)
        gpuDecodePct           = [Math]::Round($GpuDecodePct, 2)
        availMemoryMiB         = [Math]::Round($AvailMemoryMiB, 2)
        egressMbps             = [Math]::Round($EgressMbps, 2)
        sustainedBreachSeconds = [Math]::Round($BreachSeconds, 2)
        thresholdBreached      = $thresholdBreached
        driverSaturated        = $driverSaturated
        reasons                = @($reasons)
    }

    if (-not [string]::IsNullOrWhiteSpace($OutPath)) {
        $safeOut = Assert-DriverSafePathNoReparse -Path $OutPath -Purpose 'TelemetryOutputPath'
        $parent = Split-Path -Parent $safeOut
        if (-not [string]::IsNullOrWhiteSpace($parent)) {
            $null = Assert-DriverSafePathNoReparse -Path $parent -Purpose 'TelemetryOutputParent'
            if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
                New-Item -ItemType Directory -Path $parent -Force | Out-Null
            }
        }
        $enc = [System.Text.UTF8Encoding]::new($false)
        [System.IO.File]::WriteAllText($safeOut, ($telemetry | ConvertTo-Json -Depth 6), $enc)
    }

    return [pscustomobject]$telemetry
}

function Get-DriverSessionProgressPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ScratchPath,
        [Parameter(Mandatory)][string]$Sid
    )

    if ([string]::IsNullOrWhiteSpace($Sid) -or $Sid -notmatch '^S-1-5-(?:\d+-){2,}\d+$') {
        throw "A valid Windows DriverSid (S-1-5-...) is required for per-SID scratch isolation."
    }
    $dir = Assert-DriverSafePathNoReparse -Path (Join-Path $ScratchPath $Sid) -Purpose 'DriverSidScratchDir'
    $file = Assert-DriverSafePathNoReparse -Path (Join-Path $dir 'driver-progress.jsonl') -Purpose 'ProgressJsonlPath'
    return $file
}

function Invoke-DriverRegisterTask {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][int]$SessionsCount,
        [Parameter(Mandatory)][int]$WaitSeconds,
        [Parameter(Mandatory)][string]$ScratchPath,
        [Parameter(Mandatory)][string]$Sid,
        [Parameter(Mandatory)][string]$PerSidPath,
        [Parameter()][string]$SecretsPath = '',
        [Parameter()][string]$Batch = '',
        [Parameter()][string]$ClientPath = '',
        [Parameter()][string]$RunnerPath = '',
        [Parameter()][scriptblock]$Operator
    )

    if ($Name -notmatch '^[A-Za-z0-9._-]{1,64}$') {
        throw "Invalid TaskName '$Name'."
    }
    if (-not [string]::IsNullOrWhiteSpace($ClientPath)) {
        $null = Assert-DriverSafePathNoReparse -Path $ClientPath -Purpose 'ClientExecutablePath'
    }
    if (-not [string]::IsNullOrWhiteSpace($RunnerPath)) {
        $null = Assert-DriverSafePathNoReparse -Path $RunnerPath -Purpose 'ScenarioRunnerPath'
    }

    $argParts = [System.Collections.Generic.List[string]]::new()
    $argParts.Add('-NoProfile')
    $argParts.Add('-NonInteractive')
    $argParts.Add("-File `"$PSCommandPath`"")
    $argParts.Add('-Action Start')
    $argParts.Add("-DriverSid `"$Sid`"")
    $argParts.Add("-ScratchRoot `"$ScratchPath`"")
    $argParts.Add("-TaskName `"$Name`"")
    $argParts.Add("-MaxWaitSeconds $WaitSeconds")
    if (-not [string]::IsNullOrWhiteSpace($SecretsPath)) {
        $argParts.Add("-SecretsRoot `"$SecretsPath`"")
    }
    if (-not [string]::IsNullOrWhiteSpace($RunnerPath)) {
        $argParts.Add("-ScenarioRunnerPath `"$RunnerPath`"")
    }
    if (-not [string]::IsNullOrWhiteSpace($ClientPath)) {
        $argParts.Add("-ClientExecutablePath `"$ClientPath`"")
    }
    if (-not [string]::IsNullOrWhiteSpace($Batch)) {
        $argParts.Add("-BatchId `"$Batch`"")
    }
    $actionArg = $argParts -join ' '

    $taskSpec = [ordered]@{
        taskName             = $Name
        user                 = $Username
        logonType            = 'Interactive'
        sessionsPerDriverVm  = $SessionsCount
        maxWaitSeconds       = $WaitSeconds
        clientExecutablePath = $ClientPath
        scenarioRunnerPath   = $RunnerPath
        perSidScratchPath    = $PerSidPath
        killOnJobClose       = $true
        actionTarget         = $PSCommandPath
        actionArgument       = $actionArg
    }

    if ($null -ne $Operator) {
        $opResult = & $Operator 'Register' $taskSpec
        return [pscustomobject]@{
            Action     = 'RegisterTask'
            TaskName   = $Name
            Registered = $true
            Details    = $opResult
        }
    }

    $pwshExe = Join-Path $PSHOME 'pwsh.exe'
    if (-not (Test-Path -LiteralPath $pwshExe -PathType Leaf)) {
        $pwshExe = 'pwsh.exe'
    }
    $schedAction = New-ScheduledTaskAction -Execute $pwshExe -Argument $actionArg
    $principal = New-ScheduledTaskPrincipal -UserId $Username -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds $WaitSeconds) -MultipleInstances IgnoreNew
    $null = Register-ScheduledTask -TaskName $Name -Action $schedAction -Principal $principal -Settings $settings -Force

    return [pscustomobject]@{
        Action     = 'RegisterTask'
        TaskName   = $Name
        Registered = $true
        Details    = $taskSpec
    }
}

Initialize-DriverWin32Interop

if ($SessionsPerDriverVm -ne 1) {
    throw "sessionsPerDriverVm invariant violated: expected 1, got $SessionsPerDriverVm."
}

switch ($Action) {
    'PrepareScratch' {
        return (Invoke-DriverPrepareScratch -ScratchPath $ScratchRoot -SecretsPath $SecretsRoot -Sid $DriverSid)
    }

    'ConfigureAutoLogon' {
        if ([string]::IsNullOrWhiteSpace($KeyVaultName) -and $null -eq $KeyVaultSecretFetcher) {
            throw 'KeyVaultName is required to retrieve bmdriver password via Managed Identity.'
        }
        $secretSecure = Get-DriverSecretFromKeyVault -VaultName $KeyVaultName -SecretName $KeyVaultSecretName -Cloud $CloudProfile -Fetcher $KeyVaultSecretFetcher
        $resolvedSid = Invoke-DriverProvisionLocalAccount -Username $LocalUsername -Password $secretSecure -Provisioner $LocalAccountProvisioner
        if ([string]::IsNullOrWhiteSpace($DriverSid)) {
            $DriverSid = $resolvedSid
        }
        $winlogonProps = @{
            AutoAdminLogon    = '1'
            DefaultUserName   = $LocalUsername
            DefaultDomainName = '.'
            AutoLogonCount    = [int]$AutoLogonCount
        }
        Set-DriverWinlogonRegistry -Values $winlogonProps -Writer $RegistryWriter
        Invoke-DriverLsaSecretOperation -SecretKey 'DefaultPassword' -SecretValue $secretSecure -Writer $LsaSecretWriter

        return [pscustomobject]@{
            Action              = 'ConfigureAutoLogon'
            LocalUsername       = $LocalUsername
            DriverSid           = $DriverSid
            AutoLogonCount      = $AutoLogonCount
            SessionsPerDriverVm = $SessionsPerDriverVm
            LsaSecretStored     = $true
        }
    }

    'RegisterTask' {
        $scratchInfo = Invoke-DriverPrepareScratch -ScratchPath $ScratchRoot -SecretsPath $SecretsRoot -Sid $DriverSid
        return (Invoke-DriverRegisterTask `
            -Name $TaskName `
            -Username $LocalUsername `
            -SessionsCount $SessionsPerDriverVm `
            -WaitSeconds $MaxWaitSeconds `
            -ScratchPath $ScratchRoot `
            -Sid $DriverSid `
            -PerSidPath $scratchInfo.PerSidScratchPath `
            -SecretsPath $SecretsRoot `
            -Batch $BatchId `
            -ClientPath $ClientExecutablePath `
            -RunnerPath $ScenarioRunnerPath `
            -Operator $TaskOperator)
    }

    'Start' {
        $sessionCheck = Test-DriverInteractiveSession -ExpectedSessionsPerVm $SessionsPerDriverVm -Validator $SessionValidator
        if ([string]::IsNullOrWhiteSpace($DriverSid) -or $DriverSid -notmatch '^S-1-5-(?:\d+-){2,}\d+$') {
            throw "A valid Windows DriverSid (S-1-5-...) is required for per-SID scratch isolation."
        }
        $perSidDir = Assert-DriverSafePathNoReparse -Path (Join-Path $ScratchRoot $DriverSid) -Purpose 'DriverSidScratchDir'
        if (-not (Test-Path -LiteralPath $perSidDir -PathType Container)) {
            New-Item -ItemType Directory -Path $perSidDir -Force | Out-Null
            $perSidDir = Assert-DriverSafePathNoReparse -Path $perSidDir -Purpose 'DriverSidScratchDir'
        }
        $scratchInfo = [pscustomobject]@{
            ScratchRoot       = $ScratchRoot
            SecretsRoot       = $SecretsRoot
            PerSidScratchPath = $perSidDir
        }
        $progressFile = Get-DriverSessionProgressPath -ScratchPath $ScratchRoot -Sid $DriverSid

        $jobExecTarget = if (-not [string]::IsNullOrWhiteSpace($ScenarioRunnerPath)) {
            $ScenarioRunnerPath
        } elseif (-not [string]::IsNullOrWhiteSpace($ClientExecutablePath)) {
            $ClientExecutablePath
        } else {
            ''
        }

        $jobResult = $null
        if (-not [string]::IsNullOrWhiteSpace($jobExecTarget) -or $null -ne $JobProcessRunner) {
            $argsList = @()
            if (-not [string]::IsNullOrWhiteSpace($ClientExecutablePath) -and $jobExecTarget -ne $ClientExecutablePath) {
                $null = Assert-DriverSafePathNoReparse -Path $ClientExecutablePath -Purpose 'ClientExecutablePath'
                $argsList = @('--client-path', $ClientExecutablePath, '--scratch-dir', $scratchInfo.PerSidScratchPath)
            } else {
                $argsList = @('--scratch-dir', $scratchInfo.PerSidScratchPath)
            }
            $jobResult = Invoke-DriverWithKillOnCloseJob -ExecutablePath $jobExecTarget -Arguments $argsList -TimeoutSeconds $MaxWaitSeconds -Runner $JobProcessRunner
        } elseif ($null -ne $TaskOperator) {
            $jobResult = & $TaskOperator 'Start' @{
                taskName          = $TaskName
                sessionId         = $sessionCheck.SessionId
                inputDesktopName  = $sessionCheck.InputDesktopName
                killOnJobClose    = $true
                perSidScratchPath = $scratchInfo.PerSidScratchPath
            }
        } else {
            $jobResult = Start-ScheduledTask -TaskName $TaskName
        }

        $record = ([ordered]@{
            schema              = 'avdbm-driver-progress/v1'
            batchId             = $BatchId
            phase               = 'started'
            sessionId           = $sessionCheck.SessionId
            inputDesktopName    = $sessionCheck.InputDesktopName
            sessionsPerDriverVm = $SessionsPerDriverVm
            killOnJobClose      = $true
            exitCode            = if ($null -ne $jobResult -and $jobResult.PSObject.Properties['ExitCode']) { [int]$jobResult.ExitCode } else { 0 }
        } | ConvertTo-Json -Compress)

        $enc = [System.Text.UTF8Encoding]::new($false)
        [System.IO.File]::AppendAllText($progressFile, $record + "`n", $enc)

        return [pscustomobject]@{
            Action           = 'Start'
            SessionVerified  = $true
            SessionId        = $sessionCheck.SessionId
            InputDesktopName = $sessionCheck.InputDesktopName
            KillOnJobClose   = $true
            ProgressPath     = $progressFile
            JobResult        = $jobResult
        }
    }

    'Poll' {
        $progressFile = Get-DriverSessionProgressPath -ScratchPath $ScratchRoot -Sid $DriverSid
        $taskState = if ($null -ne $TaskOperator) {
            & $TaskOperator 'Poll' @{ taskName = $TaskName; progressPath = $progressFile }
        } else {
            $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
            [pscustomobject]@{ State = [string]$t.State }
        }

        $records = @()
        if (Test-Path -LiteralPath $progressFile -PathType Leaf) {
            $null = Assert-DriverSafePathNoReparse -Path $progressFile -Purpose 'ProgressJsonlPath'
            $lines = Get-Content -LiteralPath $progressFile
            $records = @($lines | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_ | ConvertFrom-Json })
        }

        $sat = Invoke-DriverCheckSaturation -Sku $DriverVmSku -SessionsCount $SessionsPerDriverVm -CpuPct $SampleCpuPct -GpuDecodePct $SampleGpuDecodePct -AvailMemoryMiB $SampleAvailMemoryMiB -EgressMbps $SampleEgressMbps -BreachSeconds $SustainedBreachSeconds

        return [pscustomobject]@{
            Action          = 'Poll'
            TaskName        = $TaskName
            TaskState       = $taskState
            ProgressRecords = $records.Count
            DriverSaturated = $sat.driverSaturated
            Saturation      = $sat
        }
    }

    'Collect' {
        $progressFile = Get-DriverSessionProgressPath -ScratchPath $ScratchRoot -Sid $DriverSid
        $collectInfo = if ($null -ne $TaskOperator) {
            & $TaskOperator 'Collect' @{ taskName = $TaskName; progressPath = $progressFile }
        } else {
            $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
            $ti = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction Stop
            [pscustomobject]@{
                State          = [string]$t.State
                LastTaskResult = [int]$ti.LastTaskResult
            }
        }

        $records = @()
        if (Test-Path -LiteralPath $progressFile -PathType Leaf) {
            $null = Assert-DriverSafePathNoReparse -Path $progressFile -Purpose 'ProgressJsonlPath'
            $lines = Get-Content -LiteralPath $progressFile
            $records = @($lines | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_ | ConvertFrom-Json })
        }

        $sat = Invoke-DriverCheckSaturation -Sku $DriverVmSku -SessionsCount $SessionsPerDriverVm -CpuPct $SampleCpuPct -GpuDecodePct $SampleGpuDecodePct -AvailMemoryMiB $SampleAvailMemoryMiB -EgressMbps $SampleEgressMbps -BreachSeconds $SustainedBreachSeconds -OutPath $TelemetryOutputPath

        return [pscustomobject]@{
            Action          = 'Collect'
            TaskName        = $TaskName
            TaskStatus      = $collectInfo
            ProgressPath    = $progressFile
            ProgressRecords = $records
            DriverSaturated = $sat.driverSaturated
            Saturation      = $sat
        }
    }

    'CheckSaturation' {
        return (Invoke-DriverCheckSaturation -Sku $DriverVmSku -SessionsCount $SessionsPerDriverVm -CpuPct $SampleCpuPct -GpuDecodePct $SampleGpuDecodePct -AvailMemoryMiB $SampleAvailMemoryMiB -EgressMbps $SampleEgressMbps -BreachSeconds $SustainedBreachSeconds -OutPath $TelemetryOutputPath)
    }

    'Bootstrap' {
        if ([string]::IsNullOrWhiteSpace($KeyVaultName) -and $null -eq $KeyVaultSecretFetcher) {
            throw 'KeyVaultName is required for Bootstrap.'
        }
        $secretSecure = Get-DriverSecretFromKeyVault -VaultName $KeyVaultName -SecretName $KeyVaultSecretName -Cloud $CloudProfile -Fetcher $KeyVaultSecretFetcher
        $resolvedSid = Invoke-DriverProvisionLocalAccount -Username $LocalUsername -Password $secretSecure -Provisioner $LocalAccountProvisioner
        if ([string]::IsNullOrWhiteSpace($DriverSid)) {
            $DriverSid = $resolvedSid
        }
        $scratchInfo = Invoke-DriverPrepareScratch -ScratchPath $ScratchRoot -SecretsPath $SecretsRoot -Sid $DriverSid

        Set-DriverWinlogonRegistry -Values @{
            AutoAdminLogon    = '1'
            DefaultUserName   = $LocalUsername
            DefaultDomainName = '.'
            AutoLogonCount    = [int]$AutoLogonCount
        } -Writer $RegistryWriter

        Invoke-DriverLsaSecretOperation -SecretKey 'DefaultPassword' -SecretValue $secretSecure -Writer $LsaSecretWriter

        $taskRegistered = $false
        if ($null -ne $TaskOperator -or -not [string]::IsNullOrWhiteSpace($ClientExecutablePath) -or -not [string]::IsNullOrWhiteSpace($ScenarioRunnerPath)) {
            $null = Invoke-DriverRegisterTask `
                -Name $TaskName `
                -Username $LocalUsername `
                -SessionsCount $SessionsPerDriverVm `
                -WaitSeconds $MaxWaitSeconds `
                -ScratchPath $ScratchRoot `
                -Sid $DriverSid `
                -PerSidPath $scratchInfo.PerSidScratchPath `
                -SecretsPath $SecretsRoot `
                -Batch $BatchId `
                -ClientPath $ClientExecutablePath `
                -RunnerPath $ScenarioRunnerPath `
                -Operator $TaskOperator
            $taskRegistered = $true
        }

        return [pscustomobject]@{
            Action              = 'Bootstrap'
            BatchId             = $BatchId
            LocalUsername       = $LocalUsername
            DriverSid           = $DriverSid
            SessionsPerDriverVm = $SessionsPerDriverVm
            AutoLogonCount      = $AutoLogonCount
            LsaSecretStored     = $true
            ScratchRoot         = $scratchInfo.ScratchRoot
            SecretsRoot         = $scratchInfo.SecretsRoot
            PerSidScratchPath   = $scratchInfo.PerSidScratchPath
            TaskRegistered      = $taskRegistered
        }
    }

    'Cleanup' {
        Invoke-DriverLsaSecretOperation -SecretKey 'DefaultPassword' -Clear -Writer $LsaSecretWriter
        Set-DriverWinlogonRegistry -Values @{
            AutoAdminLogon = '0'
            AutoLogonCount = [int]0
        } -Writer $RegistryWriter

        if ($null -ne $TaskOperator) {
            $null = & $TaskOperator 'Cleanup' @{ taskName = $TaskName }
        } elseif (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
            $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
            if ($null -ne $existingTask) {
                Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
            }
        }

        if ($null -ne $LocalAccountProvisioner) {
            $null = & $LocalAccountProvisioner $LocalUsername 'Remove' $null
        } elseif (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
            $existingUser = Get-LocalUser -Name $LocalUsername -ErrorAction SilentlyContinue
            if ($null -ne $existingUser) {
                Remove-LocalUser -Name $LocalUsername
            }
        }

        foreach ($purgeTarget in @($ScratchRoot, $SecretsRoot)) {
            if ([string]::IsNullOrWhiteSpace($purgeTarget)) { continue }
            $targetItem = Get-Item -LiteralPath $purgeTarget -Force -ErrorAction SilentlyContinue
            if ($null -ne $targetItem) {
                $safePurge = Assert-DriverSafePathNoReparse -Path $purgeTarget -Purpose 'CleanupPurgeTarget'
                $descendants = @(Get-ChildItem -LiteralPath $safePurge -Recurse -Force -ErrorAction Stop)
                foreach ($desc in $descendants) {
                    $null = Assert-DriverSafePathNoReparse -Path $desc.FullName -Purpose 'CleanupDescendant'
                }
                Remove-Item -LiteralPath $safePurge -Recurse -Force
            }
        }

        return [pscustomobject]@{
            Action           = 'Cleanup'
            LocalUsername    = $LocalUsername
            LsaSecretCleared = $true
            AutoLogonReset   = $true
            ScratchPurged    = $true
        }
    }
}
