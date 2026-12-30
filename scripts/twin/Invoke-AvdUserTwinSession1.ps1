# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Manages the ephemeral Session 1 interactive Console AutoLogon lifecycle for Windows User Digital Twin Phase 2b.
.DESCRIPTION
    Strictly Windows PowerShell 5.1+ and PowerShell 7.2+ compatible, zero external module dependencies, strictly ASCII.
    Implements Prepare, Start, Poll, Collect, and Cleanup for a disposable non-admin avdbmuser interactive session:
      - Enforces pwsh.exe 7.2+ preflight BEFORE creating avdbmuser or modifying Winlogon/AutoLogon.
      - Uses CSPRNG >= 24-char password stored solely in LsaStorePrivateData (DefaultPassword), bounded AutoLogonCount = 1,
        and zero plaintext Winlogon DefaultPassword, immediately zeroing unmanaged/managed password buffers.
      - Protects %SystemDrive%\AvdBmTmp (Traverse + ReadAttributes for avdbmuser SID) and %SystemDrive%\AvdBmTmp\<SID>
        (FullControl for avdbmuser SID) while keeping %ProgramData%\AvdBenchmark\Secrets admin/SYSTEM-only.
      - Registers scheduled task AvdBm-UserTwin-Session1-<BatchId> (-LogonType Interactive -RunLevel Limited).
      - Enforces 300s logon timeout and 1500s workload timeout; reads avdbmuser-writable outputs only after full parent
        chain checks, FILE_FLAG_OPEN_REPARSE_POINT, nNumberOfLinks == 1, <= 1 MiB cap, schema validation, and leak scan.
      - Cleans up task, LSA secret, Winlogon/lock state, stray processes, local account, profile (with pre-delete
        reparse-point safety scan preventing traversal outside profile root), and scratch via Remove-SafeDirectory.
.PARAMETER Action
    Lifecycle action to execute: Prepare, Start, Poll, Collect, or Cleanup.
.PARAMETER BatchId
    Sandbox batch identifier matching ^[A-Za-z0-9-]{1,32}$.
.PARAMETER InstallRoot
    Installed avd-benchmark guest bundle directory. Defaults to %ProgramFiles%\AvdBenchmark.
.PARAMETER ScratchRoot
    Host-local scratch root outside FSLogix containers. Defaults to %SystemDrive%\AvdBmTmp.
.PARAMETER SecretsRoot
    Admin and SYSTEM only secrets/state directory. Defaults to %ProgramData%\AvdBenchmark\Secrets.
.PARAMETER OutputPath
    Optional destination JSON path where Collect writes the re-validated avd-benchmark-measured/v1 artifact.
.PARAMETER PwshPath
    Optional explicit path to pwsh.exe (7.2+) verified during Prepare before AutoLogon setup.
.PARAMETER TimelinePath
    Optional path to persona timeline JSON passed to Invoke-AvdUserTwinWorkload.ps1. Defaults to timeline.phase2b.json under InstallRoot.
.PARAMETER ProfileId
    Target C25 benchmark profile identifier passed to the scheduled workload task. Defaults to multisession-density.
.PARAMETER Persona
    User Digital Twin persona passed to the scheduled workload task. Defaults to medium.
.PARAMETER TargetDurationSec
    Steady-state OneShot duration in seconds passed to Invoke-AvdUserTwinWorkload.ps1. Defaults to 900.
.PARAMETER WarmupSeconds
    Excluded warmup duration in seconds passed to Invoke-AvdUserTwinWorkload.ps1. Defaults to 60.
.PARAMETER PerfMonSampleCount
    Number of concurrent PerfMon samples passed to Invoke-AvdUserTwinWorkload.ps1. Defaults to 31.
.PARAMETER PerfMonSampleIntervalMs
    PerfMon sampling interval in milliseconds passed to Invoke-AvdUserTwinWorkload.ps1. Defaults to 30000.
.PARAMETER LogonTimeoutSeconds
    Maximum wait timeout in seconds for interactive SessionId >= 1 logon during Start. Defaults to 300.
.PARAMETER WorkloadTimeoutSeconds
    Maximum wait timeout in seconds for scheduled workload completion during Poll. Defaults to 1500.
.PARAMETER ExpectedBrowserMajorVersion
    Optional expected Edge major version passed to Invoke-AvdUserTwinWorkload.ps1 (0 skips check).
.PARAMETER LocalUsername
    Disposable non-admin local session account name. Strictly restricted to avdbmuser.
.PARAMETER UserProfilesRoot
    Root directory containing local user profiles. Defaults to %SystemDrive%\Users.
.PARAMETER RejectProfileReparsePoints
    When set, fails closed instead of unlinking any reparse point/junction discovered inside the avdbmuser profile subtree during Cleanup.
.PARAMETER PwshVersionProber
    Optional dependency-injected scriptblock returning pwsh Path and Version for offline testing.
.PARAMETER LocalAccountProvisioner
    Optional dependency-injected scriptblock handling Ensure/Remove/GetSid for LocalUsername during offline testing.
.PARAMETER LsaSecretWriter
    Optional dependency-injected scriptblock storing or clearing LSA DefaultPassword for offline testing.
.PARAMETER RegistryOperator
    Optional dependency-injected scriptblock handling Get/Set/Remove registry values for offline testing.
.PARAMETER TaskOperator
    Optional dependency-injected scriptblock handling Register/Start/Poll/Cleanup scheduled task operations for offline testing.
.PARAMETER SessionValidator
    Optional dependency-injected scriptblock returning active session state (SessionId, InputDesktopName, Username) for offline testing.
.PARAMETER PreflightRunner
    Optional dependency-injected scriptblock running BrowserEdge offline preflight for offline testing.
.PARAMETER ProcessStopper
    Optional dependency-injected scriptblock stopping stray twin/browser processes during Cleanup for offline testing.
.PARAMETER ProfileDeleter
    Optional dependency-injected scriptblock deleting the user profile during Cleanup for offline testing.
.PARAMETER SleepHandler
    Optional dependency-injected scriptblock overriding Start-Sleep wait intervals during offline testing.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Prepare', 'Start', 'Poll', 'Collect', 'Cleanup')]
    [string]$Action,

    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9-]{1,32}$')]
    [string]$BatchId,

    [Parameter()]
    [string]$InstallRoot = "$env:ProgramFiles\AvdBenchmark",

    [Parameter()]
    [string]$ScratchRoot = "$env:SystemDrive\AvdBmTmp",

    [Parameter()]
    [string]$SecretsRoot = "$env:ProgramData\AvdBenchmark\Secrets",

    [Parameter()]
    [string]$OutputPath = '',

    [Parameter()]
    [string]$PwshPath = '',

    [Parameter()]
    [string]$TimelinePath = '',

    [Parameter()]
    [ValidateSet('multisession-density', 'host-logon-storm')]
    [string]$ProfileId = 'multisession-density',

    [Parameter()]
    [ValidateSet('light', 'medium', 'heavy', 'power')]
    [string]$Persona = 'medium',

    [Parameter()]
    [ValidateRange(1, 86400)]
    [int]$TargetDurationSec = 900,

    [Parameter()]
    [ValidateRange(0, 3600)]
    [int]$WarmupSeconds = 60,

    [Parameter()]
    [ValidateRange(1, 3600)]
    [int]$PerfMonSampleCount = 31,

    [Parameter()]
    [ValidateRange(100, 60000)]
    [int]$PerfMonSampleIntervalMs = 30000,

    [Parameter()]
    [ValidateRange(1, 3600)]
    [int]$LogonTimeoutSeconds = 300,

    [Parameter()]
    [ValidateRange(1, 14400)]
    [int]$WorkloadTimeoutSeconds = 1500,

    [Parameter()]
    [ValidateRange(0, 9999)]
    [int]$ExpectedBrowserMajorVersion = 0,

    [Parameter()]
    [ValidatePattern('^avdbmuser$')]
    [string]$LocalUsername = 'avdbmuser',

    [Parameter()]
    [string]$UserProfilesRoot = "$env:SystemDrive\Users",

    [Parameter()]
    [switch]$RejectProfileReparsePoints,

    [Parameter()]
    [scriptblock]$PwshVersionProber = $null,

    [Parameter()]
    [scriptblock]$LocalAccountProvisioner = $null,

    [Parameter()]
    [scriptblock]$LsaSecretWriter = $null,

    [Parameter()]
    [scriptblock]$RegistryOperator = $null,

    [Parameter()]
    [scriptblock]$TaskOperator = $null,

    [Parameter()]
    [scriptblock]$SessionValidator = $null,

    [Parameter()]
    [scriptblock]$PreflightRunner = $null,

    [Parameter()]
    [scriptblock]$ProcessStopper = $null,

    [Parameter()]
    [scriptblock]$ProfileDeleter = $null,

    [Parameter()]
    [scriptblock]$SleepHandler = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:MaxUntrustedReadBytes = 1048576
$script:TaskName = "AvdBm-UserTwin-Session1-$BatchId"
$script:WinlogonRegPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$script:SystemPolicyRegPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$script:DesktopPolicyRegPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop'
$script:BrowserPreflightUrl = 'https://mock.internal.example.com/'

function Test-IsWindowsPlatform {
    return ($PSVersionTable.PSEdition -eq 'Desktop') -or ($env:OS -eq 'Windows_NT')
}

function Initialize-Session1Win32 {
    if (-not (Test-IsWindowsPlatform)) { return $false }
    if ('AvdBmSession1.Win32' -as [type]) { return $true }

    $csharp = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AvdBmSession1 {
    [StructLayout(LayoutKind.Sequential)]
    public struct FILETIME {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct BY_HANDLE_FILE_INFORMATION {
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

    [StructLayout(LayoutKind.Sequential)]
    public struct LSA_UNICODE_STRING {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct LSA_OBJECT_ATTRIBUTES {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WTS_SESSION_INFOW {
        public uint SessionId;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pWinStationName;
        public int State;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WTSINFOEX_LEVEL1_W {
        public uint SessionId;
        public int SessionState;
        public uint SessionFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 33)]
        public string WinStationName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 21)]
        public string UserName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 18)]
        public string DomainName;
        public long LogonTime;
        public long ConnectTime;
        public long DisconnectTime;
        public long LastInputTime;
        public long CurrentTime;
        public uint IncomingBytes;
        public uint OutgoingBytes;
        public uint IncomingFrames;
        public uint OutgoingFrames;
        public uint IncomingCompressedBytes;
        public uint OutgoingCompressedBytes;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WTSINFOEXW {
        public uint Level;
        public WTSINFOEX_LEVEL1_W Data;
    }

    public static class Win32 {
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
        private const uint POLICY_CREATE_SECRET = 0x00000020;
        private const uint DESKTOP_READOBJECTS = 0x0001;
        private const int UOI_NAME = 2;
        private const int WTSUserName = 5;
        private const int WTSSessionInfoEx = 24;
        private const uint WTS_SESSIONSTATE_LOCK = 0;
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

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
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(
            IntPtr hFile,
            out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool RemoveDirectoryW(string lpPathName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeleteFileW(string lpFileName);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint LsaOpenPolicy(
            IntPtr SystemName,
            ref LSA_OBJECT_ATTRIBUTES ObjectAttributes,
            uint DesiredAccess,
            out IntPtr PolicyHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint LsaStorePrivateData(
            IntPtr PolicyHandle,
            ref LSA_UNICODE_STRING KeyName,
            ref LSA_UNICODE_STRING PrivateData);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint LsaStorePrivateData(
            IntPtr PolicyHandle,
            ref LSA_UNICODE_STRING KeyName,
            IntPtr PrivateData);

        [DllImport("advapi32.dll")]
        private static extern uint LsaClose(IntPtr ObjectHandle);

        [DllImport("advapi32.dll")]
        private static extern uint LsaNtStatusToWinError(uint Status);

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WTSEnumerateSessionsW(
            IntPtr hServer,
            uint Reserved,
            uint Version,
            out IntPtr ppSessionInfo,
            out uint pCount);

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WTSQuerySessionInformationW(
            IntPtr hServer,
            uint sessionId,
            int wtsInfoClass,
            out IntPtr ppBuffer,
            out uint pBytesReturned);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr pMemory);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WTSLogoffSession(IntPtr hServer, uint SessionId, [MarshalAs(UnmanagedType.Bool)] bool bWait);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint dwFlags, [MarshalAs(UnmanagedType.Bool)] bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetUserObjectInformationW(IntPtr hObj, int nIndex, StringBuilder pvInfo, uint nLength, out uint lpnLengthNeeded);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DeleteProfileW(string lpSidString, string lpProfilePath, string lpComputerName);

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
            } finally {
                CloseHandle(handle);
            }
        }

        public static string ReadUntrustedFileUtf8Safe(string path, int maxBytes) {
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
                    throw new InvalidOperationException("Refusing reparse point in untrusted path: " + path);
                }
                if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                    throw new InvalidOperationException("Expected regular file but found directory: " + path);
                }
                if (info.nNumberOfLinks != 1) {
                    throw new InvalidOperationException("Refusing file with nNumberOfLinks=" + info.nNumberOfLinks + " (expected 1): " + path);
                }
                ulong fileSize = (((ulong)info.nFileSizeHigh) << 32) | info.nFileSizeLow;
                if (fileSize == 0 || fileSize > (ulong)maxBytes) {
                    throw new InvalidOperationException("Untrusted file size " + fileSize + " bytes outside allowed 1.." + maxBytes + " byte cap: " + path);
                }
            } catch {
                CloseHandle(handle);
                throw;
            }

            using (var safeHandle = new SafeFileHandle(handle, true))
            using (var fs = new FileStream(safeHandle, FileAccess.Read)) {
                byte[] buf = new byte[maxBytes + 1];
                int total = 0;
                while (total < buf.Length) {
                    int read = fs.Read(buf, total, buf.Length - total);
                    if (read <= 0) break;
                    total += read;
                    if (total > maxBytes) {
                        throw new InvalidOperationException("Untrusted file exceeded " + maxBytes + " byte read cap: " + path);
                    }
                }
                if (total <= 0) {
                    throw new InvalidOperationException("Untrusted file is empty: " + path);
                }
                return Encoding.UTF8.GetString(buf, 0, total);
            }
        }

        public static void UnlinkReparseEntry(string path, bool isDirectory) {
            bool ok = isDirectory ? RemoveDirectoryW(path) : DeleteFileW(path);
            if (!ok) {
                int err = Marshal.GetLastWin32Error();
                throw new InvalidOperationException("Failed to unlink reparse entry (" + err + "): " + path);
            }
        }

        public static void StoreLsaSecret(string keyName, SecureString secretValue, bool clear) {
            var attrs = new LSA_OBJECT_ATTRIBUTES();
            attrs.Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES));
            IntPtr policyHandle = IntPtr.Zero;
            uint status = LsaOpenPolicy(IntPtr.Zero, ref attrs, POLICY_CREATE_SECRET, out policyHandle);
            if (status != 0) {
                uint winErr = LsaNtStatusToWinError(status);
                throw new InvalidOperationException("LsaOpenPolicy failed with NTSTATUS 0x" + status.ToString("X8") + " (Win32 " + winErr + ").");
            }
            IntPtr keyBuf = IntPtr.Zero;
            IntPtr valBuf = IntPtr.Zero;
            try {
                keyBuf = Marshal.StringToHGlobalUni(keyName);
                var keyStr = new LSA_UNICODE_STRING {
                    Length = (ushort)(keyName.Length * 2),
                    MaximumLength = (ushort)(keyName.Length * 2 + 2),
                    Buffer = keyBuf
                };
                uint storeStatus;
                if (clear) {
                    storeStatus = LsaStorePrivateData(policyHandle, ref keyStr, IntPtr.Zero);
                } else {
                    if (secretValue == null) throw new ArgumentNullException("secretValue");
                    valBuf = Marshal.SecureStringToGlobalAllocUnicode(secretValue);
                    var valStr = new LSA_UNICODE_STRING {
                        Length = (ushort)(secretValue.Length * 2),
                        MaximumLength = (ushort)(secretValue.Length * 2 + 2),
                        Buffer = valBuf
                    };
                    storeStatus = LsaStorePrivateData(policyHandle, ref keyStr, ref valStr);
                }
                if (storeStatus != 0) {
                    uint winErr = LsaNtStatusToWinError(storeStatus);
                    throw new InvalidOperationException("LsaStorePrivateData failed with NTSTATUS 0x" + storeStatus.ToString("X8") + " (Win32 " + winErr + ").");
                }
            } finally {
                if (keyBuf != IntPtr.Zero) Marshal.FreeHGlobal(keyBuf);
                if (valBuf != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(valBuf);
                if (policyHandle != IntPtr.Zero) LsaClose(policyHandle);
            }
        }

        public static string GetInputDesktopName() {
            IntPtr hDesk = OpenInputDesktop(0, false, DESKTOP_READOBJECTS);
            if (hDesk == IntPtr.Zero) {
                return string.Empty;
            }
            try {
                var sb = new StringBuilder(256);
                uint needed = 0;
                if (!GetUserObjectInformationW(hDesk, UOI_NAME, sb, (uint)(sb.Capacity * 2), out needed)) {
                    return string.Empty;
                }
                return sb.ToString();
            } finally {
                CloseDesktop(hDesk);
            }
        }

        public static string[] GetActiveSessionsForUser(string username) {
            var matches = new List<string>();
            IntPtr pSessions = IntPtr.Zero;
            uint count = 0;
            if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out pSessions, out count) || pSessions == IntPtr.Zero) {
                return matches.ToArray();
            }
            try {
                int structSize = Marshal.SizeOf(typeof(WTS_SESSION_INFOW));
                for (uint i = 0; i < count; i++) {
                    IntPtr ptr = new IntPtr(pSessions.ToInt64() + (long)i * structSize);
                    var info = (WTS_SESSION_INFOW)Marshal.PtrToStructure(ptr, typeof(WTS_SESSION_INFOW));
                    if (info.SessionId == 0 || info.State != 0) continue; // State 0 == WTSActive
                    IntPtr pUser = IntPtr.Zero;
                    uint uBytes = 0;
                    string foundUser = string.Empty;
                    if (WTSQuerySessionInformationW(IntPtr.Zero, info.SessionId, WTSUserName, out pUser, out uBytes) && pUser != IntPtr.Zero) {
                        try {
                            foundUser = Marshal.PtrToStringUni(pUser) ?? string.Empty;
                        } finally {
                            WTSFreeMemory(pUser);
                        }
                    }
                    if (!string.Equals(foundUser, username, StringComparison.OrdinalIgnoreCase)) continue;
                    bool locked = false;
                    IntPtr pEx = IntPtr.Zero;
                    uint exBytes = 0;
                    if (WTSQuerySessionInformationW(IntPtr.Zero, info.SessionId, WTSSessionInfoEx, out pEx, out exBytes) && pEx != IntPtr.Zero) {
                        try {
                            if (exBytes >= (uint)Marshal.SizeOf(typeof(WTSINFOEXW))) {
                                var ex = (WTSINFOEXW)Marshal.PtrToStructure(pEx, typeof(WTSINFOEXW));
                                if (ex.Level == 1 && ex.Data.SessionFlags == WTS_SESSIONSTATE_LOCK) {
                                    locked = true;
                                }
                            }
                        } finally {
                            WTSFreeMemory(pEx);
                        }
                    }
                    matches.Add(info.SessionId + "|" + (locked ? "Locked" : "Unlocked"));
                }
            } finally {
                WTSFreeMemory(pSessions);
            }
            return matches.ToArray();
        }

        public static void LogoffSession(uint sessionId) {
            WTSLogoffSession(IntPtr.Zero, sessionId, true);
        }
    }
}
'@
    Add-Type -TypeDefinition $csharp -Language CSharp -ErrorAction Stop | Out-Null
    return $true
}

function Assert-SafeDirectoryChain {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter()][string]$Label = 'Path',
        [Parameter()][switch]$AllowGetItemOnly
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
    $winReady = if (Test-IsWindowsPlatform) { Initialize-Session1Win32 } else { $false }
    foreach ($seg in ($rel -split '[\\/]+')) {
        if ([string]::IsNullOrEmpty($seg)) { continue }
        $cur = if ([string]::IsNullOrEmpty($cur)) { $seg } else { Join-Path $cur $seg }
        $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
        if ($null -ne $item) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing reparse point in $Label path chain: $cur"
            }
            if ($winReady -and (-not $AllowGetItemOnly)) {
                [AvdBmSession1.Win32]::AssertNotReparsePoint($cur)
            }
        }
    }
    return $full
}

function Read-UntrustedUserFileSafe {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter()][string]$Label = 'UntrustedUserFile',
        [Parameter()][int]$MaxBytes = 1048576
    )
    $safeFile = Assert-SafeDirectoryChain -Path $Path -Label $Label
    if (-not (Test-Path -LiteralPath $safeFile -PathType Leaf)) {
        throw "$Label not found: $safeFile"
    }
    if (Test-IsWindowsPlatform) {
        $null = Initialize-Session1Win32
        return [AvdBmSession1.Win32]::ReadUntrustedFileUtf8Safe($safeFile, $MaxBytes)
    }
    $item = Get-Item -LiteralPath $safeFile -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing reparse point in ${Label}: $safeFile"
    }
    if ($item.Length -le 0 -or $item.Length -gt $MaxBytes) {
        throw "Untrusted file size $($item.Length) bytes outside allowed 1..$MaxBytes byte cap: $safeFile"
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

function Set-ProtectedDirectoryAcl {
    param(
        [Parameter(Mandatory)][string]$DirectoryPath,
        [Parameter()][string]$ExtraFullControlSid = '',
        [Parameter()][string]$ExtraTraverseSid = ''
    )
    if (-not (Test-IsWindowsPlatform)) { return }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None

    $systemSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, 'FullControl', $inherit, $prop, 'Allow')))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($adminSid, 'FullControl', $inherit, $prop, 'Allow')))

    if (-not (Test-IsElevatedWindows)) {
        $curSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        if ($null -ne $curSid) {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($curSid, 'FullControl', $inherit, $prop, 'Allow')))
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($ExtraFullControlSid)) {
        if ($ExtraFullControlSid -notmatch '^S-1-5-(?:\d+-){2,}\d+$') {
            throw "Invalid Windows SID format for FullControl ACL: '$ExtraFullControlSid'."
        }
        $fullSid = New-Object System.Security.Principal.SecurityIdentifier($ExtraFullControlSid)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($fullSid, 'FullControl', $inherit, $prop, 'Allow')))
    }

    if (-not [string]::IsNullOrWhiteSpace($ExtraTraverseSid)) {
        if ($ExtraTraverseSid -notmatch '^S-1-5-(?:\d+-){2,}\d+$') {
            throw "Invalid Windows SID format for Traverse ACL: '$ExtraTraverseSid'."
        }
        $travSid = New-Object System.Security.Principal.SecurityIdentifier($ExtraTraverseSid)
        $travRights = [System.Security.AccessControl.FileSystemRights]::Traverse -bor [System.Security.AccessControl.FileSystemRights]::ReadAttributes
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($travSid, $travRights, [System.Security.AccessControl.InheritanceFlags]::None, [System.Security.AccessControl.PropagationFlags]::None, 'Allow')))
    }

    Set-DirectoryAclCompat -DirectoryPath $DirectoryPath -Acl $acl
}

function Get-SafeSubtreeDirectoriesNoReparse {
    param([Parameter(Mandatory)][string]$DirectoryPath)
    $rootItem = Get-Item -LiteralPath $DirectoryPath -Force -ErrorAction SilentlyContinue
    if ($null -eq $rootItem) { return @() }
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to traverse or delete reparse point: $DirectoryPath"
    }
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::Directory) -eq 0) { return @() }
    $dirs = New-Object System.Collections.Generic.List[string]
    $queue = New-Object System.Collections.Generic.Queue[string]
    $queue.Enqueue($rootItem.FullName)
    while ($queue.Count -gt 0) {
        $curDir = $queue.Dequeue()
        $dirs.Add($curDir)
        $di = New-Object System.IO.DirectoryInfo($curDir)
        foreach ($entry in $di.EnumerateFileSystemInfos()) {
            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing reparse point in subtree: $($entry.FullName)"
            }
            if (($entry.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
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
    if ($null -eq $rootItem) { return }
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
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
        if ($isAccessDenied -and (Test-IsWindowsPlatform) -and (-not (Test-IsElevatedWindows))) {
            $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
            $prop = [System.Security.AccessControl.PropagationFlags]::None
            $ownerAcl = New-Object System.Security.AccessControl.DirectorySecurity
            $ownerAcl.SetAccessRuleProtection($true, $false)
            $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            $ownerAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'FullControl', $inherit, $prop, 'Allow')))
            foreach ($dirToFix in $subtreeDirs) {
                $item = Get-Item -LiteralPath $dirToFix -Force
                if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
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

function Invoke-PreDeleteProfileReparseScan {
    param(
        [Parameter(Mandatory)][string]$ProfilePath,
        [Parameter()][string]$ExpectedProfilesRoot = '',
        [Parameter()][switch]$RejectOnReparse
    )
    $safeProfile = Assert-SafeDirectoryChain -Path $ProfilePath -Label 'UserProfilePath'
    if (-not [string]::IsNullOrWhiteSpace($ExpectedProfilesRoot)) {
        $safeRoot = Assert-SafeDirectoryChain -Path $ExpectedProfilesRoot -Label 'UserProfilesRoot'
        $prefix = $safeRoot.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
        if (-not $safeProfile.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing profile deletion outside UserProfilesRoot '$safeRoot': '$safeProfile'."
        }
    }
    $rootItem = Get-Item -LiteralPath $safeProfile -Force -ErrorAction SilentlyContinue
    if ($null -eq $rootItem) {
        return @()
    }
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing reparse point on profile root: $safeProfile"
    }

    $unlinked = New-Object System.Collections.Generic.List[string]
    $queue = New-Object System.Collections.Generic.Queue[string]
    $queue.Enqueue($safeProfile)
    $profilePrefix = $safeProfile.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar

    while ($queue.Count -gt 0) {
        $cur = $queue.Dequeue()
        $di = New-Object System.IO.DirectoryInfo($cur)
        foreach ($entry in $di.EnumerateFileSystemInfos()) {
            $entryFull = [System.IO.Path]::GetFullPath($entry.FullName)
            if (-not $entryFull.StartsWith($profilePrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Profile scan escaped profile root: $entryFull"
            }
            $isReparse = (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
            $isDir = (($entry.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0)
            if ($isReparse) {
                if ($RejectOnReparse) {
                    throw "Refusing profile reparse point/junction before DeleteProfileW: $entryFull"
                }
                # Unlink only the junction/symlink entry itself without recursing into or touching its target.
                if (Test-IsWindowsPlatform) {
                    $null = Initialize-Session1Win32
                    [AvdBmSession1.Win32]::UnlinkReparseEntry($entryFull, $isDir)
                } elseif ($isDir) {
                    [System.IO.Directory]::Delete($entryFull, $false)
                } else {
                    [System.IO.File]::Delete($entryFull)
                }
                $unlinked.Add($entryFull)
                continue
            }
            if ($isDir) {
                $queue.Enqueue($entryFull)
            }
        }
    }
    return @($unlinked.ToArray())
}

function Write-Utf8NoBomText {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Content
    )
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Format-Session1DiagText {
    param(
        [AllowNull()][string]$Text,
        [Parameter()][int]$MaxLength = 600
    )
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $s = $Text -replace '[\r\n]+', ' '
    $s = [regex]::Replace($s, '/subscriptions/[0-9a-fA-F-]{36}', '/subscriptions/<redacted>')
    $s = [regex]::Replace($s, '\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b', '<guid>')
    $s = [regex]::Replace($s, '\bS-1-5-(?:\d+-){2,}\d+\b', '<sid>')
    $s = [regex]::Replace($s, '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', '<email>')
    $s = [regex]::Replace($s, '\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b', '<ipv4>')
    $s = [regex]::Replace($s, '(?i)\b[A-Za-z]:\\[^\s"'']+', '<path>')
    $s = $s.Trim()
    if ($s.Length -gt $MaxLength) {
        $s = $s.Substring(0, $MaxLength)
    }
    return $s
}

function Assert-Session1TextNoLeaks {
    param(
        [Parameter(Mandatory)][string]$Text,
        [Parameter()][string]$Label = 'session1 measured output'
    )
    $leakPatterns = [ordered]@{
        'guid'               = '\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'
        'windows-sid'        = '\bS-1-5-(?:\d+-){2,}\d+\b'
        'email-upn'          = '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
        'ipv4'               = '\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
        'ipv6'               = '(?i)(?:(?<![A-Za-z0-9:])(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?![A-Za-z0-9:])|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4}|::1\b)'
        'unc-or-share'       = '(\\\\[A-Za-z0-9._-]+\\[^\s"]+|\.file\.core\.windows\.net)'
        'local-drive-path'   = '(?i)(?:\b[A-Za-z]:\\(?:Users|ProgramData|Program Files|Windows|AvdBmTmp|Temp)\\|[A-Za-z]:\\\\(?:Users|ProgramData|Program Files|Windows|AvdBmTmp|Temp)\\\\)'
        'sovereign-endpoint' = '\.(core\.usgovcloudapi\.net|core\.microsoft\.scloud|core\.eaglex\.ic\.gov|vault\.usgovcloudapi\.net|vault\.microsoft\.scloud|vault\.eaglex\.ic\.gov)\b'
        'azure-id'           = '/subscriptions/[0-9a-fA-F-]{36}'
        'bearer-token'       = '(\bBearer\s+[A-Za-z0-9._-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)'
        'banned-term'        = '(?i)\b(ai[-]brain|m[e]2)\b'
    }
    $hits = New-Object System.Collections.Generic.List[string]
    foreach ($name in $leakPatterns.Keys) {
        if ($Text -match $leakPatterns[$name]) {
            $hits.Add($name)
        }
    }
    $masked = $Text
    $masked = [regex]::Replace($masked, '"(?:manifestCommit|assessCommit|benchmarkCommit)"\s*:\s*"[0-9a-f]{40}"', '"__commit__":"masked"')
    $masked = [regex]::Replace($masked, '"(?:[A-Za-z0-9_]*[Ss]ha256)"\s*:\s*"[0-9a-f]{64}"', '"__sha256__":"masked"')
    $masked = [regex]::Replace($masked, '"runRecordRef"\s*:\s*"[a-z0-9-]+@[0-9a-f]{40}#[A-Za-z0-9_-]+"', '"__runref__":"masked"')
    if ($masked -match '(?<![0-9a-fA-F])(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?![0-9a-fA-F])') {
        $hits.Add('raw-thumbprint')
    }
    if ($hits.Count -gt 0) {
        throw "Fail-closed leak check rejected $Label (matched: $($hits -join ', '))."
    }
}

function Get-ObjProp {
    param(
        [Parameter(Mandatory)]$Obj,
        [Parameter(Mandatory)][string]$Name
    )
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) { return $Obj[$Name] }
        return $null
    }
    $p = $Obj.PSObject.Properties[$Name]
    if ($null -ne $p) { return $p.Value }
    return $null
}

function Resolve-Pwsh72Preflight {
    param(
        [string]$ExplicitPath,
        [scriptblock]$Prober
    )
    $resolvedPath = ''
    $rawVersion = ''

    if ($null -ne $Prober) {
        $probeRes = & $Prober $ExplicitPath
        if ($null -eq $probeRes) {
            throw 'pwsh.exe 7.2+ preflight failed: PwshVersionProber returned null.'
        }
        $resolvedPath = [string](Get-ObjProp -Obj $probeRes -Name 'Path')
        $rawVersion = [string](Get-ObjProp -Obj $probeRes -Name 'Version')
    } else {
        if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
            $safeExplicit = Assert-SafeDirectoryChain -Path $ExplicitPath -Label 'PwshPath' -AllowGetItemOnly
            if (-not (Test-Path -LiteralPath $safeExplicit -PathType Leaf)) {
                throw "pwsh.exe 7.2+ preflight failed: explicit -PwshPath not found: $safeExplicit"
            }
            $resolvedPath = $safeExplicit
        } else {
            $candidates = New-Object System.Collections.Generic.List[string]
            foreach ($cmdItem in @(Get-Command 'pwsh.exe' -CommandType Application -All -ErrorAction SilentlyContinue)) {
                if ($null -ne $cmdItem -and (-not [string]::IsNullOrWhiteSpace($cmdItem.Source))) {
                    $candidates.Add($cmdItem.Source)
                }
            }
            $pf7 = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
            if (Test-Path -LiteralPath $pf7 -PathType Leaf) {
                $candidates.Add($pf7)
            }
            foreach ($cand in $candidates) {
                try {
                    $safeCand = Assert-SafeDirectoryChain -Path $cand -Label 'PwshPath' -AllowGetItemOnly
                    if (Test-Path -LiteralPath $safeCand -PathType Leaf) {
                        $resolvedPath = $safeCand
                        break
                    }
                } catch {
                    continue
                }
            }
            if ([string]::IsNullOrWhiteSpace($resolvedPath)) {
                throw 'pwsh.exe 7.2+ preflight failed: no safe non-reparse pwsh.exe found in PATH and -PwshPath was not specified.'
            }
        }
        $verOut = (& $resolvedPath -NoLogo -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()' 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($verOut)) {
            throw "pwsh.exe 7.2+ preflight failed: unable to probe version from '$resolvedPath'."
        }
        $rawVersion = $verOut
    }

    if ([string]::IsNullOrWhiteSpace($resolvedPath)) {
        throw 'pwsh.exe 7.2+ preflight failed: resolved pwsh path is empty.'
    }
    $cleanVerStr = ($rawVersion -split '-', 2)[0].Trim()
    $parsedVer = $null
    if (-not [System.Version]::TryParse($cleanVerStr, [ref]$parsedVer)) {
        throw "pwsh.exe 7.2+ preflight failed: unparseable version '$rawVersion' at '$resolvedPath'."
    }
    if ($parsedVer -lt [System.Version]'7.2.0') {
        throw "pwsh.exe 7.2+ preflight failed: found version $parsedVer at '$resolvedPath', require >= 7.2.0."
    }
    return [pscustomobject]@{
        Path    = $resolvedPath
        Version = $parsedVer.ToString()
    }
}

function New-Session1CsprngSecurePassword {
    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'.ToCharArray()
    $lower = 'abcdefghijkmnopqrstuvwxyz'.ToCharArray()
    $digits = '23456789'.ToCharArray()
    $symbols = '!@#%^*()-_=+[]{}'.ToCharArray()
    $all = $upper + $lower + $digits + $symbols

    $length = 32
    $randBytes = New-Object byte[] ($length * 2)
    $chars = New-Object char[] $length
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $sec = New-Object System.Security.SecureString
    try {
        $rng.GetBytes($randBytes)
        # Ensure all 4 character classes appear in first 4 slots, then fill remaining from full set.
        $chars[0] = $upper[[int]$randBytes[0] % $upper.Length]
        $chars[1] = $lower[[int]$randBytes[1] % $lower.Length]
        $chars[2] = $digits[[int]$randBytes[2] % $digits.Length]
        $chars[3] = $symbols[[int]$randBytes[3] % $symbols.Length]
        for ($i = 4; $i -lt $length; $i++) {
            $chars[$i] = $all[[int]$randBytes[$i] % $all.Length]
        }
        # Fisher-Yates shuffle using remaining random bytes.
        for ($i = $length - 1; $i -gt 0; $i--) {
            $j = [int]$randBytes[$length + $i] % ($i + 1)
            $tmp = $chars[$i]
            $chars[$i] = $chars[$j]
            $chars[$j] = $tmp
        }
        foreach ($ch in $chars) {
            $sec.AppendChar($ch)
        }
        $sec.MakeReadOnly()
        return $sec
    } finally {
        [Array]::Clear($randBytes, 0, $randBytes.Length)
        [Array]::Clear($chars, 0, $chars.Length)
        $rng.Dispose()
    }
}

function Invoke-Session1LsaSecret {
    param(
        [Parameter(Mandatory)][string]$KeyName,
        [System.Security.SecureString]$SecretValue = $null,
        [switch]$Clear,
        [scriptblock]$Writer = $null
    )
    if ($null -ne $Writer) {
        if ($Clear) {
            & $Writer $KeyName $null
        } else {
            & $Writer $KeyName $SecretValue
        }
        return
    }
    if (-not (Test-IsWindowsPlatform)) {
        throw 'LsaStorePrivateData requires Windows or an injected -LsaSecretWriter.'
    }
    $null = Initialize-Session1Win32
    [AvdBmSession1.Win32]::StoreLsaSecret($KeyName, $SecretValue, $Clear.IsPresent)
}

function Set-Session1RegistryValues {
    param(
        [Parameter(Mandatory)][string]$RegPath,
        [Parameter(Mandatory)][hashtable]$Values,
        [scriptblock]$Operator = $null
    )
    if ($RegPath -eq $script:WinlogonRegPath -and $Values.ContainsKey('DefaultPassword') -and ($null -ne $Values['DefaultPassword'])) {
        throw 'DefaultPassword must never be written in plaintext to the Winlogon registry key; use LsaStorePrivateData.'
    }
    if ($null -ne $Operator) {
        & $Operator 'Set' $RegPath $Values
        return
    }
    if (-not (Test-Path -LiteralPath $RegPath)) {
        New-Item -Path $RegPath -Force | Out-Null
    }
    foreach ($k in $Values.Keys) {
        $v = $Values[$k]
        if ($null -eq $v) {
            Remove-ItemProperty -LiteralPath $RegPath -Name $k -ErrorAction SilentlyContinue
        } else {
            $pType = if ($v -is [int]) { 'DWord' } else { 'String' }
            $null = New-ItemProperty -LiteralPath $RegPath -Name $k -Value $v -PropertyType $pType -Force
        }
    }
}

function Get-Session1RegistrySnapshot {
    param(
        [Parameter(Mandatory)][string]$RegPath,
        [Parameter(Mandatory)][string[]]$Names,
        [scriptblock]$Operator = $null
    )
    if ($null -ne $Operator) {
        return (& $Operator 'Get' $RegPath $Names)
    }
    $snap = @{}
    $exists = Test-Path -LiteralPath $RegPath
    foreach ($n in $Names) {
        if ($exists) {
            $prop = Get-ItemProperty -LiteralPath $RegPath -Name $n -ErrorAction SilentlyContinue
            if ($null -ne $prop -and $null -ne $prop.PSObject.Properties[$n]) {
                $snap[$n] = $prop.$n
            } else {
                $snap[$n] = $null
            }
        } else {
            $snap[$n] = $null
        }
    }
    return $snap
}

function Invoke-Session1ProvisionLocalUser {
    param(
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][System.Security.SecureString]$Password,
        [scriptblock]$Provisioner = $null
    )
    if ($null -ne $Provisioner) {
        $res = & $Provisioner $Username 'Ensure' $Password
        $sid = [string](Get-ObjProp -Obj $res -Name 'Sid')
        if ([string]::IsNullOrWhiteSpace($sid)) {
            $sid = [string](Get-ObjProp -Obj $res -Name 'sid')
        }
        $isAdmin = Get-ObjProp -Obj $res -Name 'IsAdmin'
        if ($null -ne $isAdmin -and [bool]$isAdmin) {
            throw "Refusing administrative privileges on ephemeral session user '$Username'."
        }
        if ($sid -notmatch '^S-1-5-(?:\d+-){2,}\d+$') {
            throw "Provisioner returned invalid SID '$sid' for '$Username'."
        }
        return $sid
    }

    $existing = Get-LocalUser -Name $Username -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        $userObj = New-LocalUser -Name $Username -Password $Password -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword -Description 'Ephemeral AVD benchmark Phase 2b account'
    } else {
        Set-LocalUser -Name $Username -Password $Password -AccountNeverExpires -PasswordNeverExpires $true -UserMayChangePassword $false
        $userObj = $existing
    }
    $usersMembers = @(Get-LocalGroupMember -Group 'Users' -ErrorAction SilentlyContinue)
    if (@($usersMembers | Where-Object { $_.SID -and $_.SID.Value -eq $userObj.SID.Value }).Count -eq 0) {
        Add-LocalGroupMember -Group 'Users' -Member $Username
    }
    $perfMonGroup = Get-LocalGroup -SID 'S-1-5-32-558' -ErrorAction SilentlyContinue
    if ($null -ne $perfMonGroup) {
        $perfMembers = @(Get-LocalGroupMember -Group $perfMonGroup.Name -ErrorAction SilentlyContinue)
        if (@($perfMembers | Where-Object { $_.SID -and $_.SID.Value -eq $userObj.SID.Value }).Count -eq 0) {
            Add-LocalGroupMember -Group $perfMonGroup.Name -Member $Username
        }
    }
    $adminMembers = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue)
    if (@($adminMembers | Where-Object { $_.SID -and $_.SID.Value -eq $userObj.SID.Value }).Count -gt 0) {
        throw "Refusing administrative privileges on ephemeral session user '$Username'."
    }
    return [string]$userObj.SID.Value
}

function Assert-MeasuredArtifactValid {
    param([Parameter(Mandatory)]$MeasuredObj)
    $schemaVal = [string](Get-ObjProp -Obj $MeasuredObj -Name 'schema')
    if ($schemaVal -cne 'avd-benchmark-measured/v1') {
        throw "Invalid measured artifact schema '$schemaVal' (type=$($MeasuredObj.GetType().FullName), expected 'avd-benchmark-measured/v1')."
    }
    $profId = [string](Get-ObjProp -Obj $MeasuredObj -Name 'profileId')
    if (@('multisession-density', 'host-logon-storm') -notcontains $profId) {
        throw "Invalid measured artifact profileId '$profId'."
    }
    $mc = [string](Get-ObjProp -Obj $MeasuredObj -Name 'manifestCommit')
    if ($mc -cnotmatch '^[0-9a-f]{40}$') {
        throw "Invalid measured artifact manifestCommit '$mc'."
    }
    $wh = Get-ObjProp -Obj $MeasuredObj -Name 'windowHours'
    if ($null -eq $wh -or [double]$wh -le 0.0) {
        throw 'Measured artifact windowHours must be > 0.'
    }
    $gateVal = [string](Get-ObjProp -Obj $MeasuredObj -Name 'gate')
    if (@('pass', 'warn', 'fail', 'insufficient') -notcontains $gateVal) {
        throw "Invalid measured artifact gate '$gateVal'."
    }
    $ext = Get-ObjProp -Obj $MeasuredObj -Name 'extensions'
    $gen = if ($null -ne $ext) { Get-ObjProp -Obj $ext -Name 'generator' } else { $null }
    if ($null -eq $gen -or [string](Get-ObjProp -Obj $gen -Name 'kind') -cne 'user-twin') {
        throw "Measured artifact extensions.generator.kind must be 'user-twin'."
    }
    $metrics = Get-ObjProp -Obj $MeasuredObj -Name 'metrics'
    if ($null -eq $metrics) {
        throw 'Measured artifact missing metrics block.'
    }
    $act = Get-ObjProp -Obj $metrics -Name 'actionLatencyMs'
    if ($null -eq $act -or [int](Get-ObjProp -Obj $act -Name 'n') -lt 1) {
        throw 'Measured artifact missing valid metrics.actionLatencyMs distribution.'
    }
    $ti = Get-ObjProp -Obj $MeasuredObj -Name 'telemetryIntegrity'
    if ($null -eq $ti) {
        throw 'Measured artifact missing telemetryIntegrity.'
    }
}

function Wait-Session1ShellReady {
    param(
        [Parameter(Mandatory)][int]$SessionId,
        [int]$TimeoutSeconds = 30,
        [int]$SettleSeconds = 5,
        [scriptblock]$SleepHandler = $null
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $shells = @(Get-Process -Name 'explorer' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $SessionId })
        if ($shells.Count -gt 0) {
            if ($null -eq $SleepHandler -and $SettleSeconds -gt 0) {
                Start-Sleep -Seconds $SettleSeconds
            }
            return $true
        }
        if ($sw.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
            return $false
        }
        if ($null -ne $SleepHandler) {
            & $SleepHandler 2000
        } else {
            Start-Sleep -Seconds 2
        }
    }
}

function Assert-BrowserPreflightResultValid {
    param(
        [AllowNull()]$WdRes,
        [switch]$RequireSession1,
        [int]$Attempt = 1
    )
    if ($null -eq $WdRes) {
        throw 'BrowserEdge offline preflight failed: watchdog result was null.'
    }
    $exitVal = Get-ObjProp -Obj $WdRes -Name 'ExitCode'
    $exitCode = if ($null -ne $exitVal) { [int]$exitVal } else { -1 }
    $timedOut = [bool](Get-ObjProp -Obj $WdRes -Name 'TimedOut')
    $durVal = Get-ObjProp -Obj $WdRes -Name 'DurationMs'
    $durStr = if ($null -ne $durVal) { [string][Math]::Round([double]$durVal, 1) } else { 'n/a' }
    $stdoutStr = [string](Get-ObjProp -Obj $WdRes -Name 'Stdout')
    $stderrStr = [string](Get-ObjProp -Obj $WdRes -Name 'Stderr')
    if ($timedOut -or $exitCode -ne 0) {
        throw "BrowserEdge offline preflight failed (Attempt=$Attempt, ExitCode=$exitCode, TimedOut=$timedOut, DurationMs=$durStr): $stderrStr"
    }
    if ($stderrStr -match 'HandlerCrashed|"Code"\s*:\s*"HandlerCrashed"') {
        throw "BrowserEdge offline preflight failed closed on HandlerCrashed in stderr: $stderrStr"
    }
    if ($RequireSession1) {
        $sidVal = Get-ObjProp -Obj $WdRes -Name 'SessionId'
        $sidNum = if ($null -ne $sidVal) { [int]$sidVal } else { 0 }
        $jobUsed = [bool](Get-ObjProp -Obj $WdRes -Name 'JobObjectUsed')
        if ($sidNum -lt 1) {
            throw "BrowserEdge offline preflight failed: expected interactive SessionId >= 1 (got $sidNum)."
        }
        if (-not $jobUsed) {
            throw 'BrowserEdge offline preflight failed: expected JobObjectUsed == true.'
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($stdoutStr)) {
        $trimmedOut = $stdoutStr.Trim()
        if ($trimmedOut.StartsWith('{')) {
            $parsedOut = $null
            try {
                $parsedOut = $trimmedOut | ConvertFrom-Json -ErrorAction Stop
            } catch {
                throw "BrowserEdge offline preflight returned invalid JSON stdout: $($_.Exception.Message)"
            }
            $successProp = $parsedOut.PSObject.Properties['success']
            if ($null -ne $successProp -and ($successProp.Value -is [bool]) -and (-not $successProp.Value)) {
                throw "BrowserEdge offline preflight reported success=false: $trimmedOut"
            }
            $resultsProp = $parsedOut.PSObject.Properties['results']
            if ($null -ne $resultsProp) {
                $resVal = $resultsProp.Value
                if ($null -eq $resVal -or @($resVal).Count -eq 0) {
                    throw "BrowserEdge offline preflight returned empty results array: $trimmedOut"
                }
            }
        }
    }
}

$stateFilePath = Join-Path $SecretsRoot 'session1-state.json'

switch ($Action) {
    'Prepare' {
        # 1. Mandatory pwsh.exe 7.2+ preflight BEFORE creating avdbmuser or modifying AutoLogon/Winlogon.
        $pwshInfo = Resolve-Pwsh72Preflight -ExplicitPath $PwshPath -Prober $PwshVersionProber

        $safeInstall = Assert-SafeDirectoryChain -Path $InstallRoot -Label 'InstallRoot'
        $safeSecrets = Assert-SafeDirectoryChain -Path $SecretsRoot -Label 'SecretsRoot'
        $safeScratch = Assert-SafeDirectoryChain -Path $ScratchRoot -Label 'ScratchRoot'

        $manifestPath = Assert-SafeDirectoryChain -Path (Join-Path $safeInstall 'manifest.sha256.json') -Label 'ManifestPath'
        $workloadScript = Assert-SafeDirectoryChain -Path (Join-Path $safeInstall 'scripts\twin\Invoke-AvdUserTwinWorkload.ps1') -Label 'WorkloadScript'
        $twinExePath = Assert-SafeDirectoryChain -Path (Join-Path $safeInstall 'twin\ghosts.exe') -Label 'TwinBinaryPath'
        $resolvedTimeline = if (-not [string]::IsNullOrWhiteSpace($TimelinePath)) {
            Assert-SafeDirectoryChain -Path $TimelinePath -Label 'TimelinePath'
        } else {
            Assert-SafeDirectoryChain -Path (Join-Path $safeInstall 'templates\user-twin\timeline.phase2b.json') -Label 'TimelinePath'
        }

        if (-not (Test-Path -LiteralPath $safeSecrets -PathType Container)) {
            New-Item -ItemType Directory -Path $safeSecrets -Force | Out-Null
        }
        Set-ProtectedDirectoryAcl -DirectoryPath $safeSecrets

        $pwSecure = New-Session1CsprngSecurePassword
        try {
            $userSid = Invoke-Session1ProvisionLocalUser -Username $LocalUsername -Password $pwSecure -Provisioner $LocalAccountProvisioner
            Invoke-Session1LsaSecret -KeyName 'DefaultPassword' -SecretValue $pwSecure -Writer $LsaSecretWriter

            $priorWinlogon = Get-Session1RegistrySnapshot -RegPath $script:WinlogonRegPath -Names @('AutoAdminLogon', 'DefaultUserName', 'DefaultDomainName', 'AutoLogonCount') -Operator $RegistryOperator
            $priorSysPolicy = Get-Session1RegistrySnapshot -RegPath $script:SystemPolicyRegPath -Names @('DisableLockWorkstation') -Operator $RegistryOperator
            $priorDeskPolicy = Get-Session1RegistrySnapshot -RegPath $script:DesktopPolicyRegPath -Names @('ScreenSaveActive', 'ScreenSaverIsSecure') -Operator $RegistryOperator

            $stateObj = [ordered]@{
                schema              = 'avdbm-session1-state/v1'
                batchId             = $BatchId
                localUsername       = $LocalUsername
                userSid             = $userSid
                taskName            = $script:TaskName
                pwshPath            = $pwshInfo.Path
                pwshVersion         = $pwshInfo.Version
                priorWinlogon       = $priorWinlogon
                priorSystemPolicy   = $priorSysPolicy
                priorDesktopPolicy  = $priorDeskPolicy
            }
            Write-Utf8NoBomText -Path (Assert-SafeDirectoryChain -Path $stateFilePath -Label 'Session1StateFile') -Content ($stateObj | ConvertTo-Json -Depth 6)

            Set-Session1RegistryValues -RegPath $script:WinlogonRegPath -Values @{
                AutoAdminLogon    = '1'
                DefaultUserName   = $LocalUsername
                DefaultDomainName = '.'
                AutoLogonCount    = [int]1
            } -Operator $RegistryOperator

            Set-Session1RegistryValues -RegPath $script:SystemPolicyRegPath -Values @{
                DisableLockWorkstation = [int]1
            } -Operator $RegistryOperator

            Set-Session1RegistryValues -RegPath $script:DesktopPolicyRegPath -Values @{
                ScreenSaveActive    = '0'
                ScreenSaverIsSecure = '0'
            } -Operator $RegistryOperator

            if (-not (Test-Path -LiteralPath $safeScratch -PathType Container)) {
                New-Item -ItemType Directory -Path $safeScratch -Force | Out-Null
            }
            $perSidDir = Assert-SafeDirectoryChain -Path (Join-Path $safeScratch $userSid) -Label 'PerSidScratchDir'
            Set-ProtectedDirectoryAcl -DirectoryPath $safeScratch -ExtraTraverseSid $userSid
            if (-not (Test-Path -LiteralPath $perSidDir -PathType Container)) {
                New-Item -ItemType Directory -Path $perSidDir -Force | Out-Null
            }
            Set-ProtectedDirectoryAcl -DirectoryPath $perSidDir -ExtraFullControlSid $userSid

            $measuredDest = Join-Path $perSidDir 'measured.json'
            $statusDest = Join-Path $perSidDir 'session1-status.json'
            $taskArgParts = @(
                '-NoLogo',
                '-NoProfile',
                '-NonInteractive',
                '-File', "`"$workloadScript`"",
                '-ProfileId', $ProfileId,
                '-Persona', $Persona,
                '-ExecutionMode', 'OneShot',
                '-TwinBinaryPath', "`"$twinExePath`"",
                '-ManifestPath', "`"$manifestPath`"",
                '-TimelinePath', "`"$resolvedTimeline`"",
                '-SessionSid', $userSid,
                '-ScratchRoot', "`"$safeScratch`"",
                '-AllowBrowserHandlers',
                '-BrowserPreflightPassed',
                '-RequireUnlockedDesktop',
                '-EnableWin32InputProbe',
                '-TargetDurationSec', [string]$TargetDurationSec,
                '-WarmupSeconds', [string]$WarmupSeconds,
                '-PerfMonSampleCount', [string]$PerfMonSampleCount,
                '-PerfMonSampleIntervalMs', [string]$PerfMonSampleIntervalMs,
                '-ExpectedBrowserMajorVersion', [string]$ExpectedBrowserMajorVersion,
                '-OutputPath', "`"$measuredDest`"",
                '-StatusOutputPath', "`"$statusDest`""
            )
            $taskArgString = $taskArgParts -join ' '

            $taskSpec = [ordered]@{
                taskName  = $script:TaskName
                user      = $LocalUsername
                logonType = 'Interactive'
                runLevel  = 'Limited'
                execute   = $pwshInfo.Path
                arguments = $taskArgString
            }

            if ($null -ne $TaskOperator) {
                $null = & $TaskOperator 'Register' $taskSpec
            } else {
                $schedAction = New-ScheduledTaskAction -Execute $pwshInfo.Path -Argument $taskArgString
                $principal = New-ScheduledTaskPrincipal -UserId $LocalUsername -LogonType Interactive -RunLevel Limited
                $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds $WorkloadTimeoutSeconds) -MultipleInstances IgnoreNew
                $null = Register-ScheduledTask -TaskName $script:TaskName -Action $schedAction -Principal $principal -Settings $settings -Force
            }

            return [pscustomobject]@{
                Action           = 'Prepare'
                BatchId          = $BatchId
                LocalUsername    = $LocalUsername
                UserSid          = $userSid
                TaskName         = $script:TaskName
                PwshPath         = $pwshInfo.Path
                PwshVersion      = $pwshInfo.Version
                LsaSecretStored  = $true
                AutoLogonCount   = 1
                PerSidScratchDir = $perSidDir
                ManifestPath     = $manifestPath
            }
        } finally {
            $pwSecure.Dispose()
        }
    }

    'Start' {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $verifiedSessionId = 0
        $verifiedDesktop = ''

        while ($true) {
            if ($null -ne $SessionValidator) {
                $sRes = & $SessionValidator $LocalUsername
                if ($null -ne $sRes) {
                    $sidVal = [int](Get-ObjProp -Obj $sRes -Name 'SessionId')
                    $deskVal = [string](Get-ObjProp -Obj $sRes -Name 'InputDesktopName')
                    $uVal = [string](Get-ObjProp -Obj $sRes -Name 'Username')
                    if ($sidVal -ge 1 -and $deskVal -ceq 'Default' -and ([string]::IsNullOrWhiteSpace($uVal) -or $uVal -ieq $LocalUsername)) {
                        $verifiedSessionId = $sidVal
                        $verifiedDesktop = $deskVal
                        break
                    }
                }
            } else {
                if (-not (Test-IsWindowsPlatform)) {
                    throw 'Start requires Windows or an injected -SessionValidator.'
                }
                $null = Initialize-Session1Win32
                $activeList = @([AvdBmSession1.Win32]::GetActiveSessionsForUser($LocalUsername))
                $curProcSid = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
                foreach ($entry in $activeList) {
                    $parts = $entry -split '\|', 2
                    if ($parts.Count -eq 2 -and [int]$parts[0] -ge 1 -and $parts[1] -eq 'Unlocked') {
                        if ($curProcSid -eq 0 -or ([AvdBmSession1.Win32]::GetInputDesktopName() -ceq 'Default')) {
                            $verifiedSessionId = [int]$parts[0]
                            $verifiedDesktop = 'Default'
                            break
                        }
                    }
                }
                if ($verifiedSessionId -ge 1) { break }
            }

            if ($sw.Elapsed.TotalSeconds -ge $LogonTimeoutSeconds) {
                throw "Timed out after $LogonTimeoutSeconds s waiting for unlocked interactive SessionId >= 1 for '$LocalUsername'."
            }
            if ($null -ne $SleepHandler) {
                & $SleepHandler 2000
            } else {
                Start-Sleep -Seconds 2
            }
        }

        $safeInstall = Assert-SafeDirectoryChain -Path $InstallRoot -Label 'InstallRoot'
        $twinExePath = Assert-SafeDirectoryChain -Path (Join-Path $safeInstall 'twin\ghosts.exe') -Label 'TwinBinaryPath'
        $preArgs = @('--handle', 'browseredge', '--command', 'browse', '--arg', $script:BrowserPreflightUrl, '--json')
        $preflightAttempts = 1
        $preflightDurationMs = $null

        if ($null -ne $PreflightRunner) {
            $preRes = & $PreflightRunner $twinExePath $preArgs $verifiedSessionId
            $preExit = if ($null -ne $preRes -and $null -ne (Get-ObjProp -Obj $preRes -Name 'ExitCode')) { [int](Get-ObjProp -Obj $preRes -Name 'ExitCode') } else { 1 }
            $preOrphans = if ($null -ne $preRes -and $null -ne (Get-ObjProp -Obj $preRes -Name 'OrphanCount')) { [int](Get-ObjProp -Obj $preRes -Name 'OrphanCount') } else { 0 }
            if ($preExit -ne 0 -or $preOrphans -gt 0) {
                throw "BrowserEdge offline preflight failed (ExitCode=$preExit, OrphanCount=$preOrphans)."
            }
        } else {
            if (-not (Test-Path -LiteralPath $twinExePath -PathType Leaf)) {
                throw "Twin binary not found for preflight: $twinExePath"
            }
            $twinModule = Assert-SafeDirectoryChain -Path (Join-Path $safeInstall 'scripts\twin\AvdUserTwin.psm1') -Label 'AvdUserTwinModule'
            if (-not (Test-Path -LiteralPath $twinModule -PathType Leaf)) {
                $twinModule = Assert-SafeDirectoryChain -Path (Join-Path $PSScriptRoot 'AvdUserTwin.psm1') -Label 'AvdUserTwinModule'
            }
            $twinWorkDir = Split-Path -Parent $twinExePath
            $wdRes = $null
            $curProcSessionId = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
            $dispatchViaSession1 = ($null -eq $TaskOperator) -and (Test-IsWindowsPlatform) -and ($verifiedSessionId -ge 1) -and ($curProcSessionId -ne $verifiedSessionId)

            if ($dispatchViaSession1) {
                $null = Wait-Session1ShellReady -SessionId $verifiedSessionId -SleepHandler $SleepHandler

                $stRaw = Read-UntrustedUserFileSafe -Path $stateFilePath -Label 'Session1StateFile' -MaxBytes $script:MaxUntrustedReadBytes
                $stObj = $stRaw | ConvertFrom-Json
                $userSid = [string](Get-ObjProp -Obj $stObj -Name 'userSid')
                if ($userSid -notmatch '^S-1-5-(?:\d+-){2,}\d+$') {
                    throw "Invalid userSid '$userSid' in session1-state.json for BrowserEdge preflight."
                }
                $safeScratch = Assert-SafeDirectoryChain -Path $ScratchRoot -Label 'ScratchRoot'
                $perSidDir = Assert-SafeDirectoryChain -Path (Join-Path $safeScratch $userSid) -Label 'PerSidScratchDir'
                if (-not (Test-Path -LiteralPath $perSidDir -PathType Container)) {
                    throw "Per-SID scratch directory not found for BrowserEdge preflight: $perSidDir"
                }

                $candidatePwsh = $PwshPath
                if ([string]::IsNullOrWhiteSpace($candidatePwsh)) {
                    $savedPwsh = [string](Get-ObjProp -Obj $stObj -Name 'pwshPath')
                    if (-not [string]::IsNullOrWhiteSpace($savedPwsh)) {
                        $candidatePwsh = $savedPwsh
                    }
                }
                $preflightPwsh = Resolve-Pwsh72Preflight -ExplicitPath $candidatePwsh -Prober $PwshVersionProber
                $preTaskName = "AvdBm-UserTwin-Preflight-$BatchId"
                $preRunnerPath = Assert-SafeDirectoryChain -Path (Join-Path $perSidDir 'preflight-runner.ps1') -Label 'PreflightRunnerScript'
                $preOutPath = Assert-SafeDirectoryChain -Path (Join-Path $perSidDir 'preflight-result.json') -Label 'PreflightResultPath'

                $qMod = $twinModule.Replace("'", "''")
                $qExe = $twinExePath.Replace("'", "''")
                $qWd = $perSidDir.Replace("'", "''")
                $qTwinDir = $twinWorkDir.Replace("'", "''")
                $qUrl = $script:BrowserPreflightUrl.Replace("'", "''")
                $qOut = $preOutPath.Replace("'", "''")
                $preRunnerCode = @"
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
Import-Module '$qMod' -Force -ErrorAction Stop
`$r = Invoke-AvdUserTwinWatchdog ``
    -FilePath '$qExe' ``
    -ArgumentList @('--handle', 'browseredge', '--command', 'browse', '--arg', '$qUrl', '--json') ``
    -TimeoutSeconds 90 ``
    -WorkingDirectory '$qWd' ``
    -EnvironmentVariables @{ SE_OFFLINE = 'true'; SE_AVOID_STATS = 'true'; PATH = ('$qTwinDir;' + `$env:PATH) }
`$outText = if (`$null -ne `$r.Stdout) { [string]`$r.Stdout } else { '' }
if (`$outText.Length -gt 65536) { `$outText = `$outText.Substring(0, 65536) }
`$errText = if (`$null -ne `$r.Stderr) { [string]`$r.Stderr } else { '' }
if (`$errText.Length -gt 65536) { `$errText = `$errText.Substring(0, 65536) }
`$payload = [ordered]@{
    ExitCode      = [int]`$r.ExitCode
    TimedOut      = [bool]`$r.TimedOut
    StdinClosed   = [bool]`$r.StdinClosed
    DurationMs    = [double]`$r.DurationMs
    JobObjectUsed = [bool]`$r.JobObjectUsed
    JobKilled     = [bool]`$r.JobKilled
    SessionId     = [int][System.Diagnostics.Process]::GetCurrentProcess().SessionId
    Stdout        = `$outText
    Stderr        = `$errText
}
[System.IO.File]::WriteAllText('$qOut', (`$payload | ConvertTo-Json -Compress), [System.Text.UTF8Encoding]::new(`$false))
"@
                $maxPreflightAttempts = 2
                for ($preAttempt = 1; $preAttempt -le $maxPreflightAttempts; $preAttempt++) {
                    $wdRes = $null
                    try {
                        if (Test-Path -LiteralPath $preOutPath -PathType Leaf) {
                            Remove-Item -LiteralPath $preOutPath -Force
                        }
                        Write-Utf8NoBomText -Path $preRunnerPath -Content $preRunnerCode

                        $preAction = New-ScheduledTaskAction -Execute $preflightPwsh.Path -Argument "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -File `"$preRunnerPath`""
                        $prePrincipal = New-ScheduledTaskPrincipal -UserId $LocalUsername -LogonType Interactive -RunLevel Limited
                        $preSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 150) -MultipleInstances IgnoreNew
                        $null = Register-ScheduledTask -TaskName $preTaskName -Action $preAction -Principal $prePrincipal -Settings $preSettings -Force
                        Start-ScheduledTask -TaskName $preTaskName

                        $preSw = [System.Diagnostics.Stopwatch]::StartNew()
                        $preTaskResult = -1
                        while ($true) {
                            $pt = Get-ScheduledTask -TaskName $preTaskName -ErrorAction Stop
                            $pti = Get-ScheduledTaskInfo -TaskName $preTaskName -ErrorAction Stop
                            $ptState = [string]$pt.State
                            $preTaskResult = [int]$pti.LastTaskResult
                            if ($ptState -ne 'Running' -and $ptState -ne 'Queued') {
                                break
                            }
                            if ($preSw.Elapsed.TotalSeconds -ge 150) {
                                throw "BrowserEdge offline preflight task '$preTaskName' timed out after 150s."
                            }
                            if ($null -ne $SleepHandler) {
                                & $SleepHandler 1000
                            } else {
                                Start-Sleep -Seconds 1
                            }
                        }

                        if ($preTaskResult -ne 0) {
                            throw "BrowserEdge offline preflight task '$preTaskName' exited with LastTaskResult $preTaskResult."
                        }
                        $preRawJson = Read-UntrustedUserFileSafe -Path $preOutPath -Label 'PreflightResultJson' -MaxBytes $script:MaxUntrustedReadBytes
                        $wdRes = $preRawJson | ConvertFrom-Json
                    } finally {
                        $existingPre = Get-ScheduledTask -TaskName $preTaskName -ErrorAction SilentlyContinue
                        if ($null -ne $existingPre) {
                            Stop-ScheduledTask -TaskName $preTaskName -ErrorAction SilentlyContinue
                            Unregister-ScheduledTask -TaskName $preTaskName -Confirm:$false -ErrorAction SilentlyContinue
                        }
                        foreach ($tmpFile in @($preRunnerPath, $preOutPath)) {
                            if (Test-Path -LiteralPath $tmpFile -PathType Leaf) {
                                $item = Get-Item -LiteralPath $tmpFile -Force -ErrorAction SilentlyContinue
                                if ($null -ne $item -and (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0)) {
                                    Remove-Item -LiteralPath $tmpFile -Force -ErrorAction SilentlyContinue
                                }
                            }
                        }
                    }

                    $attemptOrphans = @(Get-Process -Name 'msedgedriver', 'msedge' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $verifiedSessionId })
                    if ($attemptOrphans.Count -gt 0) {
                        throw "BrowserEdge preflight left $($attemptOrphans.Count) orphan msedgedriver/msedge process(es) in SessionId $verifiedSessionId."
                    }

                    $wasTimedOut = ($null -ne $wdRes -and [bool](Get-ObjProp -Obj $wdRes -Name 'TimedOut'))
                    $preflightAttempts = $preAttempt
                    $preflightDurationMs = Get-ObjProp -Obj $wdRes -Name 'DurationMs'
                    if ($wasTimedOut -and $preAttempt -lt $maxPreflightAttempts) {
                        if ($null -ne $SleepHandler) {
                            & $SleepHandler 5000
                        } else {
                            Start-Sleep -Seconds 5
                        }
                        continue
                    }
                    break
                }

                Assert-BrowserPreflightResultValid -WdRes $wdRes -RequireSession1 -Attempt $preflightAttempts
            } else {
                if ($PSVersionTable.PSVersion.Major -ge 7) {
                    Import-Module $twinModule -Force -ErrorAction Stop
                    $wdRes = Invoke-AvdUserTwinWatchdog `
                        -FilePath $twinExePath `
                        -ArgumentList $preArgs `
                        -TimeoutSeconds 90 `
                        -WorkingDirectory $twinWorkDir `
                        -EnvironmentVariables @{ SE_OFFLINE = 'true'; SE_AVOID_STATS = 'true'; PATH = "$twinWorkDir;$($env:PATH)" }
                } else {
                    # Windows PowerShell 5.1 cannot import #requires -Version 7.2 AvdUserTwin.psm1; delegate preflight to pwsh 7.2+.
                    $candidatePwsh = $PwshPath
                    if ([string]::IsNullOrWhiteSpace($candidatePwsh) -and (Test-Path -LiteralPath $stateFilePath -PathType Leaf)) {
                        $stRaw = Read-UntrustedUserFileSafe -Path $stateFilePath -Label 'Session1StateFile' -MaxBytes $script:MaxUntrustedReadBytes
                        $stObj = $stRaw | ConvertFrom-Json
                        $savedPwsh = [string](Get-ObjProp -Obj $stObj -Name 'pwshPath')
                        if (-not [string]::IsNullOrWhiteSpace($savedPwsh)) {
                            $candidatePwsh = $savedPwsh
                        }
                    }
                    $pwshInfo = Resolve-Pwsh72Preflight -ExplicitPath $candidatePwsh -Prober $PwshVersionProber
                    $psi = New-Object System.Diagnostics.ProcessStartInfo
                    $psi.FileName = $pwshInfo.Path
                    $psi.UseShellExecute = $false
                    $psi.CreateNoWindow = $true
                    $psi.RedirectStandardInput = $true
                    $psi.RedirectStandardOutput = $true
                    $psi.RedirectStandardError = $true
                    $psi.WorkingDirectory = $twinWorkDir
                    $psi.EnvironmentVariables['AVDBM_MOD'] = $twinModule
                    $psi.EnvironmentVariables['AVDBM_EXE'] = $twinExePath
                    $psi.EnvironmentVariables['AVDBM_WD'] = $twinWorkDir
                    $psi.EnvironmentVariables['AVDBM_URL'] = $script:BrowserPreflightUrl
                    $pwshCmd = '$ErrorActionPreference=''Stop''; Import-Module $env:AVDBM_MOD -Force -ErrorAction Stop; $r = Invoke-AvdUserTwinWatchdog -FilePath $env:AVDBM_EXE -ArgumentList @(''--handle'',''browseredge'',''--command'',''browse'',''--arg'',$env:AVDBM_URL,''--json'') -TimeoutSeconds 90 -WorkingDirectory $env:AVDBM_WD -EnvironmentVariables @{ SE_OFFLINE = ''true''; SE_AVOID_STATS = ''true''; PATH = ($env:AVDBM_WD + '';'' + $env:PATH) }; $r | ConvertTo-Json -Compress'
                    $psi.Arguments = "-NoLogo -NoProfile -NonInteractive -Command `"$pwshCmd`""

                    $proc = New-Object System.Diagnostics.Process
                    $proc.StartInfo = $psi
                    try {
                        [void]$proc.Start()
                        $outTask = $proc.StandardOutput.ReadToEndAsync()
                        $errTask = $proc.StandardError.ReadToEndAsync()
                        $proc.StandardInput.Close()
                        if (-not $proc.WaitForExit(105000)) {
                            try { $proc.Kill() } catch { }
                            throw 'BrowserEdge offline preflight pwsh helper timed out after 105s.'
                        }
                        $outStr = if ($outTask.Wait(2000)) { $outTask.Result } else { '' }
                        $errStr = if ($errTask.Wait(2000)) { $errTask.Result } else { '' }
                        if ($proc.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($outStr)) {
                            throw "BrowserEdge offline preflight pwsh helper failed (ExitCode=$($proc.ExitCode)): $errStr $outStr"
                        }
                        $wdRes = $outStr.Trim() | ConvertFrom-Json
                    } finally {
                        $proc.Dispose()
                    }
                }

                $preflightDurationMs = Get-ObjProp -Obj $wdRes -Name 'DurationMs'
                Assert-BrowserPreflightResultValid -WdRes $wdRes -Attempt 1
            }

            $orphans = @(Get-Process -Name 'msedgedriver', 'msedge' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $verifiedSessionId })
            if ($orphans.Count -gt 0) {
                throw "BrowserEdge preflight left $($orphans.Count) orphan msedgedriver/msedge process(es) in SessionId $verifiedSessionId."
            }
        }

        if ($null -ne $TaskOperator) {
            $null = & $TaskOperator 'Start' @{ taskName = $script:TaskName; sessionId = $verifiedSessionId }
        } else {
            if (Test-Path -LiteralPath $stateFilePath -PathType Leaf) {
                $stRawClean = Read-UntrustedUserFileSafe -Path $stateFilePath -Label 'Session1StateFile' -MaxBytes $script:MaxUntrustedReadBytes
                $stObjClean = $stRawClean | ConvertFrom-Json
                $sidClean = [string](Get-ObjProp -Obj $stObjClean -Name 'userSid')
                if ($sidClean -match '^S-1-5-(?:\d+-){2,}\d+$') {
                    $safeScratchClean = Assert-SafeDirectoryChain -Path $ScratchRoot -Label 'ScratchRoot'
                    $staleStatus = Assert-SafeDirectoryChain -Path (Join-Path (Join-Path $safeScratchClean $sidClean) 'session1-status.json') -Label 'Session1StatusJson'
                    if (Test-Path -LiteralPath $staleStatus -PathType Leaf) {
                        $staleItem = Get-Item -LiteralPath $staleStatus -Force -ErrorAction SilentlyContinue
                        if ($null -ne $staleItem -and (($staleItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0)) {
                            Remove-Item -LiteralPath $staleStatus -Force -ErrorAction SilentlyContinue
                        }
                    }
                }
            }
            Start-ScheduledTask -TaskName $script:TaskName
        }

        return [pscustomobject]@{
            Action              = 'Start'
            BatchId             = $BatchId
            TaskName            = $script:TaskName
            SessionId           = $verifiedSessionId
            InputDesktopName    = $verifiedDesktop
            PreflightPassed     = $true
            PreflightAttempts   = $preflightAttempts
            PreflightDurationMs = $preflightDurationMs
        }
    }

    'Poll' {
        $safeSecrets = Assert-SafeDirectoryChain -Path $SecretsRoot -Label 'SecretsRoot'
        $stateObj = $null
        if (Test-Path -LiteralPath $stateFilePath -PathType Leaf) {
            $stateObj = (Read-UntrustedUserFileSafe -Path $stateFilePath -Label 'Session1StateFile' -MaxBytes $script:MaxUntrustedReadBytes) | ConvertFrom-Json
        }
        $userSid = if ($null -ne $stateObj) { [string](Get-ObjProp -Obj $stateObj -Name 'userSid') } else { '' }
        $safeScratch = Assert-SafeDirectoryChain -Path $ScratchRoot -Label 'ScratchRoot'
        $statusPath = if (-not [string]::IsNullOrWhiteSpace($userSid)) {
            Join-Path (Join-Path $safeScratch $userSid) 'session1-status.json'
        } else {
            ''
        }

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $finalState = ''
        $lastTaskResult = -1
        while ($true) {
            if ($null -ne $TaskOperator) {
                $tInfo = & $TaskOperator 'Poll' @{ taskName = $script:TaskName }
                $finalState = [string](Get-ObjProp -Obj $tInfo -Name 'State')
                $ltr = Get-ObjProp -Obj $tInfo -Name 'LastTaskResult'
                $lastTaskResult = if ($null -ne $ltr) { [int]$ltr } else { 0 }
            } else {
                $t = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction Stop
                $ti = Get-ScheduledTaskInfo -TaskName $script:TaskName -ErrorAction Stop
                $finalState = [string]$t.State
                $lastTaskResult = [int]$ti.LastTaskResult
            }

            if ($finalState -ne 'Running' -and $finalState -ne 'Queued') {
                break
            }
            if ($sw.Elapsed.TotalSeconds -ge $WorkloadTimeoutSeconds) {
                throw "Workload scheduled task '$($script:TaskName)' timed out after $WorkloadTimeoutSeconds s."
            }
            if ($null -ne $SleepHandler) {
                & $SleepHandler 5000
            } else {
                Start-Sleep -Seconds 5
            }
        }

        $statusPayload = $null
        if (-not [string]::IsNullOrWhiteSpace($statusPath) -and (Test-Path -LiteralPath $statusPath -PathType Leaf)) {
            $statusRaw = Read-UntrustedUserFileSafe -Path $statusPath -Label 'Session1StatusJson' -MaxBytes $script:MaxUntrustedReadBytes
            $statusPayload = $statusRaw | ConvertFrom-Json
        }

        if ($lastTaskResult -ne 0) {
            if ($null -ne $statusPayload) {
                $diagPhase = Format-Session1DiagText -Text ([string](Get-ObjProp -Obj $statusPayload -Name 'phase')) -MaxLength 64
                $diagSid = Get-ObjProp -Obj $statusPayload -Name 'sessionId'
                $diagErr = Format-Session1DiagText -Text ([string](Get-ObjProp -Obj $statusPayload -Name 'errorMessage')) -MaxLength 600
                $rawStackLines = ([string](Get-ObjProp -Obj $statusPayload -Name 'scriptStackTrace')) -split '[\r\n]+'
                $firstStack = if ($rawStackLines.Count -gt 0) { Format-Session1DiagText -Text $rawStackLines[0] -MaxLength 240 } else { '' }
                $diagParts = New-Object System.Collections.Generic.List[string]
                if (-not [string]::IsNullOrWhiteSpace($diagPhase)) { $diagParts.Add("phase=$diagPhase") }
                if ($null -ne $diagSid) { $diagParts.Add("sessionId=$diagSid") }
                if (-not [string]::IsNullOrWhiteSpace($diagErr)) { $diagParts.Add("error=$diagErr") }
                if (-not [string]::IsNullOrWhiteSpace($firstStack)) { $diagParts.Add("at=$firstStack") }
                $diagDetail = if ($diagParts.Count -gt 0) { $diagParts -join '; ' } else { 'statusFilePresent=true' }
                throw "Scheduled task '$($script:TaskName)' exited with non-zero LastTaskResult $lastTaskResult ($diagDetail)."
            }
            throw "Scheduled task '$($script:TaskName)' exited with non-zero LastTaskResult $lastTaskResult (statusFilePresent=false)."
        }

        return [pscustomobject]@{
            Action         = 'Poll'
            BatchId        = $BatchId
            TaskName       = $script:TaskName
            TaskState      = $finalState
            LastTaskResult = $lastTaskResult
            Status         = $statusPayload
        }
    }

    'Collect' {
        $safeSecrets = Assert-SafeDirectoryChain -Path $SecretsRoot -Label 'SecretsRoot'
        $stateRaw = Read-UntrustedUserFileSafe -Path $stateFilePath -Label 'Session1StateFile' -MaxBytes $script:MaxUntrustedReadBytes
        $stateObj = $stateRaw | ConvertFrom-Json
        $userSid = [string](Get-ObjProp -Obj $stateObj -Name 'userSid')
        if ($userSid -notmatch '^S-1-5-(?:\d+-){2,}\d+$') {
            throw "Invalid userSid '$userSid' in session1-state.json."
        }

        $safeScratch = Assert-SafeDirectoryChain -Path $ScratchRoot -Label 'ScratchRoot'
        $perSidDir = Assert-SafeDirectoryChain -Path (Join-Path $safeScratch $userSid) -Label 'PerSidScratchDir'
        $measuredSrc = Join-Path $perSidDir 'measured.json'

        $rawMeasured = Read-UntrustedUserFileSafe -Path $measuredSrc -Label 'Session1MeasuredJson' -MaxBytes $script:MaxUntrustedReadBytes
        Assert-Session1TextNoLeaks -Text $rawMeasured -Label 'session1 measured output'
        $measuredObj = $rawMeasured | ConvertFrom-Json
        Assert-MeasuredArtifactValid -MeasuredObj $measuredObj

        if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
            $safeOut = Assert-SafeDirectoryChain -Path $OutputPath -Label 'OutputPath'
            $outParent = Split-Path -Parent $safeOut
            if (-not [string]::IsNullOrWhiteSpace($outParent)) {
                $null = Assert-SafeDirectoryChain -Path $outParent -Label 'OutputParent'
                if (-not (Test-Path -LiteralPath $outParent -PathType Container)) {
                    New-Item -ItemType Directory -Path $outParent -Force | Out-Null
                }
            }
            Write-Utf8NoBomText -Path $safeOut -Content $rawMeasured
        }

        return $measuredObj
    }

    'Cleanup' {
        $cleanupErrors = New-Object System.Collections.Generic.List[string]
        $stateObj = $null
        if (Test-Path -LiteralPath $stateFilePath -PathType Leaf) {
            try {
                $stateRaw = Read-UntrustedUserFileSafe -Path $stateFilePath -Label 'Session1StateFile' -MaxBytes $script:MaxUntrustedReadBytes
                $stateObj = $stateRaw | ConvertFrom-Json
            } catch {
                $cleanupErrors.Add("state-read: $($_.Exception.Message)")
            }
        }

        # 1. Stop and unregister scheduled task.
        try {
            if ($null -ne $TaskOperator) {
                $null = & $TaskOperator 'Cleanup' @{ taskName = $script:TaskName }
            } elseif (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
                $t = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
                if ($null -ne $t) {
                    Stop-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
                    Unregister-ScheduledTask -TaskName $script:TaskName -Confirm:$false
                }
            }
        } catch {
            $cleanupErrors.Add("task-cleanup: $($_.Exception.Message)")
        }

        # 2. Clear LSA DefaultPassword secret.
        try {
            Invoke-Session1LsaSecret -KeyName 'DefaultPassword' -Clear -Writer $LsaSecretWriter
        } catch {
            $cleanupErrors.Add("lsa-clear: $($_.Exception.Message)")
        }

        # 3. Reset Winlogon keys and restore lock/screensaver policy state.
        try {
            Set-Session1RegistryValues -RegPath $script:WinlogonRegPath -Values @{
                AutoAdminLogon    = '0'
                DefaultUserName   = ''
                DefaultDomainName = ''
                AutoLogonCount    = [int]0
                DefaultPassword   = $null
            } -Operator $RegistryOperator

            $priorSys = if ($null -ne $stateObj) { Get-ObjProp -Obj $stateObj -Name 'priorSystemPolicy' } else { $null }
            $priorLockVal = if ($null -ne $priorSys) { Get-ObjProp -Obj $priorSys -Name 'DisableLockWorkstation' } else { $null }
            Set-Session1RegistryValues -RegPath $script:SystemPolicyRegPath -Values @{
                DisableLockWorkstation = $priorLockVal
            } -Operator $RegistryOperator

            $priorDesk = if ($null -ne $stateObj) { Get-ObjProp -Obj $stateObj -Name 'priorDesktopPolicy' } else { $null }
            Set-Session1RegistryValues -RegPath $script:DesktopPolicyRegPath -Values @{
                ScreenSaveActive    = if ($null -ne $priorDesk) { Get-ObjProp -Obj $priorDesk -Name 'ScreenSaveActive' } else { $null }
                ScreenSaverIsSecure = if ($null -ne $priorDesk) { Get-ObjProp -Obj $priorDesk -Name 'ScreenSaverIsSecure' } else { $null }
            } -Operator $RegistryOperator
        } catch {
            $cleanupErrors.Add("registry-restore: $($_.Exception.Message)")
        }

        # 4. Log off active avdbmuser sessions and stop stray processes.
        try {
            if ($null -ne $ProcessStopper) {
                $null = & $ProcessStopper $LocalUsername
            } else {
                if (Test-IsWindowsPlatform) {
                    $null = Initialize-Session1Win32
                    foreach ($entry in @([AvdBmSession1.Win32]::GetActiveSessionsForUser($LocalUsername))) {
                        $parts = $entry -split '\|', 2
                        if ($parts.Count -eq 2 -and [uint32]$parts[0] -ge 1) {
                            [AvdBmSession1.Win32]::LogoffSession([uint32]$parts[0])
                        }
                    }
                }
                foreach ($procName in @('ghosts', 'msedgedriver', 'msedge')) {
                    foreach ($p in @(Get-Process -Name $procName -ErrorAction SilentlyContinue)) {
                        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                    }
                }
            }
        } catch {
            $cleanupErrors.Add("process-stop: $($_.Exception.Message)")
        }

        # 5. Pre-delete reparse scan + delete local account and profile via Win32_UserProfile / DeleteProfileW.
        try {
            $targetSid = if ($null -ne $stateObj) { [string](Get-ObjProp -Obj $stateObj -Name 'userSid') } else { '' }
            if ($null -ne $LocalAccountProvisioner) {
                if ([string]::IsNullOrWhiteSpace($targetSid)) {
                    $sidOut = & $LocalAccountProvisioner $LocalUsername 'GetSid' $null
                    if ($null -ne $sidOut) {
                        $targetSid = [string](Get-ObjProp -Obj $sidOut -Name 'Sid')
                        if ([string]::IsNullOrWhiteSpace($targetSid)) { $targetSid = [string]$sidOut }
                    }
                }
            } elseif (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
                $u = Get-LocalUser -Name $LocalUsername -ErrorAction SilentlyContinue
                if ($null -ne $u) { $targetSid = [string]$u.SID.Value }
            }

            $candidateProfiles = New-Object System.Collections.Generic.List[string]
            if (-not [string]::IsNullOrWhiteSpace($UserProfilesRoot) -and (Test-Path -LiteralPath $UserProfilesRoot -PathType Container)) {
                $safeProfilesRoot = Assert-SafeDirectoryChain -Path $UserProfilesRoot -Label 'UserProfilesRoot'
                foreach ($dir in @(Get-ChildItem -LiteralPath $safeProfilesRoot -Directory -Force -ErrorAction SilentlyContinue)) {
                    if ($dir.Name -ieq $LocalUsername -or $dir.Name -like "$LocalUsername.*") {
                        $candidateProfiles.Add($dir.FullName)
                    }
                }
            }

            foreach ($profPath in $candidateProfiles) {
                $null = Invoke-PreDeleteProfileReparseScan `
                    -ProfilePath $profPath `
                    -ExpectedProfilesRoot $UserProfilesRoot `
                    -RejectOnReparse:$RejectProfileReparsePoints
            }

            if ($null -ne $ProfileDeleter) {
                $null = & $ProfileDeleter $targetSid $LocalUsername @($candidateProfiles)
            } elseif (Test-IsWindowsPlatform -and (-not [string]::IsNullOrWhiteSpace($targetSid)) -and ($targetSid -match '^S-1-5-(?:\d+-){2,}\d+$')) {
                $wmiProf = Get-CimInstance -ClassName Win32_UserProfile -Filter ("SID='{0}'" -f $targetSid) -ErrorAction SilentlyContinue
                if ($null -ne $wmiProf) {
                    $null = Remove-CimInstance -InputObject $wmiProf -ErrorAction Stop
                } else {
                    $null = Initialize-Session1Win32
                    $null = [AvdBmSession1.Win32]::DeleteProfileW($targetSid, $null, $null)
                }
            }

            if ($null -ne $LocalAccountProvisioner) {
                $null = & $LocalAccountProvisioner $LocalUsername 'Remove' $null
            } elseif (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
                $u = Get-LocalUser -Name $LocalUsername -ErrorAction SilentlyContinue
                if ($null -ne $u) {
                    Remove-LocalUser -Name $LocalUsername
                }
            }
        } catch {
            $cleanupErrors.Add("account-profile-delete: $($_.Exception.Message)")
        }

        # 6. Clean scratch and state file via reparse-safe Remove-SafeDirectory.
        try {
            if (-not [string]::IsNullOrWhiteSpace($ScratchRoot) -and (Test-Path -LiteralPath $ScratchRoot)) {
                Remove-SafeDirectory -DirectoryPath $ScratchRoot
            }
            if (Test-Path -LiteralPath $stateFilePath -PathType Leaf) {
                $safeState = Assert-SafeDirectoryChain -Path $stateFilePath -Label 'Session1StateFile'
                Remove-Item -LiteralPath $safeState -Force
            }
        } catch {
            $cleanupErrors.Add("scratch-cleanup: $($_.Exception.Message)")
        }

        # 7. Verify account absent, scheduled task absent, and Winlogon clean on real host.
        if ($null -eq $LocalAccountProvisioner -and (Get-Command Get-LocalUser -ErrorAction SilentlyContinue)) {
            if ($null -ne (Get-LocalUser -Name $LocalUsername -ErrorAction SilentlyContinue)) {
                $cleanupErrors.Add("verify-account: '$LocalUsername' still exists after cleanup.")
            }
        }
        if ($null -eq $TaskOperator -and (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            if ($null -ne (Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue)) {
                $cleanupErrors.Add("verify-task: '$($script:TaskName)' still registered after cleanup.")
            }
        }
        if ($null -eq $RegistryOperator -and (Test-Path -LiteralPath $script:WinlogonRegPath)) {
            $wlSnap = Get-Session1RegistrySnapshot -RegPath $script:WinlogonRegPath -Names @('AutoAdminLogon', 'DefaultPassword', 'AutoLogonCount')
            if ($wlSnap['AutoAdminLogon'] -eq '1') {
                $cleanupErrors.Add('verify-winlogon: AutoAdminLogon is still 1.')
            }
            if ($null -ne $wlSnap['DefaultPassword']) {
                $cleanupErrors.Add('verify-winlogon: plaintext DefaultPassword key present.')
            }
        }

        if ($cleanupErrors.Count -gt 0) {
            throw ("Session 1 cleanup failed with $($cleanupErrors.Count) error(s): " + ($cleanupErrors -join '; '))
        }

        return [pscustomobject]@{
            Action           = 'Cleanup'
            BatchId          = $BatchId
            LocalUsername    = $LocalUsername
            TaskName         = $script:TaskName
            LsaSecretCleared = $true
            AccountRemoved   = $true
            ScratchCleaned   = $true
        }
    }
}
