#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

Set-StrictMode -Version Latest

$script:TwinOfflineFalseSections = @('Sockets', 'Id', 'ClientUpdates', 'ClientResults', 'Survey')
$script:TwinAllowedConfigKeys = @('Sockets', 'Id', 'ClientUpdates', 'ClientResults', 'Survey', 'HealthIsEnabled', 'HandlersIsEnabled', 'Listener', 'Timeline')
$script:TwinAllowedPersonas = @('light', 'medium', 'heavy', 'power')
$script:TwinMitOnlyHandlers = @('Word', 'Excel', 'PowerPoint', 'LightWord', 'LightExcel', 'LightPowerPoint', 'BrowserEdge', 'PowerShell', 'Clicks', 'Print')
$script:TwinBrowserHandlers = @('BrowserEdge', 'BrowserChrome')
$script:TwinForbiddenHandlers = @('Outlook', 'Outlookv2', 'AutoItX')
$script:TwinNonOssBinaryPattern = '^(Interop\.)?(Redemption(64)?\.dll|AutoItX.*\.(dll|exe))$'
$script:TwinWebDriverPattern = '^(msedgedriver|chromedriver)\.exe$'

function Test-AvdUserTwinRelativePath {
    <#
    .SYNOPSIS
        Validates that a relative path is safe, non-absolute, and free of traversal segments.
    .DESCRIPTION
        Rejects empty values, leading slashes, drive letters, UNC prefixes, parent-directory segments, and disallowed characters.
    .PARAMETER RelativePath
        Relative file path string to validate.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$RelativePath
    )

    if ([string]::IsNullOrWhiteSpace($RelativePath)) { return $false }
    if ($RelativePath -match '^(\\\\|/|[A-Za-z]:)') { return $false }
    if ($RelativePath -match '(^|[\\/])\.\.([\\/]|$)') { return $false }
    return ($RelativePath -match '^[A-Za-z0-9._/\-\\]{1,128}$')
}

function Test-AvdUserTwinConfig {
    <#
    .SYNOPSIS
        Validates a standalone offline Ghosts.Client.Universal application.json object.
    .DESCRIPTION
        Enforces zero C2/update/survey/health hooks, Listener.Port == -1, HandlersIsEnabled == true,
        no unknown top-level properties, and a relative traversal-free Timeline.Location path.
    .PARAMETER Config
        Parsed JSON object or hashtable representing config/application.json.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        $Config
    )

    $errors = [System.Collections.Generic.List[string]]::new()
    if ($Config -is [System.Collections.IDictionary]) {
        $obj = [pscustomobject]$Config
    } else {
        $obj = $Config
    }

    $propNames = @($obj.PSObject.Properties.Name)
    foreach ($p in $propNames) {
        if ($script:TwinAllowedConfigKeys -notcontains $p) {
            $errors.Add("Unknown top-level config property: $p")
        }
    }

    foreach ($section in $script:TwinOfflineFalseSections) {
        if (-not $obj.PSObject.Properties[$section]) {
            $errors.Add("Missing required offline section: $section")
            continue
        }
        $val = $obj.$section
        $enabledProp = if ($val -is [System.Collections.IDictionary]) { $val['IsEnabled'] } elseif ($null -ne $val -and $val.PSObject.Properties['IsEnabled']) { $val.IsEnabled } else { $null }
        if ($null -eq $enabledProp -or ($enabledProp -isnot [bool]) -or ($enabledProp -ne $false)) {
            $errors.Add("$section.IsEnabled must be boolean false for standalone offline execution.")
        }
    }

    if (-not $obj.PSObject.Properties['HealthIsEnabled'] -or ($obj.HealthIsEnabled -isnot [bool]) -or ($obj.HealthIsEnabled -ne $false)) {
        $errors.Add('HealthIsEnabled must be boolean false.')
    }
    if (-not $obj.PSObject.Properties['HandlersIsEnabled'] -or ($obj.HandlersIsEnabled -isnot [bool]) -or ($obj.HandlersIsEnabled -ne $true)) {
        $errors.Add('HandlersIsEnabled must be boolean true.')
    }

    if (-not $obj.PSObject.Properties['Listener']) {
        $errors.Add('Missing Listener section.')
    } else {
        $listener = $obj.Listener
        $port = if ($listener -is [System.Collections.IDictionary]) { $listener['Port'] } elseif ($null -ne $listener -and $listener.PSObject.Properties['Port']) { $listener.Port } else { $null }
        if ($null -eq $port -or [int]$port -ne -1) {
            $errors.Add("Listener.Port must be -1 for offline mode (got '$port').")
        }
    }

    if (-not $obj.PSObject.Properties['Timeline']) {
        $errors.Add('Missing Timeline section.')
    } else {
        $timeline = $obj.Timeline
        $loc = if ($timeline -is [System.Collections.IDictionary]) { $timeline['Location'] } elseif ($null -ne $timeline -and $timeline.PSObject.Properties['Location']) { $timeline.Location } else { '' }
        if (-not (Test-AvdUserTwinRelativePath -RelativePath ([string]$loc))) {
            $errors.Add("Timeline.Location must be a safe relative path (got '$loc').")
        }
    }

    return [pscustomobject]@{
        IsValid = ($errors.Count -eq 0)
        Errors  = @($errors)
    }
}

function Test-AvdUserTwinTimeline {
    <#
    .SYNOPSIS
        Validates an MIT-only offline User Digital Twin persona timeline object.
    .DESCRIPTION
        Verifies schema version, persona enum, mit-only buildProfile, requiresEphemeralTwin flag,
        workingHours, cadence bounds, handler allowlist (blocking Outlook/Outlookv2/AutoItX),
        weightPct summing strictly to 100, browser pre-flight gating, and VNet-local mock URLs.
    .PARAMETER Timeline
        Parsed JSON object representing a persona timeline template.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        $Timeline
    )

    $errors = [System.Collections.Generic.List[string]]::new()
    if ($Timeline.schema -ne 'avd-user-twin-timeline/v1') {
        $errors.Add("Unsupported timeline schema: $($Timeline.schema)")
    }
    if ($script:TwinAllowedPersonas -notcontains $Timeline.persona) {
        $errors.Add("Unsupported persona: $($Timeline.persona)")
    }
    if ($Timeline.buildProfile -ne 'mit-only') {
        $errors.Add("buildProfile must be 'mit-only' (got '$($Timeline.buildProfile)').")
    }
    if ((-not $Timeline.PSObject.Properties['requiresEphemeralTwin']) -or ($Timeline.requiresEphemeralTwin -isnot [bool]) -or ($Timeline.requiresEphemeralTwin -ne $true)) {
        $errors.Add('requiresEphemeralTwin must be boolean true.')
    }
    if ((-not $Timeline.PSObject.Properties['fslogixSoakEnabled']) -or ($Timeline.fslogixSoakEnabled -isnot [bool])) {
        $errors.Add('fslogixSoakEnabled must be a boolean.')
    }

    if (-not $Timeline.PSObject.Properties['workingHours']) {
        $errors.Add('Missing workingHours block.')
    } else {
        $wh = $Timeline.workingHours
        if ([string]$wh.start -notmatch '^([01][0-9]|2[0-3]):[0-5][0-9]$') {
            $errors.Add("Invalid workingHours.start: $($wh.start)")
        }
        if ([string]$wh.end -notmatch '^([01][0-9]|2[0-3]):[0-5][0-9]$') {
            $errors.Add("Invalid workingHours.end: $($wh.end)")
        }
        if (($wh.ignoredInOneShotMode -isnot [bool]) -or ($wh.ignoredInOneShotMode -ne $true)) {
            $errors.Add('workingHours.ignoredInOneShotMode must be boolean true.')
        }
    }

    if (-not $Timeline.PSObject.Properties['cadence']) {
        $errors.Add('Missing cadence block.')
    } else {
        $cad = $Timeline.cadence
        if ([int]$cad.minIntervalSec -lt 1 -or [int]$cad.maxIntervalSec -lt [int]$cad.minIntervalSec) {
            $errors.Add("Invalid cadence interval bounds: $($cad.minIntervalSec)..$($cad.maxIntervalSec)")
        }
        if ([int]$cad.jitterPct -lt 0 -or [int]$cad.jitterPct -gt 50) {
            $errors.Add("cadence.jitterPct must be within 0..50 (got $($cad.jitterPct)).")
        }
    }

    $handlers = if ($Timeline.PSObject.Properties['handlers']) { @($Timeline.handlers) } else { @() }
    if ($handlers.Count -eq 0) {
        $errors.Add('handlers must contain at least one entry.')
    } else {
        $weightSum = 0
        foreach ($h in $handlers) {
            $name = [string]$h.handler
            if ($script:TwinForbiddenHandlers -contains $name) {
                $errors.Add("Disallowed non-OSS handler in MIT-only timeline: $name")
                continue
            }
            if ($script:TwinMitOnlyHandlers -notcontains $name) {
                $errors.Add("Unsupported handler: $name")
                continue
            }
            $weight = [int]$h.weightPct
            if ($weight -lt 1 -or $weight -gt 100) {
                $errors.Add("Handler '$name' weightPct out of range 1..100: $weight")
            }
            $weightSum += $weight
            if (-not $h.PSObject.Properties['commands'] -or @($h.commands).Count -eq 0) {
                $errors.Add("Handler '$name' must list at least one command.")
            }
            $isBrowser = ($script:TwinBrowserHandlers -contains $name)
            if ($isBrowser) {
                if ((-not $h.PSObject.Properties['requiresBrowserPreflight']) -or ($h.requiresBrowserPreflight -ne $true)) {
                    $errors.Add("Browser handler '$name' must set requiresBrowserPreflight to true.")
                }
                if (-not $h.PSObject.Properties['mockUrls'] -or @($h.mockUrls).Count -eq 0) {
                    $errors.Add("Browser handler '$name' must specify VNet-local mockUrls.")
                } else {
                    foreach ($u in @($h.mockUrls)) {
                        if ([string]$u -notmatch '^https://[a-z0-9-]+\.internal\.example\.com(?:/[A-Za-z0-9._/-]*)?$') {
                            $errors.Add("Browser handler '$name' URL is outside internal.example.com mock boundary: $u")
                        }
                    }
                }
            }
        }
        if ($weightSum -ne 100) {
            $errors.Add("Handler weightPct values must sum strictly to 100 (got $weightSum).")
        }
    }

    return [pscustomobject]@{
        IsValid = ($errors.Count -eq 0)
        Errors  = @($errors)
    }
}

function Test-AvdUserTwinManifestMitOnly {
    <#
    .SYNOPSIS
        Verifies an offline twin manifest contains only safe paths, valid SHA-256 hashes, and zero non-OSS binaries.
    .DESCRIPTION
        Rejects Redemption.dll, Redemption64.dll, AutoItX*.dll, and AutoItX*.exe.
        When -RequireWebDriver is specified, also requires a pre-staged msedgedriver.exe or chromedriver.exe entry.
    .PARAMETER Manifest
        Parsed manifest.sha256.json object containing a files array with path and sha256 entries.
    .PARAMETER RequireWebDriver
        When set, fails validation unless msedgedriver.exe or chromedriver.exe is included in the manifest.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        $Manifest,

        [Parameter()]
        [switch]$RequireWebDriver
    )

    $errors = [System.Collections.Generic.List[string]]::new()
    $files = if ($null -ne $Manifest -and $Manifest.PSObject.Properties['files']) { @($Manifest.files) } else { @() }
    if ($files.Count -eq 0) {
        return [pscustomobject]@{
            IsValid = $false
            Errors  = @('Manifest contains zero file entries.')
        }
    }

    $hasWebDriver = $false
    foreach ($entry in $files) {
        $rel = [string]$entry.path
        if (-not (Test-AvdUserTwinRelativePath -RelativePath $rel)) {
            $errors.Add("Unsafe manifest relative path: $rel")
            continue
        }
        if ([string]$entry.sha256 -notmatch '^[0-9a-fA-F]{64}$') {
            $errors.Add("Invalid SHA-256 digest format for $rel")
        }
        $leaf = Split-Path -Leaf $rel
        if ($leaf -match $script:TwinNonOssBinaryPattern) {
            $errors.Add("Non-OSS binary disallowed in MIT-only manifest: $leaf")
        }
        if ($leaf -match $script:TwinWebDriverPattern) {
            $hasWebDriver = $true
        }
    }

    if ($RequireWebDriver -and (-not $hasWebDriver)) {
        $errors.Add('Air-gapped browser manifest must pre-stage msedgedriver.exe or chromedriver.exe.')
    }

    return [pscustomobject]@{
        IsValid = ($errors.Count -eq 0)
        Errors  = @($errors)
    }
}

function Resolve-AvdUserTwinPaths {
    <#
    .SYNOPSIS
        Computes role-split per-session harness and optional FSLogix soak paths.
    .DESCRIPTION
        Places configs, logs, and stop.txt inside per-SID subfolders of ScratchRoot (outside FSLogix VHDX).
        Returns FslogixWorkDir only when -EnableFslogixSoak is explicitly set.
    .PARAMETER SessionSid
        Session SID or safe opaque token identifying the per-session scratch folder.
    .PARAMETER ScratchRoot
        Host-local scratch root outside FSLogix containers. Defaults to %SystemDrive%\AvdBmTmp.
    .PARAMETER LocalAppDataRoot
        Per-user LocalAppData root used only when -EnableFslogixSoak is set. Defaults to %LOCALAPPDATA%.
    .PARAMETER EnableFslogixSoak
        Opt-in switch enabling simulated user files under LocalAppDataRoot\AvdBenchmarkTwin.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$SessionSid,

        [Parameter()]
        [string]$ScratchRoot = "$env:SystemDrive\AvdBmTmp",

        [Parameter()]
        [string]$LocalAppDataRoot = $env:LOCALAPPDATA,

        [Parameter()]
        [switch]$EnableFslogixSoak
    )

    if ($SessionSid -notmatch '^[A-Za-z0-9._-]{3,64}$' -or $SessionSid -match '\.\.') {
        throw "Unsafe SessionSid token: $SessionSid"
    }

    $harnessDir = Join-Path $ScratchRoot $SessionSid
    $configDir = Join-Path $harnessDir 'config'
    $logDir = Join-Path $harnessDir 'logs'
    $fslogixDir = $null
    if ($EnableFslogixSoak) {
        if ([string]::IsNullOrWhiteSpace($LocalAppDataRoot)) {
            throw 'LocalAppDataRoot is required when -EnableFslogixSoak is enabled.'
        }
        $fslogixDir = Join-Path $LocalAppDataRoot 'AvdBenchmarkTwin'
    }

    return [pscustomobject]@{
        HarnessDir     = $harnessDir
        ConfigPath     = Join-Path $configDir 'application.json'
        TimelinePath   = Join-Path $configDir 'timeline.json'
        StopFilePath   = Join-Path $configDir 'stop.txt'
        LogDir         = $logDir
        FslogixWorkDir = $fslogixDir
    }
}

function Ensure-AvdUserTwinJobHelper {
    <#
    .SYNOPSIS
        Loads the minimal Win32 Job Object and CreateProcessW P/Invoke helpers on Windows hosts.
    .DESCRIPTION
        Provides CREATE_SUSPENDED process launch, fail-closed JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE assignment
        before ResumeThread, explicit TerminateJobObject, and pipe redirection.
    #>
    [CmdletBinding()]
    param()

    if (-not $IsWindows) { return $false }
    if ('AvdBenchmark.TwinWatchdogNative' -as [type]) { return $true }

    $code = @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace AvdBenchmark {
    public sealed class TwinJobObject : IDisposable {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(IntPtr hJob, int infoType, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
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
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        private const int JobObjectExtendedLimitInformation = 9;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;
        private IntPtr _handle;

        public TwinJobObject() {
            _handle = CreateJobObjectW(IntPtr.Zero, null);
            if (_handle == IntPtr.Zero) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateJobObjectW failed.");
            }
            var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            int length = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            IntPtr ptr = Marshal.AllocHGlobal(length);
            try {
                Marshal.StructureToPtr(info, ptr, false);
                if (!SetInformationJobObject(_handle, JobObjectExtendedLimitInformation, ptr, (uint)length)) {
                    int err = Marshal.GetLastWin32Error();
                    CloseHandle(_handle);
                    _handle = IntPtr.Zero;
                    throw new Win32Exception(err, "SetInformationJobObject(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) failed.");
                }
            } finally {
                Marshal.FreeHGlobal(ptr);
            }
        }

        public bool Assign(IntPtr processHandle) {
            if (_handle == IntPtr.Zero) return false;
            return AssignProcessToJobObject(_handle, processHandle);
        }

        public bool Terminate(uint exitCode) {
            if (_handle == IntPtr.Zero) return false;
            return TerminateJobObject(_handle, exitCode);
        }

        public void Dispose() {
            if (_handle != IntPtr.Zero) {
                CloseHandle(_handle);
                _handle = IntPtr.Zero;
            }
        }
    }

    public sealed class TwinWatchdogResult {
        public int ExitCode;
        public bool TimedOut;
        public bool StdinClosed;
        public double DurationMs;
        public string Stdout;
        public string Stderr;
        public bool JobObjectUsed;
        public bool JobKilled;
    }

    public static class TwinWatchdogNative {
        private const uint CREATE_SUSPENDED = 0x00000004;
        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const int STARTF_USESTDHANDLES = 0x00000100;
        private const int STARTF_USESHOWWINDOW = 0x00000001;
        private const short SW_HIDE = 0;
        private const uint HANDLE_FLAG_INHERIT = 0x00000001;
        private const uint WAIT_OBJECT_0 = 0x00000000;
        private const uint WAIT_TIMEOUT = 0x00000102;

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            [MarshalAs(UnmanagedType.Bool)]
            public bool bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFOW {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION {
            public IntPtr hProcess;
            public IntPtr hThread;
            public uint dwProcessId;
            public uint dwThreadId;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, uint nSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessW(
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFOW lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        private static void SafeClose(ref IntPtr handle) {
            if (handle != IntPtr.Zero && handle != new IntPtr(-1)) {
                CloseHandle(handle);
                handle = IntPtr.Zero;
            }
        }

        public static TwinWatchdogResult RunInSuspendedJob(
            string commandLine,
            string workingDirectory,
            string environmentBlock,
            int timeoutSeconds,
            string stopFilePath) {

            var sa = new SECURITY_ATTRIBUTES {
                nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)),
                lpSecurityDescriptor = IntPtr.Zero,
                bInheritHandle = true
            };

            IntPtr hStdinRead = IntPtr.Zero, hStdinWrite = IntPtr.Zero;
            IntPtr hStdoutRead = IntPtr.Zero, hStdoutWrite = IntPtr.Zero;
            IntPtr hStderrRead = IntPtr.Zero, hStderrWrite = IntPtr.Zero;
            IntPtr envPtr = IntPtr.Zero;
            var pi = new PROCESS_INFORMATION();
            TwinJobObject job = null;

            var sw = System.Diagnostics.Stopwatch.StartNew();
            bool timedOut = false;
            bool stdinClosed = false;
            bool jobKilled = false;
            int exitCode = -1;
            string stdoutText = string.Empty;
            string stderrText = string.Empty;
            Task<string> stdoutTask = null;
            Task<string> stderrTask = null;

            try {
                if (!CreatePipe(out hStdinRead, out hStdinWrite, ref sa, 0) ||
                    !SetHandleInformation(hStdinWrite, HANDLE_FLAG_INHERIT, 0)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to create stdin pipe.");
                }
                if (!CreatePipe(out hStdoutRead, out hStdoutWrite, ref sa, 0) ||
                    !SetHandleInformation(hStdoutRead, HANDLE_FLAG_INHERIT, 0)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to create stdout pipe.");
                }
                if (!CreatePipe(out hStderrRead, out hStderrWrite, ref sa, 0) ||
                    !SetHandleInformation(hStderrRead, HANDLE_FLAG_INHERIT, 0)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to create stderr pipe.");
                }

                byte[] envBytes = Encoding.Unicode.GetBytes(environmentBlock);
                envPtr = Marshal.AllocHGlobal(envBytes.Length);
                Marshal.Copy(envBytes, 0, envPtr, envBytes.Length);

                job = new TwinJobObject();

                var si = new STARTUPINFOW {
                    cb = Marshal.SizeOf(typeof(STARTUPINFOW)),
                    dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW,
                    wShowWindow = SW_HIDE,
                    hStdInput = hStdinRead,
                    hStdOutput = hStdoutWrite,
                    hStdError = hStderrWrite
                };

                var cmdSb = new StringBuilder(commandLine);
                string workDir = string.IsNullOrWhiteSpace(workingDirectory) ? null : workingDirectory;
                uint flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;

                if (!CreateProcessW(null, cmdSb, IntPtr.Zero, IntPtr.Zero, true, flags, envPtr, workDir, ref si, out pi)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessW(CREATE_SUSPENDED) failed.");
                }

                SafeClose(ref hStdinRead);
                SafeClose(ref hStdoutWrite);
                SafeClose(ref hStderrWrite);

                if (!job.Assign(pi.hProcess)) {
                    int err = Marshal.GetLastWin32Error();
                    TerminateProcess(pi.hProcess, 1);
                    throw new Win32Exception(err, "AssignProcessToJobObject failed; failing closed.");
                }

                // Close stdin write-end immediately so Console.ReadLine() receives EOF.
                SafeClose(ref hStdinWrite);
                stdinClosed = true;

                var outReadHandle = new SafeFileHandle(hStdoutRead, true);
                hStdoutRead = IntPtr.Zero;
                var errReadHandle = new SafeFileHandle(hStderrRead, true);
                hStderrRead = IntPtr.Zero;

                stdoutTask = Task.Run(() => {
                    using (var fs = new FileStream(outReadHandle, FileAccess.Read))
                    using (var sr = new StreamReader(fs, Encoding.UTF8, true)) {
                        return sr.ReadToEnd();
                    }
                });
                stderrTask = Task.Run(() => {
                    using (var fs = new FileStream(errReadHandle, FileAccess.Read))
                    using (var sr = new StreamReader(fs, Encoding.UTF8, true)) {
                        return sr.ReadToEnd();
                    }
                });

                uint resumePrev = ResumeThread(pi.hThread);
                if (resumePrev == uint.MaxValue) {
                    int err = Marshal.GetLastWin32Error();
                    job.Terminate(1);
                    jobKilled = true;
                    throw new Win32Exception(err, "ResumeThread failed.");
                }

                uint waitMs = (uint)Math.Min((long)timeoutSeconds * 1000L, (long)(uint.MaxValue - 1));
                uint waitRes = WaitForSingleObject(pi.hProcess, waitMs);
                if (waitRes == WAIT_TIMEOUT) {
                    timedOut = true;
                    bool exitedGracefully = false;
                    if (!string.IsNullOrWhiteSpace(stopFilePath)) {
                        string stopDir = Path.GetDirectoryName(stopFilePath);
                        if (!string.IsNullOrWhiteSpace(stopDir) && !Directory.Exists(stopDir)) {
                            Directory.CreateDirectory(stopDir);
                        }
                        File.WriteAllText(stopFilePath, "stop\r\n", Encoding.ASCII);
                        exitedGracefully = (WaitForSingleObject(pi.hProcess, 500) == WAIT_OBJECT_0);
                    }
                    if (job.Terminate(1)) {
                        jobKilled = true;
                    }
                    WaitForSingleObject(pi.hProcess, 2000);
                } else if (waitRes == WAIT_OBJECT_0) {
                    uint rawExit = 0;
                    if (GetExitCodeProcess(pi.hProcess, out rawExit)) {
                        exitCode = unchecked((int)rawExit);
                    }
                }

                try {
                    if (stdoutTask != null && stdoutTask.Wait(2000)) stdoutText = stdoutTask.Result;
                    if (stderrTask != null && stderrTask.Wait(2000)) stderrText = stderrTask.Result;
                } catch {
                    // Ignore pipe drain errors after forced termination.
                }
            } finally {
                sw.Stop();
                SafeClose(ref hStdinRead);
                SafeClose(ref hStdinWrite);
                SafeClose(ref hStdoutRead);
                SafeClose(ref hStdoutWrite);
                SafeClose(ref hStderrRead);
                SafeClose(ref hStderrWrite);
                SafeClose(ref pi.hThread);
                SafeClose(ref pi.hProcess);
                if (envPtr != IntPtr.Zero) {
                    Marshal.FreeHGlobal(envPtr);
                }
                if (job != null) {
                    job.Dispose();
                }
            }

            return new TwinWatchdogResult {
                ExitCode = exitCode,
                TimedOut = timedOut,
                StdinClosed = stdinClosed,
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Stdout = stdoutText,
                Stderr = stderrText,
                JobObjectUsed = true,
                JobKilled = jobKilled
            };
        }
    }
}
'@
    Add-Type -TypeDefinition $code -Language CSharp -ErrorAction Stop | Out-Null
    return $true
}

function Format-AvdUserTwinCommandLine {
    param(
        [Parameter(Mandatory)][string]$ExecutablePath,
        [Parameter()][string[]]$Arguments = @()
    )
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($token in @(@($ExecutablePath) + @($Arguments))) {
        $s = [string]$token
        if ($s.Length -gt 0 -and $s -notmatch '[\s"]') {
            $parts.Add($s)
            continue
        }
        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.Append('"')
        $bsCount = 0
        foreach ($ch in $s.ToCharArray()) {
            if ($ch -eq '\') {
                $bsCount++
            } elseif ($ch -eq '"') {
                [void]$sb.Append('\', ($bsCount * 2) + 1)
                [void]$sb.Append('"')
                $bsCount = 0
            } else {
                if ($bsCount -gt 0) {
                    [void]$sb.Append('\', $bsCount)
                    $bsCount = 0
                }
                [void]$sb.Append($ch)
            }
        }
        if ($bsCount -gt 0) {
            [void]$sb.Append('\', $bsCount * 2)
        }
        [void]$sb.Append('"')
        $parts.Add($sb.ToString())
    }
    return ($parts -join ' ')
}

function Invoke-AvdUserTwinWatchdog {
    <#
    .SYNOPSIS
        Executes a twin process with closed stdin, wall-clock timeout, and Windows Job Object cleanup.
    .DESCRIPTION
        Guards against Program.cs Console.ReadLine() hangs on fatal errors by closing StandardInput immediately.
        On Windows, launches via CreateProcessW with CREATE_SUSPENDED, fails closed if AssignProcessToJobObject
        (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) fails, then calls ResumeThread and explicit TerminateJobObject
        on timeout/teardown.
    .PARAMETER FilePath
        Executable path to launch.
    .PARAMETER ArgumentList
        Optional command-line arguments passed to the executable.
    .PARAMETER TimeoutSeconds
        Maximum wall-clock runtime in seconds before stopping and killing the process tree. Defaults to 30.
    .PARAMETER WorkingDirectory
        Optional working directory for the launched process.
    .PARAMETER StopFilePath
        Optional stop.txt path created on timeout before hard-killing the process tree.
    .PARAMETER EnvironmentVariables
        Optional hashtable of additional environment variables applied to the child process.
        SE_OFFLINE=true and SE_AVOID_STATS=true are always set by default to block Selenium Manager egress.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$FilePath,

        [Parameter()]
        [string[]]$ArgumentList = @(),

        [Parameter()]
        [ValidateRange(1, 3600)]
        [int]$TimeoutSeconds = 30,

        [Parameter()]
        [string]$WorkingDirectory = '',

        [Parameter()]
        [string]$StopFilePath = '',

        [Parameter()]
        [hashtable]$EnvironmentVariables = @{}
    )

    if ($IsWindows) {
        $null = Ensure-AvdUserTwinJobHelper
        $cmdLine = Format-AvdUserTwinCommandLine -ExecutablePath $FilePath -Arguments $ArgumentList
        $envMap = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $currentEnv = [System.Environment]::GetEnvironmentVariables()
        foreach ($key in $currentEnv.Keys) {
            $k = [string]$key
            if (-not [string]::IsNullOrEmpty($k)) {
                $envMap[$k] = [string]$currentEnv[$key]
            }
        }
        $envMap['SE_OFFLINE'] = 'true'
        $envMap['SE_AVOID_STATS'] = 'true'
        foreach ($envKey in $EnvironmentVariables.Keys) {
            $envMap[[string]$envKey] = [string]$EnvironmentVariables[$envKey]
        }
        $sortedKeys = [System.Collections.Generic.List[string]]::new($envMap.Keys)
        $sortedKeys.Sort([System.StringComparer]::OrdinalIgnoreCase)
        $envSb = [System.Text.StringBuilder]::new()
        foreach ($k in $sortedKeys) {
            [void]$envSb.Append($k)
            [void]$envSb.Append('=')
            [void]$envSb.Append($envMap[$k])
            [void]$envSb.Append([char]0)
        }
        [void]$envSb.Append([char]0)

        $res = [AvdBenchmark.TwinWatchdogNative]::RunInSuspendedJob(
            $cmdLine,
            $WorkingDirectory,
            $envSb.ToString(),
            $TimeoutSeconds,
            $StopFilePath
        )
        return [pscustomobject]@{
            ExitCode      = $res.ExitCode
            TimedOut      = $res.TimedOut
            StdinClosed   = $res.StdinClosed
            DurationMs    = $res.DurationMs
            Stdout        = $res.Stdout
            Stderr        = $res.Stderr
            JobObjectUsed = $res.JobObjectUsed
            JobKilled     = $res.JobKilled
        }
    }

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FilePath
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.Environment['SE_OFFLINE'] = 'true'
    $psi.Environment['SE_AVOID_STATS'] = 'true'
    foreach ($envKey in $EnvironmentVariables.Keys) {
        $psi.Environment[[string]$envKey] = [string]$EnvironmentVariables[$envKey]
    }
    foreach ($arg in @($ArgumentList)) {
        [void]$psi.ArgumentList.Add($arg)
    }
    if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) {
        $psi.WorkingDirectory = $WorkingDirectory
    }

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $timedOut = $false
    $stdinClosed = $false
    $exitCode = -1
    $stdoutText = ''
    $stderrText = ''

    try {
        [void]$proc.Start()
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()

        $proc.StandardInput.Close()
        $stdinClosed = $true

        $exited = $proc.WaitForExit($TimeoutSeconds * 1000)
        if (-not $exited) {
            $timedOut = $true
            if (-not [string]::IsNullOrWhiteSpace($StopFilePath)) {
                $stopDir = Split-Path -Parent $StopFilePath
                if (-not [string]::IsNullOrWhiteSpace($stopDir) -and (-not (Test-Path -LiteralPath $stopDir -PathType Container))) {
                    New-Item -ItemType Directory -Path $stopDir -Force | Out-Null
                }
                Set-Content -LiteralPath $StopFilePath -Value 'stop' -Encoding ascii
                $exited = $proc.WaitForExit(500)
            }
            if (-not $exited) {
                try {
                    $proc.Kill($true)
                } catch {
                    # Process may have already exited.
                }
                [void]$proc.WaitForExit(2000)
            }
        } else {
            $exitCode = $proc.ExitCode
        }

        try {
            if ($stdoutTask.Wait(2000)) { $stdoutText = $stdoutTask.Result }
            if ($stderrTask.Wait(2000)) { $stderrText = $stderrTask.Result }
        } catch {
            # Ignore pipe drain errors after forced termination.
        }
    } finally {
        $sw.Stop()
        $proc.Dispose()
    }

    return [pscustomobject]@{
        ExitCode      = $exitCode
        TimedOut      = $timedOut
        StdinClosed   = $stdinClosed
        DurationMs    = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        Stdout        = $stdoutText
        Stderr        = $stderrText
        JobObjectUsed = $false
        JobKilled     = $false
    }
}

function Assert-AvdUserTwinSafeDirectoryChain {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter()][string]$Label = 'DirectoryPath'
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
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing reparse point in $Label path chain: $cur"
            }
        }
    }
    return $full
}

function Get-AvdUserTwinSafeSubtreeNoReparse {
    param([Parameter(Mandatory)][string]$DirectoryPath)
    $rootItem = Get-Item -LiteralPath $DirectoryPath -Force -ErrorAction SilentlyContinue
    if ($null -eq $rootItem) {
        return @()
    }
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to traverse or delete reparse point: $DirectoryPath"
    }
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::Directory) -eq 0) {
        return @()
    }
    $dirs = [System.Collections.Generic.List[string]]::new()
    $queue = [System.Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($rootItem.FullName)
    while ($queue.Count -gt 0) {
        $curDir = $queue.Dequeue()
        $dirs.Add($curDir)
        $di = [System.IO.DirectoryInfo]::new($curDir)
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

function Remove-AvdUserTwinSafeDirectory {
    <#
    .SYNOPSIS
        Safely deletes a directory tree without following junctions, symlinks, or reparse points.
    .DESCRIPTION
        Validates the full parent-directory chain and every subtree entry for reparse points before
        deleting DirectoryPath recursively.
    .PARAMETER DirectoryPath
        Target directory path to remove safely.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$DirectoryPath
    )

    $safeDir = Assert-AvdUserTwinSafeDirectoryChain -Path $DirectoryPath -Label 'CleanupTarget'
    $rootItem = Get-Item -LiteralPath $safeDir -Force -ErrorAction SilentlyContinue
    if ($null -eq $rootItem) {
        return
    }
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to delete reparse point: $safeDir"
    }
    $subtreeDirs = @(Get-AvdUserTwinSafeSubtreeNoReparse -DirectoryPath $safeDir)
    try {
        [System.IO.Directory]::Delete($safeDir, $true)
    } catch {
        $errText = $_.ToString()
        $isAccessDenied = ($_.Exception -is [System.UnauthorizedAccessException]) -or
            ($null -ne $_.Exception.InnerException -and $_.Exception.InnerException -is [System.UnauthorizedAccessException]) -or
            ($errText -match 'Access to the path.*is denied')
        $identity = if ($IsWindows) { [System.Security.Principal.WindowsIdentity]::GetCurrent() } else { $null }
        $isElevated = $false
        if ($null -ne $identity) {
            $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
            $isElevated = $identity.IsSystem -or $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        if ($isAccessDenied -and $IsWindows -and (-not $isElevated)) {
            $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
            $prop = [System.Security.AccessControl.PropagationFlags]::None
            $ownerAcl = [System.Security.AccessControl.DirectorySecurity]::new()
            $ownerAcl.SetAccessRuleProtection($true, $false)
            $ownerAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($identity.Name, 'FullControl', $inherit, $prop, 'Allow'))
            foreach ($dirToFix in $subtreeDirs) {
                $item = Get-Item -LiteralPath $dirToFix -Force
                if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Refusing to delete reparse point: $dirToFix"
                }
                $di = [System.IO.DirectoryInfo]::new($dirToFix)
                [System.IO.FileSystemAclExtensions]::SetAccessControl($di, $ownerAcl)
            }
            $null = Get-AvdUserTwinSafeSubtreeNoReparse -DirectoryPath $safeDir
            [System.IO.Directory]::Delete($safeDir, $true)
        } else {
            throw
        }
    }
}

function ConvertTo-AvdUserTwinMitOnlyCsproj {
    <#
    .SYNOPSIS
        Transforms a Ghosts.Client.Universal.csproj XML document into an MIT-only build profile.
    .DESCRIPTION
        Removes non-OSS PackageReference, Reference, and Content/None entries for Outlook Redemption,
        Microsoft.Office.Interop.Outlook, and AutoItX, and adds Compile Remove exclusions for the four
        non-OSS-dependent source files verified against cmu-sei/GHOSTS@5f630d87. Leaves OutlookHelper.cs
        (referenced by BrowserBase.cs) and EmailContent.cs (stripped via ConvertTo-AvdUserTwinMitOnlyEmailContent)
        intact because they carry zero non-OSS dependencies once CreateReply is removed. Fails closed if
        any Redemption or AutoItX token remains in the transformed XML.
    .PARAMETER CsprojXml
        Raw XML content of upstream src/Ghosts.Client.Universal/Ghosts.Client.Universal.csproj.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$CsprojXml
    )

    if ([string]::IsNullOrWhiteSpace($CsprojXml)) {
        throw 'CsprojXml must not be empty.'
    }

    try {
        [xml]$doc = $CsprojXml
    } catch {
        throw "Malformed Ghosts.Client.Universal.csproj XML: $($_.Exception.Message)"
    }

    $root = $doc.DocumentElement
    if ($null -eq $root -or $root.LocalName -ne 'Project') {
        throw 'CsprojXml root element must be <Project>.'
    }

    $removedPackages = [System.Collections.Generic.List[string]]::new()
    $removedReferences = [System.Collections.Generic.List[string]]::new()
    $removedContent = [System.Collections.Generic.List[string]]::new()
    $emptyGroups = [System.Collections.Generic.List[System.Xml.XmlElement]]::new()

    $itemGroups = @($doc.SelectNodes('/Project/ItemGroup'))
    foreach ($ig in $itemGroups) {
        $toRemove = [System.Collections.Generic.List[System.Xml.XmlNode]]::new()
        foreach ($node in @($ig.ChildNodes)) {
            if ($node.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
            $includeAttr = [string]$node.GetAttribute('Include')
            $updateAttr = [string]$node.GetAttribute('Update')
            $target = if (-not [string]::IsNullOrWhiteSpace($includeAttr)) { $includeAttr } else { $updateAttr }

            switch ($node.LocalName) {
                'PackageReference' {
                    if ($includeAttr -match '^(AutoItX\.Dotnet|Microsoft\.Office\.Interop\.Outlook$)') {
                        $removedPackages.Add($includeAttr)
                        $toRemove.Add($node)
                    }
                }
                'Reference' {
                    if ($includeAttr -match '^Interop\.(Redemption|AutoItX3Lib)$') {
                        $removedReferences.Add($includeAttr)
                        $toRemove.Add($node)
                    }
                }
                { $_ -eq 'Content' -or $_ -eq 'None' } {
                    if ($target -match '(^|[\\/])(Interop\.)?(Redemption(64)?|AutoItX.*)\.(dll|exe)$') {
                        $removedContent.Add($target)
                        $toRemove.Add($node)
                    }
                }
            }
        }
        foreach ($n in $toRemove) {
            [void]$ig.RemoveChild($n)
        }
        $remainingElements = @($ig.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element })
        if ($remainingElements.Count -eq 0 -and $toRemove.Count -gt 0) {
            $emptyGroups.Add($ig)
        }
    }

    foreach ($eg in $emptyGroups) {
        [void]$root.RemoveChild($eg)
    }

    $excludedCompileFiles = @(
        'Handlers\Outlook.cs',
        'Handlers\Outlookv2.cs',
        'Handlers\Rdp.cs',
        'Infrastructure\Email\RedemptionLoader.cs'
    )

    $existingExcl = $doc.SelectSingleNode("/Project/ItemGroup[@Label='AvdBenchmarkMitOnlyExclusions']")
    if ($null -ne $existingExcl) {
        [void]$root.RemoveChild($existingExcl)
    }

    $exclGroup = $doc.CreateElement('ItemGroup', $root.NamespaceURI)
    [void]$exclGroup.SetAttribute('Label', 'AvdBenchmarkMitOnlyExclusions')
    foreach ($file in $excludedCompileFiles) {
        $compileNode = $doc.CreateElement('Compile', $root.NamespaceURI)
        [void]$compileNode.SetAttribute('Remove', $file)
        [void]$exclGroup.AppendChild($compileNode)
    }
    [void]$root.AppendChild($exclGroup)

    $sw = [System.IO.StringWriter]::new()
    $settings = [System.Xml.XmlWriterSettings]::new()
    $settings.Indent = $true
    $settings.IndentChars = '  '
    $settings.OmitXmlDeclaration = ($CsprojXml.TrimStart() -notmatch '^<\?xml')
    $writer = [System.Xml.XmlWriter]::Create($sw, $settings)
    try {
        $doc.Save($writer)
    } finally {
        $writer.Dispose()
    }
    $trimmedXml = $sw.ToString()
    $sw.Dispose()

    $checkText = $trimmedXml
    # Allow Compile Remove entries for the excluded source files while ensuring no non-OSS binary/package refs remain.
    $checkDoc = [xml]$trimmedXml
    foreach ($exclNode in @($checkDoc.SelectNodes("/Project/ItemGroup[@Label='AvdBenchmarkMitOnlyExclusions']"))) {
        [void]$exclNode.ParentNode.RemoveChild($exclNode)
    }
    $residualXml = $checkDoc.OuterXml
    if ($residualXml -match '(?i)(redemption|autoitx)') {
        throw 'MIT-only csproj transform failed closed: residual Redemption or AutoItX reference remains outside exclusions.'
    }

    return [pscustomobject]@{
        CsprojXml            = $trimmedXml
        RemovedPackages      = @($removedPackages)
        RemovedReferences    = @($removedReferences)
        RemovedContent       = @($removedContent)
        ExcludedCompileFiles = $excludedCompileFiles
    }
}

function ConvertTo-AvdUserTwinMitOnlyEmailContent {
    <#
    .SYNOPSIS
        Strips the non-OSS EmailReplyManager.CreateReply method from Infrastructure\Email\EmailContent.cs.
    .DESCRIPTION
        EmailConfiguration.cs and OutlookHelper.cs depend on EmailContentManager and EmailReplyManager
        from Infrastructure\Email\EmailContent.cs, while only CreateReply references Outlook Interop
        and RedemptionLoader (and is only called by the excluded Handlers\Outlookv2.cs). Removes the
        CreateReply method block using balanced brace scanning that skips strings and comments, then
        fails closed if any Redemption or Microsoft.Office.Interop.Outlook reference remains.
    .PARAMETER SourceCode
        Raw C# source text of upstream src/Ghosts.Client.Universal/Infrastructure/Email/EmailContent.cs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$SourceCode
    )

    if ([string]::IsNullOrWhiteSpace($SourceCode)) {
        throw 'SourceCode must not be empty.'
    }

    $sigPattern = '(?m)^[ \t]*public[ \t]+Microsoft\.Office\.Interop\.Outlook\.MailItem[ \t]+CreateReply[ \t]*\('
    $match = [regex]::Match($SourceCode, $sigPattern)
    if (-not $match.Success) {
        throw 'Could not locate EmailReplyManager.CreateReply signature in EmailContent.cs.'
    }

    $openBraceIdx = $SourceCode.IndexOf('{', $match.Index + $match.Length)
    if ($openBraceIdx -lt 0) {
        throw 'Could not locate opening brace for EmailReplyManager.CreateReply in EmailContent.cs.'
    }

    $len = $SourceCode.Length
    $depth = 0
    $i = $openBraceIdx
    $inLineComment = $false
    $inBlockComment = $false
    $inString = $false
    $inVerbatimString = $false
    $inChar = $false
    $closeBraceIdx = -1

    while ($i -lt $len) {
        $ch = $SourceCode[$i]
        $next = if ($i + 1 -lt $len) { $SourceCode[$i + 1] } else { [char]0 }

        if ($inLineComment) {
            if ($ch -eq "`n") { $inLineComment = $false }
            $i++
            continue
        }
        if ($inBlockComment) {
            if ($ch -eq '*' -and $next -eq '/') {
                $inBlockComment = $false
                $i += 2
                continue
            }
            $i++
            continue
        }
        if ($inVerbatimString) {
            if ($ch -eq '"') {
                if ($next -eq '"') {
                    $i += 2
                    continue
                }
                $inVerbatimString = $false
            }
            $i++
            continue
        }
        if ($inString) {
            if ($ch -eq '\') {
                $i += 2
                continue
            }
            if ($ch -eq '"') { $inString = $false }
            $i++
            continue
        }
        if ($inChar) {
            if ($ch -eq '\') {
                $i += 2
                continue
            }
            if ($ch -eq "'") { $inChar = $false }
            $i++
            continue
        }

        if ($ch -eq '/' -and $next -eq '/') {
            $inLineComment = $true
            $i += 2
            continue
        }
        if ($ch -eq '/' -and $next -eq '*') {
            $inBlockComment = $true
            $i += 2
            continue
        }
        if ($ch -eq '@' -and $next -eq '"') {
            $inVerbatimString = $true
            $i += 2
            continue
        }
        if ($ch -eq '"') {
            $inString = $true
            $i++
            continue
        }
        if ($ch -eq "'") {
            $inChar = $true
            $i++
            continue
        }

        if ($ch -eq '{') {
            $depth++
        } elseif ($ch -eq '}') {
            $depth--
            if ($depth -eq 0) {
                $closeBraceIdx = $i
                break
            }
        }
        $i++
    }

    if ($closeBraceIdx -lt 0) {
        throw 'Unbalanced braces while scanning EmailReplyManager.CreateReply in EmailContent.cs.'
    }

    $removeEnd = $closeBraceIdx + 1
    if ($removeEnd -lt $len -and $SourceCode[$removeEnd] -eq "`r") { $removeEnd++ }
    if ($removeEnd -lt $len -and $SourceCode[$removeEnd] -eq "`n") { $removeEnd++ }
    # Remove one optional trailing blank line left between CreateReply and the next member.
    $after = $removeEnd
    if ($after -lt $len -and $SourceCode[$after] -eq "`r") { $after++ }
    if ($after -lt $len -and $SourceCode[$after] -eq "`n") { $removeEnd = $after + 1 }

    $trimmed = $SourceCode.Remove($match.Index, $removeEnd - $match.Index)
    if ($trimmed -match '(?i)(redemption|microsoft\.office\.interop\.outlook)') {
        throw 'MIT-only EmailContent.cs transform failed closed: residual Redemption or Outlook Interop reference remains.'
    }

    return [pscustomobject]@{
        SourceCode     = $trimmed
        RemovedMethods = @('EmailReplyManager.CreateReply')
    }
}

function Test-AvdUserTwinWebDriverStaging {
    <#
    .SYNOPSIS
        Verifies a pre-staged offline WebDriver binary beside ghosts.exe.
    .DESCRIPTION
        Confirms the WebDriver binary exists directly beside TwinBinaryPath (matching upstream
        GHOSTS BrowserEdge.cs and BrowserChrome.cs AppDomain.CurrentDomain.BaseDirectory discovery),
        is not a reparse point, optionally matches an expected SHA-256 digest, and optionally matches
        an expected browser major version.
    .PARAMETER TwinBinaryPath
        Path to the MIT-only Ghosts.Client.Universal executable (ghosts.exe).
    .PARAMETER DriverFileName
        WebDriver executable filename to verify beside TwinBinaryPath (msedgedriver.exe or chromedriver.exe).
    .PARAMETER ExpectedSha256
        Optional 64-character hex SHA-256 digest the staged WebDriver must match.
    .PARAMETER ExpectedBrowserMajorVersion
        Optional expected browser major version (0 skips version checking).
    .PARAMETER ActualDriverMajorVersion
        Optional explicit driver major version override for offline unit testing (0 reads PE FileVersionInfo).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$TwinBinaryPath,

        [Parameter()]
        [ValidateSet('msedgedriver.exe', 'chromedriver.exe')]
        [string]$DriverFileName = 'msedgedriver.exe',

        [Parameter()]
        [string]$ExpectedSha256 = '',

        [Parameter()]
        [ValidateRange(0, 9999)]
        [int]$ExpectedBrowserMajorVersion = 0,

        [Parameter()]
        [ValidateRange(0, 9999)]
        [int]$ActualDriverMajorVersion = 0
    )

    $errors = [System.Collections.Generic.List[string]]::new()
    $driverDir = Split-Path -Parent $TwinBinaryPath
    $driverPath = if ([string]::IsNullOrWhiteSpace($driverDir)) {
        $DriverFileName
    } else {
        Join-Path $driverDir $DriverFileName
    }
    $actualSha = ''
    $resolvedMajor = 0

    if (-not (Test-Path -LiteralPath $driverPath -PathType Leaf)) {
        $errors.Add("Pre-staged WebDriver binary not found beside twin executable: $driverPath")
    } else {
        $item = Get-Item -LiteralPath $driverPath -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $errors.Add("WebDriver binary must not be a reparse point: $driverPath")
        } else {
            $actualSha = (Get-FileHash -LiteralPath $driverPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
                if ($ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}$') {
                    $errors.Add("ExpectedSha256 must be a 64-character hex string.")
                } elseif ($actualSha -ne $ExpectedSha256.ToLowerInvariant()) {
                    $errors.Add("WebDriver SHA-256 mismatch for '$DriverFileName' (expected $($ExpectedSha256.ToLowerInvariant()), got $actualSha).")
                }
            }

            if ($ActualDriverMajorVersion -gt 0) {
                $resolvedMajor = $ActualDriverMajorVersion
            } else {
                try {
                    $verInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($item.FullName)
                    if ($verInfo.ProductMajorPart -gt 0) {
                        $resolvedMajor = [int]$verInfo.ProductMajorPart
                    } elseif ($verInfo.FileMajorPart -gt 0) {
                        $resolvedMajor = [int]$verInfo.FileMajorPart
                    }
                } catch {
                    $resolvedMajor = 0
                }
            }

            if ($ExpectedBrowserMajorVersion -gt 0) {
                if ($resolvedMajor -le 0) {
                    $errors.Add("Could not determine major version for '$DriverFileName' to verify against browser major version $ExpectedBrowserMajorVersion.")
                } elseif ($resolvedMajor -ne $ExpectedBrowserMajorVersion) {
                    $errors.Add("WebDriver major version mismatch for '$DriverFileName' (expected $ExpectedBrowserMajorVersion, got $resolvedMajor).")
                }
            }
        }
    }

    return [pscustomobject]@{
        IsValid            = ($errors.Count -eq 0)
        DriverPath         = $driverPath
        Sha256             = $actualSha
        DriverMajorVersion = $resolvedMajor
        Errors             = $errors.ToArray()
    }
}

Export-ModuleMember -Function @(
    'Test-AvdUserTwinRelativePath',
    'Test-AvdUserTwinConfig',
    'Test-AvdUserTwinTimeline',
    'Test-AvdUserTwinManifestMitOnly',
    'Test-AvdUserTwinWebDriverStaging',
    'ConvertTo-AvdUserTwinMitOnlyCsproj',
    'ConvertTo-AvdUserTwinMitOnlyEmailContent',
    'Resolve-AvdUserTwinPaths',
    'Invoke-AvdUserTwinWatchdog',
    'Remove-AvdUserTwinSafeDirectory'
)
