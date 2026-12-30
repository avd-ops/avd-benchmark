#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

<#
.SYNOPSIS
    Runs a supervised offline Windows User Digital Twin workload and emits redacted avd-benchmark-measured/v1 JSON.
.DESCRIPTION
    Validates standalone offline config/timeline templates, enforces the MIT-only manifest check and browser pre-flight
    gate, executes Ghosts.Client.Universal under Invoke-AvdUserTwinWatchdog (closed stdin, wall-clock timeout,
    Windows Job Object cleanup), captures User Input Delay PerfMon samples via Measure-AvdInputDelayPerfMon.ps1,
    preserves watchdog timeouts as ADR 0059 right-censored fields (censoredCount, censoredLowerBound, stepTimeoutSec),
    and writes a leak-scanned avd-benchmark-measured/v1 JSON artifact ready for Invoke-AvdBenchmarkProfile.
.PARAMETER ProfileId
    Target C25 benchmark profile identifier (multisession-density or host-logon-storm).
.PARAMETER Persona
    Standardized User Digital Twin persona workload class (light, medium, heavy, or power).
.PARAMETER ExecutionMode
    Execution mode: OneShot (--handle step-timed runs) or Timeline (long-lived local timeline with stop.txt).
.PARAMETER TwinBinaryPath
    Path to the MIT-only Ghosts.Client.Universal executable (ghosts.exe).
.PARAMETER ManifestPath
    Optional explicit path to manifest.sha256.json. When omitted, a sibling manifest.sha256.json beside TwinBinaryPath is checked if present.
.PARAMETER ConfigPath
    Path to offline application.json. Defaults to templates/user-twin/application.offline.json.
.PARAMETER TimelinePath
    Path to persona timeline JSON. Defaults to templates/user-twin/timeline.<Persona>.json.
.PARAMETER SessionSid
    Opaque per-session scratch folder token (never emitted to output JSON). Defaults to session-<pid>.
.PARAMETER ScratchRoot
    Host-local scratch root outside FSLogix VHDX containers. Defaults to %SystemDrive%\AvdBmTmp.
.PARAMETER LocalAppDataRoot
    Per-user LocalAppData root used only when -EnableFslogixSoak is enabled. Defaults to %LOCALAPPDATA%.
.PARAMETER EnableFslogixSoak
    Opt-in switch enabling simulated user files under LocalAppDataRoot\AvdBenchmarkTwin.
.PARAMETER AllowBrowserHandlers
    Opt-in switch enabling browser handlers (requires -BrowserPreflightPassed and pre-staged WebDriver in manifest).
.PARAMETER BrowserPreflightPassed
    Confirms the browser Job Object and air-gapped mock sidecar pre-flight passed before running browser handlers.
.PARAMETER AllowEmptyInputDelay
    Opt-in switch forwarding -AllowEmptySampleForTest to Measure-AvdInputDelayPerfMon.ps1 so non-interactive Session 0 runs omit inputDelayMs instead of failing on empty PerfMon series.
.PARAMETER ExpectedBrowserMajorVersion
    Optional expected Edge major version verified against the pre-staged msedgedriver.exe when browser handlers are enabled (0 skips version check).
.PARAMETER StepCount
    Number of deterministic weighted steps to execute in OneShot mode (1..500).
.PARAMETER Seed
    PRNG seed controlling deterministic step ordering in OneShot mode.
.PARAMETER StepTimeoutSec
    Per-step wall-clock watchdog timeout in seconds (1..600) in OneShot mode.
.PARAMETER RunDurationSec
    Total wall-clock watchdog timeout in seconds (5..7200) in Timeline mode.
.PARAMETER SessionId
    Windows SessionId filter passed to Measure-AvdInputDelayPerfMon.ps1 (-1 for all numeric sessions).
.PARAMETER PerfMonSampleCount
    Number of PerfMon samples collected by Measure-AvdInputDelayPerfMon.ps1.
.PARAMETER PerfMonSampleIntervalMs
    Sampling interval in milliseconds passed to Measure-AvdInputDelayPerfMon.ps1.
.PARAMETER SampleHostsCount
    Number of session hosts exercised in this batch run (banded downstream in C25).
.PARAMETER SampleSessionsCount
    Number of concurrent interactive sessions exercised in this batch run (banded downstream in C25).
.PARAMETER WindowHours
    Measurement window length in hours recorded on the measured artifact.
.PARAMETER TwinVersion
    Version label stamped into extensions.generator.version.
.PARAMETER ManifestCommit
    40-character lowercase hex SHA of the upstream twin reference commit stamped into profile.manifestCommit.
.PARAMETER OutputPath
    Destination file path for the redacted avd-benchmark-measured/v1 JSON artifact.
.PARAMETER StatusOutputPath
    Optional JSON file path where startup, phase, and failure diagnostics are recorded for Session 1 polling.
.PARAMETER CleanupScratch
    Removes the per-session scratch directory (and opt-in FSLogix work directory) in a finally block.
.PARAMETER WarmupSeconds
    Optional excluded warmup duration in seconds before steady-state PerfMon sampling begins (0..3600).
.PARAMETER TargetDurationSec
    Optional steady-state target wall-clock duration in seconds for paced OneShot execution (0..86400).
.PARAMETER UseMeasuredWindowHours
    Uses stopwatch-measured steady-state elapsed hours for windowHours even when both StepExecutor and PerfMonSampler are injected.
.PARAMETER RequireUnlockedDesktop
    Requires an active unlocked interactive session (SessionId >= 1, OpenInputDesktop == Default) before executing steps.
.PARAMETER EnableWin32InputProbe
    Pairs workload steps with a bounded inert printable ASCII Win32 SendInput probe targeting a Job-Object-contained owned window.
.PARAMETER PerfMonScriptPath
    Optional override path to Measure-AvdInputDelayPerfMon.ps1 for concurrent child-process testing.
.PARAMETER StepExecutor
    Optional scriptblock accepting ($FilePath, $ArgumentList, $TimeoutSeconds, $WorkingDirectory, $StopFilePath) for offline testing.
.PARAMETER PerfMonSampler
    Optional counter sampler scriptblock forwarded to Measure-AvdInputDelayPerfMon.ps1 -CounterSampler for offline testing.
.PARAMETER DesktopStateChecker
    Optional scriptblock returning { SessionId; InputDesktopName; Locked } for offline RequireUnlockedDesktop testing.
.PARAMETER Win32InputProbeRunner
    Optional scriptblock accepting ($Text, $SessionId) for offline EnableWin32InputProbe testing.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateSet('multisession-density', 'host-logon-storm')]
    [string]$ProfileId = 'multisession-density',

    [Parameter()]
    [ValidateSet('light', 'medium', 'heavy', 'power')]
    [string]$Persona = 'medium',

    [Parameter()]
    [ValidateSet('OneShot', 'Timeline')]
    [string]$ExecutionMode = 'OneShot',

    [Parameter()]
    [string]$TwinBinaryPath = "$env:ProgramFiles\AvdBenchmark\twin\ghosts.exe",

    [Parameter()]
    [string]$ManifestPath = '',

    [Parameter()]
    [string]$ConfigPath = '',

    [Parameter()]
    [string]$TimelinePath = '',

    [Parameter()]
    [string]$SessionSid = '',

    [Parameter()]
    [string]$ScratchRoot = "$env:SystemDrive\AvdBmTmp",

    [Parameter()]
    [string]$LocalAppDataRoot = $env:LOCALAPPDATA,

    [Parameter()]
    [switch]$EnableFslogixSoak,

    [Parameter()]
    [switch]$AllowBrowserHandlers,

    [Parameter()]
    [switch]$BrowserPreflightPassed,

    [Parameter()]
    [switch]$AllowEmptyInputDelay,

    [Parameter()]
    [ValidateRange(0, 9999)]
    [int]$ExpectedBrowserMajorVersion = 0,

    [Parameter()]
    [ValidateRange(1, 500)]
    [int]$StepCount = 10,

    [Parameter()]
    [int]$Seed = 42,

    [Parameter()]
    [ValidateRange(1, 600)]
    [int]$StepTimeoutSec = 30,

    [Parameter()]
    [ValidateRange(5, 7200)]
    [int]$RunDurationSec = 60,

    [Parameter()]
    [ValidateRange(-1, 2147483647)]
    [int]$SessionId = -1,

    [Parameter()]
    [ValidateRange(1, 3600)]
    [int]$PerfMonSampleCount = 5,

    [Parameter()]
    [ValidateRange(100, 60000)]
    [int]$PerfMonSampleIntervalMs = 1000,

    [Parameter()]
    [ValidateRange(1, 10000)]
    [int]$SampleHostsCount = 1,

    [Parameter()]
    [ValidateRange(1, 100000)]
    [int]$SampleSessionsCount = 1,

    [Parameter()]
    [ValidateRange(0.01, 168)]
    [double]$WindowHours = 1,

    [Parameter()]
    [ValidatePattern('^[A-Za-z0-9._-]{1,32}$')]
    [string]$TwinVersion = '9.9.2',

    [Parameter()]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$ManifestCommit = '5f630d870c1759727d8d20e44ecc7d0e34e9236c',

    [Parameter(Mandatory)]
    [string]$OutputPath,

    [Parameter()]
    [string]$StatusOutputPath = '',

    [Parameter()]
    [switch]$CleanupScratch,

    [Parameter()]
    [ValidateRange(0, 3600)]
    [int]$WarmupSeconds = 0,

    [Parameter()]
    [ValidateRange(0, 86400)]
    [int]$TargetDurationSec = 0,

    [Parameter()]
    [switch]$UseMeasuredWindowHours,

    [Parameter()]
    [switch]$RequireUnlockedDesktop,

    [Parameter()]
    [switch]$EnableWin32InputProbe,

    [Parameter()]
    [string]$PerfMonScriptPath = '',

    [Parameter()]
    [scriptblock]$StepExecutor = $null,

    [Parameter()]
    [scriptblock]$PerfMonSampler = $null,

    [Parameter()]
    [scriptblock]$DesktopStateChecker = $null,

    [Parameter()]
    [scriptblock]$Win32InputProbeRunner = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-NoReparsePoint {
    param([Parameter(Mandatory)][string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Reparse point rejected: $Path"
        }
    }
}

function Test-NonEmptyRegularFile {
    param([Parameter(Mandatory)][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or (-not (Test-Path -LiteralPath $Path -PathType Leaf))) {
        return $false
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return $false
    }
    return ($item.Length -gt 0)
}

function Get-TwinPercentile {
    param(
        [Parameter(Mandatory)][double[]]$Samples,
        [Parameter(Mandatory)][ValidateRange(0, 100)][double]$Percentile,
        [Parameter()][int]$Digits = 1
    )
    $sorted = @($Samples | Sort-Object)
    if ($sorted.Count -eq 1) {
        return [Math]::Round([double]$sorted[0], $Digits)
    }
    $rank = ($Percentile / 100.0) * ($sorted.Count - 1)
    $lo = [int][Math]::Floor($rank)
    $hi = [int][Math]::Ceiling($rank)
    if ($lo -eq $hi) {
        return [Math]::Round([double]$sorted[$lo], $Digits)
    }
    $weight = $rank - $lo
    return [Math]::Round($sorted[$lo] + $weight * ($sorted[$hi] - $sorted[$lo]), $Digits)
}

function Assert-TwinTextNoLeaks {
    param(
        [Parameter(Mandatory)][string]$Text,
        [Parameter()][string]$Label = 'user-twin measured output'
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
    $hits = [System.Collections.Generic.List[string]]::new()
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

function Initialize-TwinDesktopInterop {
    if (-not $IsWindows) { return $false }
    if ('AvdBenchmark.TwinDesktopGuard' -as [type]) { return $true }
    $cs = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace AvdBenchmark {
    public static class TwinDesktopGuard {
        private const uint DESKTOP_READOBJECTS = 0x0001;
        private const int UOI_NAME = 2;
        private const int WTSSessionInfoEx = 24;
        private const uint WTS_SESSIONSTATE_LOCK = 0;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WTSINFOEX_LEVEL1_W {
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
        private struct WTSINFOEXW {
            public uint Level;
            public WTSINFOEX_LEVEL1_W Data;
        }

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint dwFlags, [MarshalAs(UnmanagedType.Bool)] bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetUserObjectInformationW(IntPtr hObj, int nIndex, StringBuilder pvInfo, uint nLength, out uint lpnLengthNeeded);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AllowSetForegroundWindow(uint dwProcessId);

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool WTSQuerySessionInformationW(IntPtr hServer, int sessionId, int wtsInfoClass, out IntPtr ppBuffer, out uint pBytesReturned);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr pMemory);

        public static string GetInputDesktopName() {
            IntPtr hDesk = OpenInputDesktop(0, false, DESKTOP_READOBJECTS);
            if (hDesk == IntPtr.Zero) {
                throw new InvalidOperationException("OpenInputDesktop failed (Win32 error " + Marshal.GetLastWin32Error() + ").");
            }
            try {
                var sb = new StringBuilder(256);
                uint needed = 0;
                if (!GetUserObjectInformationW(hDesk, UOI_NAME, sb, (uint)(sb.Capacity * 2), out needed)) {
                    throw new InvalidOperationException("GetUserObjectInformationW failed (Win32 error " + Marshal.GetLastWin32Error() + ").");
                }
                return sb.ToString();
            } finally {
                CloseDesktop(hDesk);
            }
        }

        public static bool AllowAnyForeground() {
            return AllowSetForegroundWindow(0xFFFFFFFFu);
        }

        public static bool IsCurrentSessionLocked() {
            IntPtr buffer = IntPtr.Zero;
            uint bytes = 0;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, -1, WTSSessionInfoEx, out buffer, out bytes) || buffer == IntPtr.Zero) {
                return false;
            }
            try {
                if (bytes >= (uint)Marshal.SizeOf(typeof(WTSINFOEXW))) {
                    var info = (WTSINFOEXW)Marshal.PtrToStructure(buffer, typeof(WTSINFOEXW));
                    if (info.Level == 1) {
                        return info.Data.SessionFlags == WTS_SESSIONSTATE_LOCK;
                    }
                }
                return false;
            } finally {
                WTSFreeMemory(buffer);
            }
        }
    }
}
'@
    Add-Type -TypeDefinition $cs -Language CSharp -ErrorAction Stop | Out-Null
    return $true
}

function Assert-TwinUnlockedDesktop {
    param([scriptblock]$Checker)
    if ($null -ne $Checker) {
        $state = & $Checker
        if ($null -eq $state) {
            throw 'DesktopStateChecker returned null; refusing step execution.'
        }
        $sid = if ($state -is [System.Collections.IDictionary]) { [int]$state['SessionId'] } elseif ($state.PSObject.Properties['SessionId']) { [int]$state.SessionId } else { 0 }
        $desk = if ($state -is [System.Collections.IDictionary]) { [string]$state['InputDesktopName'] } elseif ($state.PSObject.Properties['InputDesktopName']) { [string]$state.InputDesktopName } else { '' }
        $locked = $false
        if ($state -is [System.Collections.IDictionary] -and $state.Contains('Locked')) { $locked = [bool]$state['Locked'] }
        elseif ($state.PSObject.Properties['Locked']) { $locked = [bool]$state.Locked }
        elseif ($state.PSObject.Properties['IsLocked']) { $locked = [bool]$state.IsLocked }
        if ($sid -lt 1) {
            throw "Unlocked desktop check failed: interactive SessionId >= 1 required (got $sid)."
        }
        if ($desk -cne 'Default') {
            throw "Unlocked desktop check failed: OpenInputDesktop expected 'Default' (got '$desk')."
        }
        if ($locked) {
            throw 'Unlocked desktop check failed: session is locked.'
        }
        return
    }
    if (-not $IsWindows) {
        throw 'RequireUnlockedDesktop requires Windows or an injected -DesktopStateChecker.'
    }
    $sid = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
    if ($sid -lt 1) {
        throw "Unlocked desktop check failed: interactive SessionId >= 1 required (got $sid)."
    }
    $null = Initialize-TwinDesktopInterop
    $deskName = [AvdBenchmark.TwinDesktopGuard]::GetInputDesktopName()
    if ($deskName -cne 'Default') {
        throw "Unlocked desktop check failed: OpenInputDesktop expected 'Default' (got '$deskName')."
    }
    if ([AvdBenchmark.TwinDesktopGuard]::IsCurrentSessionLocked()) {
        throw "Unlocked desktop check failed: WTSINFOEX reports SessionId $sid is locked."
    }
}

function Write-TwinStatusFile {
    param(
        [Parameter(Mandatory)][ValidateSet('ok', 'error')][string]$Status,
        [Parameter()][AllowNull()]$ErrorRecord = $null
    )
    if ([string]::IsNullOrWhiteSpace($StatusOutputPath)) { return }
    try {
        $parentDir = Split-Path -Parent $StatusOutputPath
        if (-not [string]::IsNullOrWhiteSpace($parentDir)) {
            if (-not (Test-Path -LiteralPath $parentDir -PathType Container)) {
                New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
            }
            Assert-NoReparsePoint -Path $parentDir
        }
        Assert-NoReparsePoint -Path $StatusOutputPath
        $errMsg = ''
        $stackTxt = ''
        if ($null -ne $ErrorRecord) {
            $rawMsg = if ($null -ne $ErrorRecord.Exception) { [string]$ErrorRecord.Exception.Message } else { [string]$ErrorRecord }
            $errMsg = if ($rawMsg.Length -gt 2048) { $rawMsg.Substring(0, 2048) } else { $rawMsg }
            $rawStack = [string]$ErrorRecord.ScriptStackTrace
            $stackTxt = if ($rawStack.Length -gt 2048) { $rawStack.Substring(0, 2048) } else { $rawStack }
        }
        $sidVal = if ($IsWindows) { [int][System.Diagnostics.Process]::GetCurrentProcess().SessionId } else { [int]$SessionId }
        $payload = [ordered]@{
            schema           = 'avdbm-session1-status/v1'
            status           = $Status
            phase            = [string]$script:CurrentPhase
            sessionId        = $sidVal
            attempted        = [int]$script:attempted
            succeeded        = [int]$script:succeeded
            timedOutCount    = [int]$script:timedOutCount
            errorMessage     = $errMsg
            scriptStackTrace = $stackTxt
            updatedAtUtc     = [DateTimeOffset]::UtcNow.ToString('o')
        }
        $enc = [System.Text.UTF8Encoding]::new($false)
        [System.IO.File]::WriteAllText($StatusOutputPath, ($payload | ConvertTo-Json -Depth 4 -Compress), $enc)
    } catch {
        # Best-effort diagnostic status write must never mask the primary error.
    }
}

function Invoke-TwinWin32InputProbe {
    param(
        [Parameter(Mandatory)][string]$HarnessDir,
        [Parameter(Mandatory)][int]$TargetSessionId,
        [scriptblock]$Runner
    )
    $probeText = 'avdbm'
    foreach ($ch in $probeText.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 0x20 -or $code -gt 0x7E) {
            throw "Win32 input probe payload must contain strictly inert printable ASCII (0x20..0x7E)."
        }
    }
    if ($null -ne $Runner) {
        $res = & $Runner $probeText $TargetSessionId
        if ($null -eq $res -or ($res -is [bool] -and (-not $res)) -or ($res.PSObject.Properties['Sent'] -and (-not [bool]$res.Sent))) {
            throw 'Win32InputProbeRunner failed closed.'
        }
        return
    }
    if (-not $IsWindows) {
        throw 'EnableWin32InputProbe requires Windows or an injected -Win32InputProbeRunner.'
    }
    $probeDllPath = Join-Path $HarnessDir 'win32-probe.dll'
    $probeScriptPath = Join-Path $HarnessDir 'win32-probe.ps1'
    Assert-NoReparsePoint -Path $probeDllPath
    if (-not (Test-Path -LiteralPath $probeDllPath -PathType Leaf)) {
        $probeCs = '
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace AvdBenchmark {
    public static class TwinWin32Probe {
        private const uint KEYEVENTF_UNICODE = 0x0004;
        private const uint KEYEVENTF_KEYUP = 0x0002;
        private const int INPUT_MOUSE = 0;
        private const int INPUT_KEYBOARD = 1;
        private const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
        private const uint MOUSEEVENTF_LEFTUP = 0x0004;
        private const int SW_SHOW = 5;
        private const uint WS_EX_TOPMOST = 0x00000008;
        private const uint SWP_NOMOVE = 0x0002;
        private const uint SWP_NOSIZE = 0x0001;
        private const uint SWP_SHOWWINDOW = 0x0040;
        private const uint PM_REMOVE = 0x0001;
        private static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential)]
        private struct POINT {
            public int X;
            public int Y;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RECT {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MOUSEINPUT {
            public int dx;
            public int dy;
            public uint mouseData;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct KEYBDINPUT {
            public ushort wVk;
            public ushort wScan;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Explicit)]
        private struct INPUTUNION {
            [FieldOffset(0)] public MOUSEINPUT mi;
            [FieldOffset(0)] public KEYBDINPUT ki;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct INPUT {
            public int type;
            public INPUTUNION u;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WNDCLASSEXW {
            public uint cbSize;
            public uint style;
            public IntPtr lpfnWndProc;
            public int cbClsExtra;
            public int cbWndExtra;
            public IntPtr hInstance;
            public IntPtr hIcon;
            public IntPtr hCursor;
            public IntPtr hbrBackground;
            public string lpszMenuName;
            public string lpszClassName;
            public IntPtr hIconSm;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MSG {
            public IntPtr hwnd;
            public uint message;
            public IntPtr wParam;
            public IntPtr lParam;
            public uint time;
            public int ptX;
            public int ptY;
        }

        private delegate IntPtr WndProcDelegate(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
        private static WndProcDelegate _wndProc;

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern ushort RegisterClassExW(ref WNDCLASSEXW lpwcx);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateWindowExW(uint exStyle, string className, string windowName, uint style, int x, int y, int w, int h, IntPtr parent, IntPtr menu, IntPtr inst, IntPtr param);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr DefWindowProcW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern IntPtr SetActiveWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern void SwitchToThisWindow(IntPtr hWnd, [MarshalAs(UnmanagedType.Bool)] bool fAltTab);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool BringWindowToTop(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern IntPtr SetFocus(IntPtr hWnd);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, [MarshalAs(UnmanagedType.Bool)] bool fAttach);

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        private static extern IntPtr GetShellWindow();

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

        [DllImport("user32.dll")]
        private static extern IntPtr WindowFromPoint(POINT Point);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetCursorPos(int X, int Y);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetCursorPos(out POINT lpPoint);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassNameW(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool PeekMessageW(out MSG lpMsg, IntPtr hWnd, uint minFilter, uint maxFilter, uint removeMsg);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TranslateMessage(ref MSG lpMsg);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr DispatchMessageW(ref MSG lpMsg);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyWindow(IntPtr hWnd);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetModuleHandleW(string lpModuleName);

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentProcessId();

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentThreadId();

        private static string GetSafeWindowClass(IntPtr hWnd) {
            if (hWnd == IntPtr.Zero) return "none";
            var sb = new StringBuilder(128);
            int len = GetClassNameW(hWnd, sb, sb.Capacity);
            if (len <= 0) return "none";
            var safe = new StringBuilder(48);
            for (int i = 0; i < sb.Length && safe.Length < 48; i++) {
                char c = sb[i];
                int code = (int)c;
                bool ok = (code >= 65 && code <= 90)
                    || (code >= 97 && code <= 122)
                    || (code >= 48 && code <= 57)
                    || code == 95 || code == 46 || code == 58 || code == 45;
                if (ok) safe.Append(c);
            }
            return (safe.Length > 0) ? safe.ToString() : "none";
        }

        private static void PumpMessages(IntPtr hwnd, int rounds, int sleepMs) {
            MSG msg;
            for (int p = 0; p < rounds; p++) {
                while (PeekMessageW(out msg, hwnd, 0, 0, PM_REMOVE)) {
                    TranslateMessage(ref msg);
                    DispatchMessageW(ref msg);
                }
                if (GetForegroundWindow() == hwnd) break;
                if (sleepMs > 0) System.Threading.Thread.Sleep(sleepMs);
            }
        }

        public static int RunProbe(string text) {
            _wndProc = (h, m, w, l) => DefWindowProcW(h, m, w, l);
            string clsName = "AvdBmProbe_" + GetCurrentProcessId();
            var wc = new WNDCLASSEXW {
                cbSize = (uint)Marshal.SizeOf(typeof(WNDCLASSEXW)),
                lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_wndProc),
                hInstance = GetModuleHandleW(null),
                lpszClassName = clsName
            };
            RegisterClassExW(ref wc);
            IntPtr hwnd = CreateWindowExW(WS_EX_TOPMOST, clsName, "AvdBmWin32Probe", 0x10CF0000, 10, 10, 200, 100, IntPtr.Zero, IntPtr.Zero, wc.hInstance, IntPtr.Zero);
            if (hwnd == IntPtr.Zero) {
                throw new InvalidOperationException("CreateWindowExW failed (win32Err=" + Marshal.GetLastWin32Error() + ").");
            }
            bool attachOk = false;
            bool hitMatch = false;
            bool clicked = false;
            string hitClass = "none";
            uint curPid = GetCurrentProcessId();
            try {
                // STARTF_USESHOWWINDOW (SW_HIDE) from Invoke-AvdUserTwinWatchdog overrides the first ShowWindow call per Win32 spec.
                ShowWindow(hwnd, SW_SHOW);
                ShowWindow(hwnd, SW_SHOW);
                SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
                SetForegroundWindow(hwnd);
                if (GetForegroundWindow() != hwnd) {
                    IntPtr curFg = GetForegroundWindow();
                    if (curFg == IntPtr.Zero) {
                        curFg = GetShellWindow();
                    }
                    uint unusedPid = 0;
                    uint fgTid = (curFg != IntPtr.Zero) ? GetWindowThreadProcessId(curFg, out unusedPid) : 0;
                    uint curTid = GetCurrentThreadId();
                    bool attached = false;
                    if (fgTid != 0 && fgTid != curTid) {
                        attached = AttachThreadInput(curTid, fgTid, true);
                        attachOk = attached;
                    }
                    try {
                        SwitchToThisWindow(hwnd, true);
                        ShowWindow(hwnd, SW_SHOW);
                        BringWindowToTop(hwnd);
                        SetActiveWindow(hwnd);
                        SetForegroundWindow(hwnd);
                        SetFocus(hwnd);
                    } finally {
                        if (attached) {
                            AttachThreadInput(curTid, fgTid, false);
                        }
                    }
                }
                PumpMessages(hwnd, 25, 20);
                if (GetForegroundWindow() != hwnd) {
                    int[][] positions = new int[][] { new int[] { 10, 10 }, new int[] { 260, 260 } };
                    foreach (int[] pos in positions) {
                        SetWindowPos(hwnd, HWND_TOPMOST, pos[0], pos[1], 200, 100, SWP_SHOWWINDOW);
                        PumpMessages(hwnd, 5, 15);
                        RECT rc;
                        if (!GetWindowRect(hwnd, out rc)) continue;
                        int cx = (rc.Left + rc.Right) / 2;
                        int cy = (rc.Top + rc.Bottom) / 2;
                        POINT oldPt;
                        bool haveOldPt = GetCursorPos(out oldPt);
                        try {
                            SetCursorPos(cx, cy);
                            POINT curPt;
                            if (!GetCursorPos(out curPt)) continue;
                            IntPtr hit = WindowFromPoint(curPt);
                            uint hitPid = 0;
                            if (hit != IntPtr.Zero) {
                                GetWindowThreadProcessId(hit, out hitPid);
                            }
                            hitClass = GetSafeWindowClass(hit);
                            hitMatch = (hit == hwnd && hitPid == curPid);
                            if (hitMatch) {
                                var mouseInputs = new INPUT[2];
                                mouseInputs[0].type = INPUT_MOUSE;
                                mouseInputs[0].u.mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
                                mouseInputs[1].type = INPUT_MOUSE;
                                mouseInputs[1].u.mi.dwFlags = MOUSEEVENTF_LEFTUP;
                                uint mouseSent = SendInput(2, mouseInputs, Marshal.SizeOf(typeof(INPUT)));
                                clicked = (mouseSent == 2);
                                PumpMessages(hwnd, 25, 20);
                            }
                        } finally {
                            if (haveOldPt) {
                                SetCursorPos(oldPt.X, oldPt.Y);
                            }
                        }
                        if (GetForegroundWindow() == hwnd) break;
                    }
                }
                IntPtr fg = GetForegroundWindow();
                uint fgPid = 0;
                if (fg != IntPtr.Zero) {
                    GetWindowThreadProcessId(fg, out fgPid);
                }
                if (fg != hwnd || fgPid != curPid) {
                    throw new InvalidOperationException(
                        "Refusing SendInput: owned probe window is not foreground (fg=" + fg
                        + ", fgPid=" + fgPid
                        + ", curPid=" + curPid
                        + ", fgClass=" + GetSafeWindowClass(fg)
                        + ", attachOk=" + attachOk
                        + ", hitMatch=" + hitMatch
                        + ", hitClass=" + hitClass
                        + ", clicked=" + clicked
                        + ").");
                }
                int sent = 0;
                foreach (char ch in text) {
                    if (ch < (char)0x20 || ch > (char)0x7E) throw new InvalidOperationException("Non-ASCII char rejected.");
                    var inputs = new INPUT[2];
                    inputs[0].type = INPUT_KEYBOARD;
                    inputs[0].u.ki.wScan = (ushort)ch;
                    inputs[0].u.ki.dwFlags = KEYEVENTF_UNICODE;
                    inputs[1].type = INPUT_KEYBOARD;
                    inputs[1].u.ki.wScan = (ushort)ch;
                    inputs[1].u.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
                    uint injected = SendInput(2, inputs, Marshal.SizeOf(typeof(INPUT)));
                    if (injected != 2) {
                        throw new InvalidOperationException("SendInput injected " + injected + " of 2 events (Win32 error " + Marshal.GetLastWin32Error() + ").");
                    }
                    sent++;
                }
                MSG msg;
                for (int p = 0; p < 5; p++) {
                    while (PeekMessageW(out msg, hwnd, 0, 0, PM_REMOVE)) {
                        TranslateMessage(ref msg);
                        DispatchMessageW(ref msg);
                    }
                    System.Threading.Thread.Sleep(10);
                }
                return sent;
            } finally {
                DestroyWindow(hwnd);
            }
        }
    }
}
'
        Add-Type -Language CSharp -TypeDefinition $probeCs -OutputAssembly $probeDllPath -ErrorAction Stop
    }
    Assert-NoReparsePoint -Path $probeScriptPath
    if (-not (Test-Path -LiteralPath $probeScriptPath -PathType Leaf)) {
        $probeScriptContent = @'
param([string]$DllPath, [string]$Text = 'avdbm')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    foreach ($ch in $Text.ToCharArray()) {
        $c = [int]$ch
        if ($c -lt 0x20 -or $c -gt 0x7E) { throw 'Only inert printable ASCII allowed.' }
    }
    Add-Type -Path $DllPath
    $sentCount = [AvdBenchmark.TwinWin32Probe]::RunProbe($Text)
    Write-Output "WIN32_PROBE_OK:$sentCount"
} catch {
    $ex = $_.Exception
    while ($null -ne $ex.InnerException) {
        $ex = $ex.InnerException
    }
    $msg = ([string]$ex.Message) -replace '[\r\n]+', ' '
    [Console]::Error.WriteLine("WIN32_PROBE_ERR: $msg")
    exit 1
}
'@
        [System.IO.File]::WriteAllText($probeScriptPath, $probeScriptContent, [System.Text.UTF8Encoding]::new($false))
    }
    $null = Initialize-TwinDesktopInterop
    $null = [AvdBenchmark.TwinDesktopGuard]::AllowAnyForeground()
    $pwshExe = (Get-Process -Id $PID).Path
    $maxAttempts = 2
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        $probeRes = Invoke-AvdUserTwinWatchdog `
            -FilePath $pwshExe `
            -ArgumentList @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $probeScriptPath, '-DllPath', $probeDllPath, '-Text', $probeText) `
            -TimeoutSeconds 30 `
            -WorkingDirectory $HarnessDir
        if ((-not $probeRes.TimedOut) -and ($probeRes.ExitCode -eq 0)) {
            return
        }
        $isNotFg = ([string]$probeRes.Stderr) -match 'owned probe window is not foreground'
        if ($isNotFg -and $attempt -lt $maxAttempts) {
            Start-Sleep -Milliseconds 500
            $null = [AvdBenchmark.TwinDesktopGuard]::AllowAnyForeground()
            continue
        }
        $errSummary = ([string]$probeRes.Stderr).Trim()
        throw "Win32 input probe failed (ExitCode=$($probeRes.ExitCode), TimedOut=$($probeRes.TimedOut)): $errSummary"
    }
}

$script:CurrentPhase = 'startup'
$script:attempted = 0
$script:succeeded = 0
$script:timedOutCount = 0

try {

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$twinModulePath = Join-Path $PSScriptRoot 'AvdUserTwin.psm1'
$perfMonScript = if (-not [string]::IsNullOrWhiteSpace($PerfMonScriptPath)) {
    $PerfMonScriptPath
} else {
    Join-Path $repoRoot 'scripts' 'probes' 'Measure-AvdInputDelayPerfMon.ps1'
}

Import-Module $twinModulePath -Force -ErrorAction Stop

if (-not (Test-Path -LiteralPath $perfMonScript -PathType Leaf)) {
    throw "PerfMon probe script not found: $perfMonScript"
}
Assert-NoReparsePoint -Path $perfMonScript

if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $repoRoot 'templates' 'user-twin' 'application.offline.json'
}
if ([string]::IsNullOrWhiteSpace($TimelinePath)) {
    $TimelinePath = Join-Path $repoRoot 'templates' 'user-twin' "timeline.$Persona.json"
}

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "Offline application config not found: $ConfigPath"
}
if (-not (Test-Path -LiteralPath $TimelinePath -PathType Leaf)) {
    throw "Persona timeline file not found: $TimelinePath"
}
Assert-NoReparsePoint -Path $ConfigPath
Assert-NoReparsePoint -Path $TimelinePath

$configObj = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
$cfgCheck = Test-AvdUserTwinConfig -Config $configObj
if (-not $cfgCheck.IsValid) {
    throw "Invalid offline twin config: $($cfgCheck.Errors -join '; ')"
}

$timelineObj = Get-Content -LiteralPath $TimelinePath -Raw | ConvertFrom-Json
$tlCheck = Test-AvdUserTwinTimeline -Timeline $timelineObj
if (-not $tlCheck.IsValid) {
    throw "Invalid twin persona timeline: $($tlCheck.Errors -join '; ')"
}
if ([string]$timelineObj.persona -ne $Persona) {
    throw "Timeline persona '$($timelineObj.persona)' does not match requested -Persona '$Persona'."
}

if ($AllowBrowserHandlers -and (-not $BrowserPreflightPassed)) {
    throw 'Browser handlers require -BrowserPreflightPassed confirming Job Object and mock sidecar pre-flight passed.'
}

if ([string]::IsNullOrWhiteSpace($SessionSid)) {
    $SessionSid = "session-$PID"
}

Assert-NoReparsePoint -Path $ScratchRoot
$paths = Resolve-AvdUserTwinPaths `
    -SessionSid $SessionSid `
    -ScratchRoot $ScratchRoot `
    -LocalAppDataRoot $LocalAppDataRoot `
    -EnableFslogixSoak:$EnableFslogixSoak

# Verify binary and MIT-only manifest before executing a real process.
$script:CurrentPhase = 'manifest'
if ($null -eq $StepExecutor) {
    if (-not (Test-Path -LiteralPath $TwinBinaryPath -PathType Leaf)) {
        throw "Twin binary not found: $TwinBinaryPath"
    }
    Assert-NoReparsePoint -Path $TwinBinaryPath
    $binDir = Split-Path -Parent (Resolve-Path -LiteralPath $TwinBinaryPath).Path
    $effectiveManifestPath = if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) {
        $ManifestPath
    } else {
        $sibling = Join-Path $binDir 'manifest.sha256.json'
        if (Test-Path -LiteralPath $sibling -PathType Leaf) { $sibling } else { '' }
    }
    if ($AllowBrowserHandlers -and [string]::IsNullOrWhiteSpace($effectiveManifestPath)) {
        throw 'Browser handlers require a verified manifest.sha256.json pinning ghosts.exe and msedgedriver.exe.'
    }
    if (-not [string]::IsNullOrWhiteSpace($effectiveManifestPath)) {
        if (-not (Test-Path -LiteralPath $effectiveManifestPath -PathType Leaf)) {
            throw "Twin manifest not found: $effectiveManifestPath"
        }
        Assert-NoReparsePoint -Path $effectiveManifestPath
        $manifestObj = Get-Content -LiteralPath $effectiveManifestPath -Raw | ConvertFrom-Json
        $mitCheck = Test-AvdUserTwinManifestMitOnly -Manifest $manifestObj -RequireWebDriver:$AllowBrowserHandlers
        if (-not $mitCheck.IsValid) {
            throw "Twin manifest failed MIT-only validation: $($mitCheck.Errors -join '; ')"
        }
        $manifestRoot = Split-Path -Parent (Resolve-Path -LiteralPath $effectiveManifestPath).Path
        $resolvedBin = (Resolve-Path -LiteralPath $TwinBinaryPath).Path
        $binRel = [System.IO.Path]::GetRelativePath($manifestRoot, $resolvedBin).Replace('\', '/')
        $binEntry = @($manifestObj.files | Where-Object { ([string]$_.path).Replace('\', '/') -ieq $binRel })
        if ($binEntry.Count -eq 0) {
            throw "Twin binary '$binRel' is not listed in manifest: $effectiveManifestPath"
        }
        $actualSha = (Get-FileHash -LiteralPath $resolvedBin -Algorithm SHA256).Hash.ToLowerInvariant()
        $expectedSha = ([string]$binEntry[0].sha256).ToLowerInvariant()
        if ($actualSha -ne $expectedSha) {
            throw "Twin binary SHA-256 mismatch for '$binRel' (expected $expectedSha, got $actualSha)."
        }

        if ($AllowBrowserHandlers) {
            $driverExpectedPath = Join-Path $binDir 'msedgedriver.exe'
            $driverRel = [System.IO.Path]::GetRelativePath($manifestRoot, $driverExpectedPath).Replace('\', '/')
            $driverEntry = @($manifestObj.files | Where-Object { ([string]$_.path).Replace('\', '/') -ieq $driverRel })
            if ($driverEntry.Count -eq 0) {
                throw "Pre-staged WebDriver '$driverRel' is not listed in manifest: $effectiveManifestPath"
            }
            $driverExpectedSha = ([string]$driverEntry[0].sha256).ToLowerInvariant()
            $driverCheck = Test-AvdUserTwinWebDriverStaging `
                -TwinBinaryPath $resolvedBin `
                -DriverFileName 'msedgedriver.exe' `
                -ExpectedSha256 $driverExpectedSha `
                -ExpectedBrowserMajorVersion $ExpectedBrowserMajorVersion
            if (-not $driverCheck.IsValid) {
                throw "Offline WebDriver staging check failed: $($driverCheck.Errors -join '; ')"
            }
        }
    }
}

$browserHandlerNames = @('BrowserEdge', 'BrowserChrome')

try {
    # Note: Upstream GHOSTS ApplicationDetails.cs resolves config/application.json relative to ghosts.exe (InstalledPath),
    # while setting WorkingDirectory to HarnessDir routes nlog.config relative logs/ into per-SID scratch.
    # OneShot mode avoids writing config/logs under %ProgramFiles%.
    $configDir = Split-Path -Parent $paths.ConfigPath
    New-Item -ItemType Directory -Path $configDir -Force | Out-Null
    New-Item -ItemType Directory -Path $paths.LogDir -Force | Out-Null
    Copy-Item -LiteralPath $ConfigPath -Destination $paths.ConfigPath -Force
    Copy-Item -LiteralPath $TimelinePath -Destination $paths.TimelinePath -Force

    if ($null -ne $paths.FslogixWorkDir) {
        New-Item -ItemType Directory -Path $paths.FslogixWorkDir -Force | Out-Null
    }

    if ($ExecutionMode -eq 'Timeline') {
        # Pre-create empty stop.txt so upstream Orchestrator.cs FileSystemWatcher.Changed fires reliably on write.
        Set-Content -LiteralPath $paths.StopFilePath -Value '' -Encoding ascii -NoNewline
    }

    $effectiveSessionId = $SessionId
    if ($effectiveSessionId -lt 0 -and $null -eq $PerfMonSampler -and $IsWindows) {
        $procSid = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
        if ($procSid -ge 1) {
            $effectiveSessionId = $procSid
        }
    }

    $perfOutPath = Join-Path $paths.HarnessDir 'perfmon-input-delay.json'
    $perfProc = $null
    $perfStdoutTask = $null
    $perfStderrTask = $null
    $perfDelayScriptPath = ''
    $perfMaxWaitMs = ($PerfMonSampleCount * $PerfMonSampleIntervalMs) + ($WarmupSeconds * 1000) + 60000

    $startConcurrentPerfMon = {
        param([int]$InitialDelaySec)
        if ($null -ne $PerfMonSampler) { return }
        $pwshExe = (Get-Process -Id $PID).Path
        $psi = [System.Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $pwshExe
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.WorkingDirectory = $paths.HarnessDir
        [void]$psi.ArgumentList.Add('-NoLogo')
        [void]$psi.ArgumentList.Add('-NoProfile')
        [void]$psi.ArgumentList.Add('-NonInteractive')

        if ($InitialDelaySec -gt 0) {
            $perfDelayScriptPath = Join-Path $paths.HarnessDir 'perfmon-delayed.ps1'
            $delayWrapper = @'
param(
    [int]$DelaySeconds,
    [string]$TargetScript,
    [int]$SampleCount,
    [int]$SampleIntervalMs,
    [int]$SessionId,
    [string]$OutputPath,
    [int]$AllowEmpty
)
if ($DelaySeconds -gt 0) { Start-Sleep -Seconds $DelaySeconds }
$p = @{
    SampleCount      = $SampleCount
    SampleIntervalMs = $SampleIntervalMs
    SessionId        = $SessionId
    OutputPath       = $OutputPath
}
if ($AllowEmpty -eq 1) { $p['AllowEmptySampleForTest'] = $true }
& $TargetScript @p | Out-Null
'@
            [System.IO.File]::WriteAllText($perfDelayScriptPath, $delayWrapper, [System.Text.UTF8Encoding]::new($false))
            [void]$psi.ArgumentList.Add('-File')
            [void]$psi.ArgumentList.Add($perfDelayScriptPath)
            [void]$psi.ArgumentList.Add('-DelaySeconds')
            [void]$psi.ArgumentList.Add([string]$InitialDelaySec)
            [void]$psi.ArgumentList.Add('-TargetScript')
            [void]$psi.ArgumentList.Add($perfMonScript)
            [void]$psi.ArgumentList.Add('-SampleCount')
            [void]$psi.ArgumentList.Add([string]$PerfMonSampleCount)
            [void]$psi.ArgumentList.Add('-SampleIntervalMs')
            [void]$psi.ArgumentList.Add([string]$PerfMonSampleIntervalMs)
            [void]$psi.ArgumentList.Add('-SessionId')
            [void]$psi.ArgumentList.Add([string]$effectiveSessionId)
            [void]$psi.ArgumentList.Add('-OutputPath')
            [void]$psi.ArgumentList.Add($perfOutPath)
            [void]$psi.ArgumentList.Add('-AllowEmpty')
            [void]$psi.ArgumentList.Add($(if ($AllowEmptyInputDelay) { '1' } else { '0' }))
        } else {
            [void]$psi.ArgumentList.Add('-File')
            [void]$psi.ArgumentList.Add($perfMonScript)
            [void]$psi.ArgumentList.Add('-SampleCount')
            [void]$psi.ArgumentList.Add([string]$PerfMonSampleCount)
            [void]$psi.ArgumentList.Add('-SampleIntervalMs')
            [void]$psi.ArgumentList.Add([string]$PerfMonSampleIntervalMs)
            [void]$psi.ArgumentList.Add('-SessionId')
            [void]$psi.ArgumentList.Add([string]$effectiveSessionId)
            [void]$psi.ArgumentList.Add('-OutputPath')
            [void]$psi.ArgumentList.Add($perfOutPath)
            if ($AllowEmptyInputDelay) {
                [void]$psi.ArgumentList.Add('-AllowEmptySampleForTest')
            }
        }

        $pObj = [System.Diagnostics.Process]::new()
        $pObj.StartInfo = $psi
        [void]$pObj.Start()
        $pObj.StandardInput.Close()
        $script:perfStdoutTask = $pObj.StandardOutput.ReadToEndAsync()
        $script:perfStderrTask = $pObj.StandardError.ReadToEndAsync()
        $script:perfProc = $pObj
    }

    $durations = [System.Collections.Generic.List[double]]::new()
    $attempted = 0
    $succeeded = 0
    $timedOutCount = 0
    $effectiveTimeoutSec = if ($ExecutionMode -eq 'OneShot') { [double]$StepTimeoutSec } else { [double]$RunDurationSec }
    $censoredLowerBoundMs = [Math]::Round($effectiveTimeoutSec * 1000.0, 1)
    $steadySw = $null

    if ($ExecutionMode -eq 'OneShot') {
        $eligible = @($timelineObj.handlers | Where-Object {
            $AllowBrowserHandlers -or ($browserHandlerNames -notcontains [string]$_.handler)
        })
        if ($eligible.Count -eq 0) {
            throw 'Zero eligible handlers remain after filtering browser handlers.'
        }

        $totalWeight = 0
        foreach ($h in $eligible) {
            $totalWeight += [int]$h.weightPct
        }
        if ($totalWeight -le 0) {
            throw 'Eligible handler weights must be positive.'
        }

        $rng = [System.Random]::new($Seed)
        $invokeOneShotStep = {
            param([bool]$RecordMetrics)
            if ($RequireUnlockedDesktop) {
                Assert-TwinUnlockedDesktop -Checker $DesktopStateChecker
            }

            $pick = $rng.Next(0, $totalWeight)
            $cursor = 0
            $selected = $eligible[0]
            foreach ($h in $eligible) {
                $cursor += [int]$h.weightPct
                if ($pick -lt $cursor) {
                    $selected = $h
                    break
                }
            }

            $handlerName = [string]$selected.handler
            $commands = @($selected.commands)
            $cmdIdx = $rng.Next(0, $commands.Count)
            $command = [string]$commands[$cmdIdx]

            $argList = @('--handle', $handlerName.ToLowerInvariant(), '--command', $command, '--json')
            if ($browserHandlerNames -contains $handlerName -and $selected.PSObject.Properties['mockUrls']) {
                $urls = @($selected.mockUrls)
                if ($urls.Count -gt 0) {
                    $urlIdx = $rng.Next(0, $urls.Count)
                    $argList += @('--arg', [string]$urls[$urlIdx])
                }
            }

            $stepResult = if ($null -ne $StepExecutor) {
                & $StepExecutor $TwinBinaryPath $argList $StepTimeoutSec $paths.HarnessDir ''
            } else {
                $twinDir = Split-Path -Parent (Resolve-Path -LiteralPath $TwinBinaryPath).Path
                Invoke-AvdUserTwinWatchdog `
                    -FilePath $TwinBinaryPath `
                    -ArgumentList $argList `
                    -TimeoutSeconds $StepTimeoutSec `
                    -WorkingDirectory $paths.HarnessDir `
                    -EnvironmentVariables @{ SE_OFFLINE = 'true'; SE_AVOID_STATS = 'true'; PATH = "$twinDir;$($env:PATH)" }
            }

            if ($EnableWin32InputProbe) {
                Invoke-TwinWin32InputProbe -HarnessDir $paths.HarnessDir -TargetSessionId $effectiveSessionId -Runner $Win32InputProbeRunner
            }

            if (-not $RecordMetrics) { return }

            $script:attempted++
            $isTimedOut = ($null -ne $stepResult -and $stepResult.PSObject.Properties['TimedOut'] -and [bool]$stepResult.TimedOut)
            if ($isTimedOut) {
                $script:timedOutCount++
                $durations.Add($censoredLowerBoundMs)
                return
            }

            $exitCode = if ($null -ne $stepResult -and $stepResult.PSObject.Properties['ExitCode']) { [int]$stepResult.ExitCode } else { 1 }
            $rawDur = if ($null -ne $stepResult -and $stepResult.PSObject.Properties['DurationMs']) { [double]$stepResult.DurationMs } else { 0.0 }
            $durations.Add([Math]::Round([Math]::Max(0.0, $rawDur), 1))

            $stepOk = ($exitCode -eq 0)
            if ($stepOk -and $null -ne $stepResult -and $stepResult.PSObject.Properties['Stderr']) {
                $stderrStr = [string]$stepResult.Stderr
                if ($stderrStr -match 'HandlerCrashed|"Code"\s*:\s*"HandlerCrashed"') {
                    $stepOk = $false
                }
            }
            if ($stepOk -and $null -ne $stepResult -and $stepResult.PSObject.Properties['Stdout']) {
                $stdoutStr = [string]$stepResult.Stdout
                if (-not [string]::IsNullOrWhiteSpace($stdoutStr)) {
                    $trimmedOut = $stdoutStr.Trim()
                    if ($trimmedOut.StartsWith('{')) {
                        try {
                            $parsedOut = $trimmedOut | ConvertFrom-Json -ErrorAction Stop
                            if ($parsedOut.PSObject.Properties['success'] -and ($parsedOut.success -is [bool]) -and (-not $parsedOut.success)) {
                                $stepOk = $false
                            }
                            if ($stepOk -and ($browserHandlerNames -contains $handlerName) -and ($null -ne $parsedOut.PSObject.Properties['results'])) {
                                $resVal = $parsedOut.PSObject.Properties['results'].Value
                                if ($null -eq $resVal -or @($resVal).Count -eq 0) {
                                    $stepOk = $false
                                }
                            }
                        } catch {
                            # Ignore non-JSON stdout lines; exit code governs.
                        }
                    }
                }
            }
            if ($stepOk) {
                $script:succeeded++
            }
        }

        if ($WarmupSeconds -gt 0) {
            $script:CurrentPhase = 'warmup'
            $warmupSw = [System.Diagnostics.Stopwatch]::StartNew()
            while ($warmupSw.Elapsed.TotalSeconds -lt $WarmupSeconds) {
                & $invokeOneShotStep $false
                $warmRem = $WarmupSeconds - $warmupSw.Elapsed.TotalSeconds
                if ($warmRem -gt 0.05) {
                    Start-Sleep -Milliseconds ([int][Math]::Ceiling([Math]::Min(1.0, $warmRem) * 1000.0))
                }
            }
            $warmupSw.Stop()
        }

        $script:CurrentPhase = 'steady-state'
        $steadySw = [System.Diagnostics.Stopwatch]::StartNew()
        & $startConcurrentPerfMon 0

        if ($TargetDurationSec -le 0) {
            for ($i = 0; $i -lt $StepCount; $i++) {
                & $invokeOneShotStep $true
            }
        } else {
            $paceIntervalSec = [Math]::Min(15.0, [Math]::Max(0.1, [double]$TargetDurationSec / [double][Math]::Max(1, $StepCount)))
            do {
                & $invokeOneShotStep $true
                $remSec = $TargetDurationSec - $steadySw.Elapsed.TotalSeconds
                if ($remSec -gt 0.05) {
                    Start-Sleep -Milliseconds ([int][Math]::Ceiling([Math]::Min($paceIntervalSec, $remSec) * 1000.0))
                }
            } while ($steadySw.Elapsed.TotalSeconds -lt $TargetDurationSec)
        }
    } else {
        if ($RequireUnlockedDesktop) {
            Assert-TwinUnlockedDesktop -Checker $DesktopStateChecker
        }
        $script:CurrentPhase = 'steady-state'
        $steadySw = [System.Diagnostics.Stopwatch]::StartNew()
        & $startConcurrentPerfMon $WarmupSeconds

        $attempted = 1
        $runResult = if ($null -ne $StepExecutor) {
            & $StepExecutor $TwinBinaryPath @() $RunDurationSec $paths.HarnessDir $paths.StopFilePath
        } else {
            $twinDir = Split-Path -Parent (Resolve-Path -LiteralPath $TwinBinaryPath).Path
            Invoke-AvdUserTwinWatchdog `
                -FilePath $TwinBinaryPath `
                -ArgumentList @() `
                -TimeoutSeconds $RunDurationSec `
                -WorkingDirectory $paths.HarnessDir `
                -StopFilePath $paths.StopFilePath `
                -EnvironmentVariables @{ SE_OFFLINE = 'true'; SE_AVOID_STATS = 'true'; PATH = "$twinDir;$($env:PATH)" }
        }

        if ($EnableWin32InputProbe) {
            Invoke-TwinWin32InputProbe -HarnessDir $paths.HarnessDir -TargetSessionId $effectiveSessionId -Runner $Win32InputProbeRunner
        }

        $isTimedOut = ($null -ne $runResult -and $runResult.PSObject.Properties['TimedOut'] -and [bool]$runResult.TimedOut)
        if ($isTimedOut) {
            $timedOutCount = 1
            $durations.Add($censoredLowerBoundMs)
        } else {
            $exitCode = if ($null -ne $runResult -and $runResult.PSObject.Properties['ExitCode']) { [int]$runResult.ExitCode } else { 1 }
            $rawDur = if ($null -ne $runResult -and $runResult.PSObject.Properties['DurationMs']) { [double]$runResult.DurationMs } else { 0.0 }
            $durations.Add([Math]::Round([Math]::Max(0.0, $rawDur), 1))
            if ($exitCode -eq 0) {
                $succeeded = 1
            } elseif ($exitCode -eq -1) {
                $stopCandidates = [System.Collections.Generic.List[string]]::new()
                if (-not [string]::IsNullOrWhiteSpace($paths.StopFilePath)) {
                    $stopCandidates.Add($paths.StopFilePath)
                }
                if (-not [string]::IsNullOrWhiteSpace($TwinBinaryPath)) {
                    $twinDir = Split-Path -Parent $TwinBinaryPath
                    if (-not [string]::IsNullOrWhiteSpace($twinDir)) {
                        $stopCandidates.Add((Join-Path $twinDir 'config' 'stop.txt'))
                    }
                }
                foreach ($candidate in $stopCandidates) {
                    if (Test-NonEmptyRegularFile -Path $candidate) {
                        $succeeded = 1
                        break
                    }
                }
            }
        }
    }

    $durArray = $durations.ToArray()
    $sortedDur = @($durArray | Sort-Object)
    $actionLatencyDist = [ordered]@{
        n                  = [int]$durArray.Count
        quantileMethod     = 'exact-hf7'
        censoredCount      = [int]$timedOutCount
        censoredLowerBound = $censoredLowerBoundMs
        stepTimeoutSec     = $effectiveTimeoutSec
        p10                = Get-TwinPercentile -Samples $sortedDur -Percentile 10 -Digits 1
        p50                = Get-TwinPercentile -Samples $sortedDur -Percentile 50 -Digits 1
        p90                = Get-TwinPercentile -Samples $sortedDur -Percentile 90 -Digits 1
        p95                = Get-TwinPercentile -Samples $sortedDur -Percentile 95 -Digits 1
        p99                = Get-TwinPercentile -Samples $sortedDur -Percentile 99 -Digits 1
        min                = [Math]::Round([double]$sortedDur[0], 1)
        max                = [Math]::Round([double]$sortedDur[$sortedDur.Count - 1], 1)
    }

    $nonTimeoutFailedCount = $attempted - $succeeded - $timedOutCount
    $successRatePct = [Math]::Round(([double]$succeeded / [double]$attempted) * 100.0, 1)

    $script:CurrentPhase = 'perfmon'
    $perf = $null
    if ($null -ne $PerfMonSampler) {
        $perfParams = @{
            SampleCount      = $PerfMonSampleCount
            SampleIntervalMs = $PerfMonSampleIntervalMs
            SessionId        = $effectiveSessionId
            CounterSampler   = $PerfMonSampler
        }
        if ($AllowEmptyInputDelay) {
            $perfParams['AllowEmptySampleForTest'] = $true
        }
        $perf = & $perfMonScript @perfParams
    } else {
        $remainingWaitMs = [int][Math]::Max(1000.0, $perfMaxWaitMs - $steadySw.Elapsed.TotalMilliseconds)
        $perfDone = $perfProc.WaitForExit($remainingWaitMs)
        if (-not $perfDone) {
            try { $perfProc.Kill($true) } catch { }
            [void]$perfProc.WaitForExit(2000)
            throw "Concurrent PerfMon collector timed out after $perfMaxWaitMs ms."
        }
        $perfOutText = ''
        $perfErrText = ''
        try {
            if ($null -ne $perfStdoutTask -and $perfStdoutTask.Wait(2000)) { $perfOutText = $perfStdoutTask.Result }
            if ($null -ne $perfStderrTask -and $perfStderrTask.Wait(2000)) { $perfErrText = $perfStderrTask.Result }
        } catch { }
        if ($perfProc.ExitCode -ne 0) {
            throw "Concurrent PerfMon collector failed (ExitCode=$($perfProc.ExitCode)): $perfErrText $perfOutText"
        }
        if (-not (Test-Path -LiteralPath $perfOutPath -PathType Leaf)) {
            throw "Concurrent PerfMon collector did not write expected output: $perfOutPath"
        }
        Assert-NoReparsePoint -Path $perfOutPath
        $perf = Get-Content -LiteralPath $perfOutPath -Raw | ConvertFrom-Json
    }

    if ($null -ne $steadySw) {
        $steadySw.Stop()
    }
    $measuredTotalHours = if ($ExecutionMode -eq 'Timeline' -and $WarmupSeconds -gt 0) {
        [Math]::Max(0.0, $steadySw.Elapsed.TotalHours - ([double]$WarmupSeconds / 3600.0))
    } else {
        $steadySw.Elapsed.TotalHours
    }
    $isDualMock = ($null -ne $StepExecutor) -and ($null -ne $PerfMonSampler)
    $effectiveWindowHours = if ($isDualMock -and (-not $UseMeasuredWindowHours)) {
        [double]$WindowHours
    } else {
        [Math]::Max(0.000001, [Math]::Round($measuredTotalHours, 6))
    }

    $metrics = [ordered]@{
        actionLatencyMs    = $actionLatencyDist
        stepSuccessRatePct = $successRatePct
    }
    if ($nonTimeoutFailedCount -eq 0) {
        $metrics['stepTimeoutRatePct'] = [Math]::Round(100.0 - $successRatePct, 1)
    }

    $sessDelay = $perf.sessionMaxInputDelayMs
    if ($null -ne $sessDelay -and [int]$sessDelay.n -ge 1) {
        $metrics['inputDelayMs'] = [ordered]@{
            n              = [int]$sessDelay.n
            quantileMethod = [string]$sessDelay.quantileMethod
            p50            = [double]$sessDelay.p50
            p90            = [double]$sessDelay.p90
            p95            = [double]$sessDelay.p95
            p99            = [double]$sessDelay.p99
        }
    }

    $telemetryIntegrity = [ordered]@{
        dailyCapTruncated      = $false
        ingestionFlushComplete = $true
        allLogsUsed            = $false
    }

    if ($ProfileId -eq 'host-logon-storm') {
        $gate = 'insufficient'
    } else {
        $hasInputDelay = $metrics.Contains('inputDelayMs')
        if ((-not $hasInputDelay) -or ([int]$metrics['inputDelayMs']['n'] -lt 20) -or ($effectiveWindowHours -lt 0.25) -or ($null -eq $metrics['inputDelayMs']['p95'])) {
            $gate = 'insufficient'
        } elseif ([double]$metrics['inputDelayMs']['p95'] -gt 100.0) {
            $gate = 'fail'
        } else {
            $gate = 'pass'
        }
    }

    $defaultClaims = if ($ProfileId -eq 'host-logon-storm') {
        @([ordered]@{ claim = 'ref:fslogix-prerequisites#exclusion-scope'; observation = 'obs:fslogix-exclusions-partial'; verdict = 'extends' })
    } else {
        @([ordered]@{ claim = 'ref:session-host-sizing#multisession-vcpu-range'; observation = 'obs:sizing-floor-not-measured'; verdict = 'extends' })
    }

    $measured = [ordered]@{
        schema              = 'avd-benchmark-measured/v1'
        profileId           = $ProfileId
        source              = 'sandbox'
        workloadClass       = $Persona
        manifestCommit      = $ManifestCommit
        sampleHostsCount    = [int]$SampleHostsCount
        sampleSessionsCount = [int]$SampleSessionsCount
        windowHours         = [double]$effectiveWindowHours
        gate                = $gate
        extensions          = [ordered]@{
            generator = [ordered]@{
                kind    = 'user-twin'
                version = $TwinVersion
                persona = $Persona
            }
        }
        telemetryIntegrity  = $telemetryIntegrity
        metrics             = $metrics
        claims              = @($defaultClaims)
    }

    $script:CurrentPhase = 'emit'
    $jsonText = $measured | ConvertTo-Json -Depth 10
    Assert-TwinTextNoLeaks -Text $jsonText -Label 'user-twin measured output'

    $outDir = Split-Path -Parent $OutputPath
    if (-not [string]::IsNullOrWhiteSpace($outDir) -and (-not (Test-Path -LiteralPath $outDir -PathType Container))) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    Set-Content -LiteralPath $OutputPath -Value $jsonText -Encoding utf8NoBOM

    $script:CurrentPhase = 'complete'
    Write-TwinStatusFile -Status 'ok'
    return $measured
} finally {
    if ($null -ne $perfProc) {
        try {
            if (-not $perfProc.HasExited) {
                $perfProc.Kill($true)
            }
        } catch { }
        $perfProc.Dispose()
    }
    if ($CleanupScratch) {
        if (Test-Path -LiteralPath $paths.HarnessDir) {
            Remove-AvdUserTwinSafeDirectory -DirectoryPath $paths.HarnessDir
        }
        if ($null -ne $paths.FslogixWorkDir -and (Test-Path -LiteralPath $paths.FslogixWorkDir)) {
            Remove-AvdUserTwinSafeDirectory -DirectoryPath $paths.FslogixWorkDir
        }
    }
}
} catch {
    Write-TwinStatusFile -Status 'error' -ErrorRecord $_
    throw
}
