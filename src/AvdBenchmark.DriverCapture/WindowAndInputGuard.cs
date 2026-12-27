// Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using AvdBenchmark.Beacon;
using Microsoft.Win32.SafeHandles;

namespace AvdBenchmark.DriverCapture
{
    internal sealed class ClientProcessIdentity
    {
        public uint Pid;
        public long CreationTimeUtcTicks;
        public string FullExePath;
    }

    internal sealed class HeldInputEntry
    {
        public string Kind;
        public int Code;
        public bool Extended;
        public string Button;
    }

    internal sealed class HeldInputLedgerData
    {
        public uint OwnerPid;
        public long OwnerCreationTimeUtcTicks;
        public List<HeldInputEntry> Entries = new List<HeldInputEntry>();
    }

    internal static class WindowAndInputGuard
    {
        private const int WtsCurrentSession = -1;
        private const int WtsSessionInfoEx = 25;
        private const int WtsActive = 0;
        private const int WtsSessionStateLock = 0;
        private const int UoiName = 2;
        private const uint ProcessQueryLimitedInformation = 0x1000;
        private const uint StillActive = 259;

        private const uint InputMouse = 0;
        private const uint InputKeyboard = 1;
        private const uint KeyeventfExtendedKey = 0x0001;
        private const uint KeyeventfKeyUp = 0x0002;
        private const uint MouseeventfLeftDown = 0x0002;
        private const uint MouseeventfLeftUp = 0x0004;
        private const uint MouseeventfRightDown = 0x0008;
        private const uint MouseeventfRightUp = 0x0010;
        private const uint MouseeventfMiddleDown = 0x0020;
        private const uint MouseeventfMiddleUp = 0x0040;

        private const uint GenericRead = 0x80000000;
        private const uint FileShareRead = 0x00000001;
        private const uint OpenExisting = 3;
        private const uint FileAttributeReparsePoint = 0x00000400;
        private const uint FileAttributeDirectory = 0x00000010;
        private const uint FileFlagOpenReparsePoint = 0x00200000;
        private const uint InvalidFileAttributes = 0xFFFFFFFF;
        private const int SeFileObject = 1;
        private const uint OwnerSecurityInformation = 0x00000001;
        private const int MaxLedgerBytes = 65536;
        private const int MaxLedgerEntries = 64;

        private const int LogPixelsX = 88;
        private const int LogPixelsY = 90;

        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool WTSQuerySessionInformationW(
            IntPtr hServer,
            int sessionId,
            int wtsInfoClass,
            out IntPtr ppBuffer,
            out int pBytesReturned);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr pMemory);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool GetUserObjectInformationW(
            IntPtr hObj,
            int nIndex,
            StringBuilder pvInfo,
            int nLength,
            out int lpnLengthNeeded);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll")]
        internal static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint SendInput(uint nInputs, [In] INPUT[] pInputs, int cbSize);

        [DllImport("user32.dll")]
        private static extern uint GetDpiForWindow(IntPtr hwnd);

        [DllImport("user32.dll")]
        private static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("gdi32.dll")]
        private static extern int GetDeviceCaps(IntPtr hdc, int index);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(
            IntPtr hProcess,
            out long lpCreationTime,
            out long lpExitTime,
            out long lpKernelTime,
            out long lpUserTime);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageNameW(
            IntPtr hProcess,
            uint dwFlags,
            StringBuilder lpExeName,
            ref uint lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern uint GetFileAttributesW(string lpFileName);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(
            SafeFileHandle hFile,
            out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("advapi32.dll", SetLastError = false)]
        private static extern uint GetSecurityInfo(
            SafeFileHandle handle,
            int objectType,
            uint securityInfo,
            out IntPtr ppsidOwner,
            out IntPtr ppsidGroup,
            out IntPtr ppDacl,
            out IntPtr ppSacl,
            out IntPtr ppSecurityDescriptor);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION
        {
            public uint FileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MOUSEINPUT
        {
            public int dx;
            public int dy;
            public uint mouseData;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct KEYBDINPUT
        {
            public ushort wVk;
            public ushort wScan;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct HARDWAREINPUT
        {
            public uint uMsg;
            public ushort wParamL;
            public ushort wParamH;
        }

        [StructLayout(LayoutKind.Explicit)]
        private struct INPUT_UNION
        {
            [FieldOffset(0)]
            public MOUSEINPUT mi;
            [FieldOffset(0)]
            public KEYBDINPUT ki;
            [FieldOffset(0)]
            public HARDWAREINPUT hi;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct INPUT
        {
            public uint type;
            public INPUT_UNION u;
        }

        public static bool IsInteractiveDesktopUnlocked()
        {
            IntPtr pBuf = IntPtr.Zero;
            int bytesReturned;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, WtsCurrentSession, WtsSessionInfoEx, out pBuf, out bytesReturned) || pBuf == IntPtr.Zero)
            {
                return false;
            }
            try
            {
                if (bytesReturned < 20)
                {
                    return false;
                }
                int level = Marshal.ReadInt32(pBuf, 0);
                int sessionState = Marshal.ReadInt32(pBuf, 12);
                int sessionFlags = Marshal.ReadInt32(pBuf, 16);
                if (level != 1 || sessionState != WtsActive || sessionFlags == WtsSessionStateLock)
                {
                    return false;
                }
            }
            finally
            {
                WTSFreeMemory(pBuf);
            }

            IntPtr hDesk = OpenInputDesktop(0, false, 0x0001);
            if (hDesk == IntPtr.Zero)
            {
                return false;
            }
            try
            {
                var sb = new StringBuilder(64);
                int needed;
                if (!GetUserObjectInformationW(hDesk, UoiName, sb, sb.Capacity * 2, out needed))
                {
                    return false;
                }
                return string.Equals(sb.ToString(), "Default", StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                CloseDesktop(hDesk);
            }
        }

        public static bool TryGetWtsSessionInfo(out int level, out int sessionState, out int sessionFlags)
        {
            level = 0;
            sessionState = -1;
            sessionFlags = -1;
            IntPtr pBuf = IntPtr.Zero;
            int bytesReturned;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, WtsCurrentSession, WtsSessionInfoEx, out pBuf, out bytesReturned) || pBuf == IntPtr.Zero)
            {
                return false;
            }
            try
            {
                if (bytesReturned < 20)
                {
                    return false;
                }
                level = Marshal.ReadInt32(pBuf, 0);
                sessionState = Marshal.ReadInt32(pBuf, 12);
                sessionFlags = Marshal.ReadInt32(pBuf, 16);
                return level == 1;
            }
            finally
            {
                WTSFreeMemory(pBuf);
            }
        }

        public static string EnsureSafeDirectoryNoReparse(string directoryPath)
        {
            if (string.IsNullOrWhiteSpace(directoryPath))
            {
                throw new ArgumentException("Directory path is required.", nameof(directoryPath));
            }

            string fullPath = Path.GetFullPath(directoryPath);
            string trimmed = fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string root = Path.GetPathRoot(fullPath);
            if (string.IsNullOrEmpty(trimmed) || (!string.IsNullOrEmpty(root) && trimmed.Length < root.Length))
            {
                trimmed = root;
            }

            string probe = trimmed;
            while (!string.IsNullOrEmpty(probe))
            {
                uint attrs = GetFileAttributesW(probe);
                if (attrs != InvalidFileAttributes)
                {
                    if ((attrs & FileAttributeReparsePoint) != 0)
                    {
                        throw new UnauthorizedAccessException("Refusing reparse point in ancestor directory path.");
                    }
                    if ((attrs & FileAttributeDirectory) != 0)
                    {
                        BeaconCodec.AssertDirectoryNotReparsePoint(probe);
                        break;
                    }
                    throw new IOException("Ancestor path component is not a directory.");
                }

                DirectoryInfo parentInfo = Directory.GetParent(probe);
                probe = parentInfo != null ? parentInfo.FullName : null;
            }

            if (string.IsNullOrEmpty(probe))
            {
                throw new DirectoryNotFoundException("No existing ancestor directory found for path.");
            }

            Directory.CreateDirectory(fullPath);
            BeaconCodec.AssertDirectoryNotReparsePoint(fullPath);
            return fullPath;
        }

        public static string VerifySafeExecutablePath(string exePath)
        {
            if (string.IsNullOrWhiteSpace(exePath))
            {
                throw new ArgumentException("Executable path is required.", nameof(exePath));
            }
            string fullPath = Path.GetFullPath(exePath);
            BeaconCodec.AssertNoReparsePointsInAncestors(fullPath);
            BeaconCodec.AssertTargetFileNotReparsePointIfExists(fullPath);
            if (!File.Exists(fullPath))
            {
                throw new FileNotFoundException("Client executable not found.", fullPath);
            }
            return fullPath;
        }

        public static bool TryGetProcessIdentity(uint pid, out ClientProcessIdentity identity, out bool isAlive)
        {
            identity = null;
            isAlive = false;
            if (pid == 0)
            {
                return false;
            }

            IntPtr hProc = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (hProc == IntPtr.Zero)
            {
                return false;
            }
            try
            {
                uint exitCode;
                if (GetExitCodeProcess(hProc, out exitCode) && exitCode == StillActive)
                {
                    isAlive = true;
                }

                long ftCreation, ftExit, ftKernel, ftUser;
                if (!GetProcessTimes(hProc, out ftCreation, out ftExit, out ftKernel, out ftUser))
                {
                    return false;
                }

                var sb = new StringBuilder(1024);
                uint size = (uint)sb.Capacity;
                if (!QueryFullProcessImageNameW(hProc, 0, sb, ref size) || size == 0)
                {
                    return false;
                }

                string fullExePath = Path.GetFullPath(sb.ToString());
                identity = new ClientProcessIdentity
                {
                    Pid = pid,
                    CreationTimeUtcTicks = DateTime.FromFileTimeUtc(ftCreation).Ticks,
                    FullExePath = fullExePath
                };
                return true;
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        public static bool VerifyProcessIdentityMatch(
            ClientProcessIdentity actual,
            bool actualIsAlive,
            ClientProcessIdentity expected)
        {
            if (!actualIsAlive || actual == null || expected == null)
            {
                return false;
            }
            if (actual.Pid == 0 || actual.Pid != expected.Pid)
            {
                return false;
            }
            if (actual.CreationTimeUtcTicks <= 0 || actual.CreationTimeUtcTicks != expected.CreationTimeUtcTicks)
            {
                return false;
            }
            if (string.IsNullOrEmpty(actual.FullExePath) || string.IsNullOrEmpty(expected.FullExePath))
            {
                return false;
            }
            if (!string.Equals(actual.FullExePath, expected.FullExePath, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            try
            {
                BeaconCodec.AssertNoReparsePointsInAncestors(actual.FullExePath);
                BeaconCodec.AssertTargetFileNotReparsePointIfExists(actual.FullExePath);
            }
            catch
            {
                return false;
            }

            return true;
        }

        public static bool TryVerifyForegroundClient(ClientProcessIdentity expected, IntPtr expectedHwnd)
        {
            if (expected == null || expectedHwnd == IntPtr.Zero)
            {
                return false;
            }

            IntPtr fgHwnd = GetForegroundWindow();
            if (fgHwnd == IntPtr.Zero || fgHwnd != expectedHwnd)
            {
                return false;
            }

            uint fgPid;
            GetWindowThreadProcessId(fgHwnd, out fgPid);
            if (fgPid == 0 || fgPid != expected.Pid)
            {
                return false;
            }

            ClientProcessIdentity actual;
            bool isAlive;
            if (!TryGetProcessIdentity(fgPid, out actual, out isAlive))
            {
                return false;
            }

            return VerifyProcessIdentityMatch(actual, isAlive, expected);
        }

        public static bool TryFindPinnedClientProcess(
            string expectedFullExePath,
            out ClientProcessIdentity pinnedIdentity,
            out IntPtr mainWindowHandle)
        {
            pinnedIdentity = null;
            mainWindowHandle = IntPtr.Zero;
            if (string.IsNullOrWhiteSpace(expectedFullExePath))
            {
                return false;
            }

            IntPtr fgHwnd = GetForegroundWindow();
            uint fgPid = 0;
            if (fgHwnd != IntPtr.Zero)
            {
                GetWindowThreadProcessId(fgHwnd, out fgPid);
            }

            if (fgPid != 0)
            {
                ClientProcessIdentity fgId;
                bool fgAlive;
                if (TryGetProcessIdentity(fgPid, out fgId, out fgAlive)
                    && fgAlive
                    && string.Equals(fgId.FullExePath, expectedFullExePath, StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        BeaconCodec.AssertNoReparsePointsInAncestors(fgId.FullExePath);
                        BeaconCodec.AssertTargetFileNotReparsePointIfExists(fgId.FullExePath);
                        pinnedIdentity = fgId;
                        mainWindowHandle = fgHwnd;
                        return true;
                    }
                    catch
                    {
                        return false;
                    }
                }
            }

            Process[] processes = Process.GetProcesses();
            try
            {
                for (int i = 0; i < processes.Length; i++)
                {
                    Process p = processes[i];
                    try
                    {
                        ClientProcessIdentity candidate;
                        bool alive;
                        if (!TryGetProcessIdentity((uint)p.Id, out candidate, out alive) || !alive)
                        {
                            continue;
                        }
                        if (!string.Equals(candidate.FullExePath, expectedFullExePath, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                        BeaconCodec.AssertNoReparsePointsInAncestors(candidate.FullExePath);
                        BeaconCodec.AssertTargetFileNotReparsePointIfExists(candidate.FullExePath);
                        pinnedIdentity = candidate;
                        mainWindowHandle = p.MainWindowHandle;
                        return true;
                    }
                    catch
                    {
                    }
                }
            }
            finally
            {
                for (int i = 0; i < processes.Length; i++)
                {
                    processes[i].Dispose();
                }
            }

            return false;
        }

        public static void GetDisplayDpi(IntPtr hwnd, out double dpiX, out double dpiY)
        {
            if (hwnd != IntPtr.Zero)
            {
                try
                {
                    uint winDpi = GetDpiForWindow(hwnd);
                    if (winDpi > 0)
                    {
                        dpiX = winDpi;
                        dpiY = winDpi;
                        return;
                    }
                }
                catch
                {
                }
            }

            IntPtr hdc = GetDC(IntPtr.Zero);
            if (hdc != IntPtr.Zero)
            {
                try
                {
                    int x = GetDeviceCaps(hdc, LogPixelsX);
                    int y = GetDeviceCaps(hdc, LogPixelsY);
                    dpiX = x > 0 ? x : 96.0;
                    dpiY = y > 0 ? y : 96.0;
                    return;
                }
                finally
                {
                    ReleaseDC(IntPtr.Zero, hdc);
                }
            }

            dpiX = 96.0;
            dpiY = 96.0;
        }

        public static bool SendKeyWithGuard(
            ushort vk,
            bool extended,
            string ledgerPath,
            ClientProcessIdentity expectedClient,
            IntPtr expectedHwnd,
            out int failureExitCode)
        {
            failureExitCode = 0;
            if (!HeldInputLedger.IsAllowedVirtualKey(vk))
            {
                failureExitCode = 5;
                return false;
            }
            if (!IsInteractiveDesktopUnlocked() || !TryVerifyForegroundClient(expectedClient, expectedHwnd))
            {
                failureExitCode = 3;
                return false;
            }

            var held = new List<HeldInputEntry>(1)
            {
                new HeldInputEntry { Kind = "vk", Code = vk, Extended = extended }
            };
            HeldInputLedger.WriteAhead(ledgerPath, expectedClient.Pid, expectedClient.CreationTimeUtcTicks, held);

            if (!SendSingleKey(vk, keyUp: false, extended: extended))
            {
                ReleaseLedgerEntries(held);
                HeldInputLedger.TryDeleteIfClean(ledgerPath);
                failureExitCode = 3;
                return false;
            }

            bool released = SendSingleKey(vk, keyUp: true, extended: extended);
            if (!released)
            {
                ReleaseLedgerEntries(held);
                failureExitCode = 3;
                return false;
            }

            HeldInputLedger.TryDeleteIfClean(ledgerPath);
            if (!IsInteractiveDesktopUnlocked() || !TryVerifyForegroundClient(expectedClient, expectedHwnd))
            {
                failureExitCode = 3;
                return false;
            }

            return true;
        }

        private static bool SendSingleKey(ushort vk, bool keyUp, bool extended)
        {
            var inputs = new INPUT[1];
            inputs[0].type = InputKeyboard;
            inputs[0].u.ki = new KEYBDINPUT
            {
                wVk = vk,
                wScan = 0,
                dwFlags = (keyUp ? KeyeventfKeyUp : 0u) | (extended ? KeyeventfExtendedKey : 0u),
                time = 0,
                dwExtraInfo = IntPtr.Zero
            };
            uint sent = SendInput(1, inputs, Marshal.SizeOf(typeof(INPUT)));
            return sent == 1;
        }

        internal static bool HasKeyUpReleaseInput(IReadOnlyList<HeldInputEntry> entries, out int count)
        {
            INPUT[] built = BuildReleaseInputs(entries);
            count = built.Length;
            return built.Length > 0;
        }

        private static INPUT[] BuildReleaseInputs(IReadOnlyList<HeldInputEntry> entries)
        {
            if (entries == null || entries.Count == 0)
            {
                return new INPUT[0];
            }

            var inputs = new INPUT[entries.Count];
            for (int i = 0; i < entries.Count; i++)
            {
                HeldInputEntry e = entries[entries.Count - 1 - i];
                if (e.Kind == "vk")
                {
                    inputs[i].type = InputKeyboard;
                    inputs[i].u.ki = new KEYBDINPUT
                    {
                        wVk = (ushort)e.Code,
                        wScan = 0,
                        dwFlags = KeyeventfKeyUp | (e.Extended ? KeyeventfExtendedKey : 0u),
                        time = 0,
                        dwExtraInfo = IntPtr.Zero
                    };
                }
                else
                {
                    inputs[i].type = InputMouse;
                    inputs[i].u.mi = new MOUSEINPUT
                    {
                        dwFlags = e.Button == "left"
                            ? MouseeventfLeftUp
                            : (e.Button == "right" ? MouseeventfRightUp : MouseeventfMiddleUp)
                    };
                }
            }
            return inputs;
        }

        public static bool ReleaseLedgerEntries(IReadOnlyList<HeldInputEntry> entries)
        {
            INPUT[] inputs = BuildReleaseInputs(entries);
            if (inputs.Length == 0)
            {
                return true;
            }
            uint sent = SendInput((uint)inputs.Length, inputs, Marshal.SizeOf(typeof(INPUT)));
            return sent == (uint)inputs.Length;
        }

        public static int DrainLedgerFile(string ledgerPath)
        {
            if (string.IsNullOrWhiteSpace(ledgerPath))
            {
                return 2;
            }

            try
            {
                string fullPath = Path.GetFullPath(ledgerPath);
                BeaconCodec.AssertNoReparsePointsInAncestors(fullPath);
                HeldInputLedgerData data = HeldInputLedger.ReadVerified(fullPath);

                if (data.Entries.Count > 0)
                {
                    if (!ReleaseLedgerEntries(data.Entries))
                    {
                        return 3;
                    }
                }

                BeaconCodec.AssertNoReparsePointsInAncestors(fullPath);
                BeaconCodec.AssertTargetFileNotReparsePointIfExists(fullPath);
                File.Delete(fullPath);
                return File.Exists(fullPath) ? 5 : 0;
            }
            catch (UnauthorizedAccessException)
            {
                return 5;
            }
            catch (InvalidDataException)
            {
                return 5;
            }
            catch
            {
                return 5;
            }
        }

        internal static class HeldInputLedger
        {
            public static bool IsAllowedVirtualKey(int code)
            {
                return (code >= 0x08 && code <= 0x5A)
                    || (code >= 0x60 && code <= 0x6F)
                    || (code >= 0x70 && code <= 0x7B)
                    || (code >= 0xA0 && code <= 0xA5);
            }

            public static bool IsAllowedMouseButton(string button)
            {
                return button == "left" || button == "right" || button == "middle";
            }

            public static void WriteAhead(string ledgerPath, uint ownerPid, long ownerCreationTicks, IReadOnlyList<HeldInputEntry> entries)
            {
                if (entries == null || entries.Count > MaxLedgerEntries)
                {
                    throw new ArgumentOutOfRangeException(nameof(entries));
                }

                string fullPath = Path.GetFullPath(ledgerPath);
                string parent = Path.GetDirectoryName(fullPath);
                if (!string.IsNullOrEmpty(parent))
                {
                    EnsureSafeDirectoryNoReparse(parent);
                }
                BeaconCodec.AssertTargetFileNotReparsePointIfExists(fullPath);

                var sb = new StringBuilder(512);
                sb.Append("{\"schema\":\"avdbm-held-input-ledger/v1\",\"ownerPid\":");
                sb.Append(ownerPid.ToString(CultureInfo.InvariantCulture));
                sb.Append(",\"ownerCreationTimeUtcTicks\":");
                sb.Append(ownerCreationTicks.ToString(CultureInfo.InvariantCulture));
                sb.Append(",\"entries\":[");
                for (int i = 0; i < entries.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    HeldInputEntry e = entries[i];
                    if (e.Kind == "vk")
                    {
                        if (!IsAllowedVirtualKey(e.Code))
                        {
                            throw new ArgumentOutOfRangeException(nameof(entries), "Disallowed virtual key code.");
                        }
                        sb.Append("{\"kind\":\"vk\",\"code\":");
                        sb.Append(e.Code.ToString(CultureInfo.InvariantCulture));
                        sb.Append(",\"extended\":");
                        sb.Append(e.Extended ? "true" : "false");
                        sb.Append('}');
                    }
                    else if (e.Kind == "mouse" && IsAllowedMouseButton(e.Button))
                    {
                        sb.Append("{\"kind\":\"mouse\",\"button\":\"");
                        sb.Append(e.Button);
                        sb.Append("\"}");
                    }
                    else
                    {
                        throw new ArgumentException("Unsupported held input entry.");
                    }
                }
                sb.Append("]}");

                byte[] bytes = new UTF8Encoding(false).GetBytes(sb.ToString());
                if (bytes.Length > MaxLedgerBytes)
                {
                    throw new InvalidDataException("Held input ledger exceeded 64 KB cap.");
                }

                using (var fs = new FileStream(fullPath, FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    fs.Write(bytes, 0, bytes.Length);
                    fs.Flush(true);
                }
            }

            public static void TryDeleteIfClean(string ledgerPath)
            {
                try
                {
                    string fullPath = Path.GetFullPath(ledgerPath);
                    BeaconCodec.AssertNoReparsePointsInAncestors(fullPath);
                    if (File.Exists(fullPath))
                    {
                        BeaconCodec.AssertTargetFileNotReparsePointIfExists(fullPath);
                        File.Delete(fullPath);
                    }
                }
                catch
                {
                }
            }

            public static HeldInputLedgerData ReadVerified(string ledgerPath)
            {
                string fullPath = Path.GetFullPath(ledgerPath);
                BeaconCodec.AssertNoReparsePointsInAncestors(fullPath);
                byte[] rawBytes;
                using (SafeFileHandle handle = CreateFileW(
                    fullPath,
                    GenericRead,
                    FileShareRead,
                    IntPtr.Zero,
                    OpenExisting,
                    FileFlagOpenReparsePoint,
                    IntPtr.Zero))
                {
                    if (handle.IsInvalid)
                    {
                        throw new IOException("Unable to open held input ledger.", new Win32Exception(Marshal.GetLastWin32Error()));
                    }

                    BY_HANDLE_FILE_INFORMATION info;
                    if (!GetFileInformationByHandle(handle, out info))
                    {
                        throw new IOException("Unable to query ledger metadata.", new Win32Exception(Marshal.GetLastWin32Error()));
                    }
                    if ((info.FileAttributes & FileAttributeReparsePoint) != 0 || (info.FileAttributes & FileAttributeDirectory) != 0)
                    {
                        throw new UnauthorizedAccessException("Refusing reparse point or directory as ledger.");
                    }
                    if (info.FileSizeHigh != 0 || info.FileSizeLow > MaxLedgerBytes)
                    {
                        throw new InvalidDataException("Ledger file exceeds 64 KB cap.");
                    }

                    AssertLedgerOwner(handle);

                    int len = (int)info.FileSizeLow;
                    rawBytes = new byte[len];
                    using (var fs = new FileStream(handle, FileAccess.Read, 4096, false))
                    {
                        int offset = 0;
                        while (offset < len)
                        {
                            int n = fs.Read(rawBytes, offset, len - offset);
                            if (n <= 0) break;
                            offset += n;
                        }
                        if (offset != len)
                        {
                            throw new IOException("Truncated ledger read.");
                        }
                    }
                }

                string json = Encoding.UTF8.GetString(rawBytes);
                return ParseStrictLedgerJson(json);
            }

            private static void AssertLedgerOwner(SafeFileHandle handle)
            {
                IntPtr pSidOwner, pSidGroup, pDacl, pSacl, pSecDesc;
                uint err = GetSecurityInfo(handle, SeFileObject, OwnerSecurityInformation, out pSidOwner, out pSidGroup, out pDacl, out pSacl, out pSecDesc);
                if (err != 0)
                {
                    throw new UnauthorizedAccessException("Unable to verify ledger owner SID.");
                }
                try
                {
                    if (pSidOwner == IntPtr.Zero)
                    {
                        throw new UnauthorizedAccessException("Missing owner SID on ledger.");
                    }
                    var ownerSid = new SecurityIdentifier(pSidOwner);
                    var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                    var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                    SecurityIdentifier currentUserSid = null;
                    using (var id = WindowsIdentity.GetCurrent())
                    {
                        currentUserSid = id != null ? id.User : null;
                    }
                    if (!ownerSid.Equals(systemSid)
                        && !ownerSid.Equals(adminsSid)
                        && (currentUserSid == null || !ownerSid.Equals(currentUserSid)))
                    {
                        throw new UnauthorizedAccessException("Untrusted owner SID on ledger.");
                    }
                }
                finally
                {
                    if (pSecDesc != IntPtr.Zero) LocalFree(pSecDesc);
                }
            }

            private static HeldInputLedgerData ParseStrictLedgerJson(string json)
            {
                var parser = new StrictJsonParser(json);
                Dictionary<string, object> root = parser.ParseObject();
                parser.ExpectEnd();

                if (root.Count != 4
                    || !root.ContainsKey("schema")
                    || !root.ContainsKey("ownerPid")
                    || !root.ContainsKey("ownerCreationTimeUtcTicks")
                    || !root.ContainsKey("entries"))
                {
                    throw new InvalidDataException("Invalid ledger root keys.");
                }

                string schema = root["schema"] as string;
                if (!string.Equals(schema, "avdbm-held-input-ledger/v1", StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Invalid ledger schema.");
                }

                long pidVal = RequireLong(root["ownerPid"]);
                long ticksVal = RequireLong(root["ownerCreationTimeUtcTicks"]);
                if (pidVal <= 0 || pidVal > uint.MaxValue || ticksVal <= 0)
                {
                    throw new InvalidDataException("Invalid owner process identity in ledger.");
                }

                var rawEntries = root["entries"] as List<object>;
                if (rawEntries == null || rawEntries.Count > MaxLedgerEntries)
                {
                    throw new InvalidDataException("Invalid ledger entries array.");
                }

                var result = new HeldInputLedgerData
                {
                    OwnerPid = (uint)pidVal,
                    OwnerCreationTimeUtcTicks = ticksVal
                };

                foreach (object item in rawEntries)
                {
                    var obj = item as Dictionary<string, object>;
                    if (obj == null || !obj.ContainsKey("kind"))
                    {
                        throw new InvalidDataException("Invalid ledger entry.");
                    }
                    string kind = obj["kind"] as string;
                    if (kind == "vk")
                    {
                        if (obj.Count != 3 || !obj.ContainsKey("code") || !obj.ContainsKey("extended"))
                        {
                            throw new InvalidDataException("Invalid vk entry keys.");
                        }
                        long code = RequireLong(obj["code"]);
                        if (code < int.MinValue || code > int.MaxValue || !IsAllowedVirtualKey((int)code))
                        {
                            throw new InvalidDataException("Disallowed VK code in ledger.");
                        }
                        if (!(obj["extended"] is bool))
                        {
                            throw new InvalidDataException("Invalid extended flag in ledger.");
                        }
                        result.Entries.Add(new HeldInputEntry
                        {
                            Kind = "vk",
                            Code = (int)code,
                            Extended = (bool)obj["extended"]
                        });
                    }
                    else if (kind == "mouse")
                    {
                        if (obj.Count != 2 || !obj.ContainsKey("button"))
                        {
                            throw new InvalidDataException("Invalid mouse entry keys.");
                        }
                        string button = obj["button"] as string;
                        if (!IsAllowedMouseButton(button))
                        {
                            throw new InvalidDataException("Disallowed mouse button in ledger.");
                        }
                        result.Entries.Add(new HeldInputEntry
                        {
                            Kind = "mouse",
                            Button = button
                        });
                    }
                    else
                    {
                        throw new InvalidDataException("Unsupported entry kind in ledger.");
                    }
                }

                return result;
            }

            private static long RequireLong(object value)
            {
                if (value is long) return (long)value;
                throw new InvalidDataException("Expected integer field.");
            }
        }

        private sealed class StrictJsonParser
        {
            private readonly string _s;
            private int _pos;

            public StrictJsonParser(string s)
            {
                _s = s ?? throw new InvalidDataException("Null JSON.");
            }

            public void ExpectEnd()
            {
                SkipWs();
                if (_pos != _s.Length) throw new InvalidDataException("Trailing characters in JSON.");
            }

            public Dictionary<string, object> ParseObject()
            {
                SkipWs();
                Expect('{');
                var dict = new Dictionary<string, object>(StringComparer.Ordinal);
                SkipWs();
                if (Peek('}')) { _pos++; return dict; }

                while (true)
                {
                    SkipWs();
                    string key = ParseString();
                    if (dict.ContainsKey(key)) throw new InvalidDataException("Duplicate JSON key.");
                    SkipWs();
                    Expect(':');
                    object val = ParseValue();
                    dict[key] = val;
                    SkipWs();
                    if (Peek('}')) { _pos++; return dict; }
                    Expect(',');
                }
            }

            private List<object> ParseArray()
            {
                Expect('[');
                var list = new List<object>();
                SkipWs();
                if (Peek(']')) { _pos++; return list; }

                while (true)
                {
                    list.Add(ParseValue());
                    SkipWs();
                    if (Peek(']')) { _pos++; return list; }
                    Expect(',');
                }
            }

            private object ParseValue()
            {
                SkipWs();
                if (_pos >= _s.Length) throw new InvalidDataException("Unexpected end of JSON.");
                char c = _s[_pos];
                if (c == '{') return ParseObject();
                if (c == '[') return ParseArray();
                if (c == '"') return ParseString();
                if (c == 't' && MatchLiteral("true")) return true;
                if (c == 'f' && MatchLiteral("false")) return false;
                if (c == '-' || (c >= '0' && c <= '9')) return ParseInteger();
                throw new InvalidDataException("Unexpected JSON token.");
            }

            private string ParseString()
            {
                Expect('"');
                var sb = new StringBuilder();
                while (_pos < _s.Length)
                {
                    char c = _s[_pos++];
                    if (c == '"') return sb.ToString();
                    if (c == '\\')
                    {
                        if (_pos >= _s.Length) throw new InvalidDataException("Unterminated escape.");
                        char esc = _s[_pos++];
                        switch (esc)
                        {
                            case '"': sb.Append('"'); break;
                            case '\\': sb.Append('\\'); break;
                            case '/': sb.Append('/'); break;
                            case 'b': sb.Append('\b'); break;
                            case 'f': sb.Append('\f'); break;
                            case 'n': sb.Append('\n'); break;
                            case 'r': sb.Append('\r'); break;
                            case 't': sb.Append('\t'); break;
                            default: throw new InvalidDataException("Unsupported JSON escape.");
                        }
                    }
                    else if (c < 0x20)
                    {
                        throw new InvalidDataException("Control char in JSON string.");
                    }
                    else
                    {
                        sb.Append(c);
                    }
                }
                throw new InvalidDataException("Unterminated JSON string.");
            }

            private long ParseInteger()
            {
                int start = _pos;
                if (_s[_pos] == '-') _pos++;
                if (_pos >= _s.Length || _s[_pos] < '0' || _s[_pos] > '9')
                {
                    throw new InvalidDataException("Invalid JSON integer.");
                }
                while (_pos < _s.Length && _s[_pos] >= '0' && _s[_pos] <= '9') _pos++;
                long val;
                if (!long.TryParse(_s.Substring(start, _pos - start), NumberStyles.Integer, CultureInfo.InvariantCulture, out val))
                {
                    throw new InvalidDataException("Integer overflow in JSON.");
                }
                return val;
            }

            private bool MatchLiteral(string lit)
            {
                if (_pos + lit.Length <= _s.Length && string.Compare(_s, _pos, lit, 0, lit.Length, StringComparison.Ordinal) == 0)
                {
                    _pos += lit.Length;
                    return true;
                }
                return false;
            }

            private void SkipWs()
            {
                while (_pos < _s.Length && char.IsWhiteSpace(_s[_pos])) _pos++;
            }

            private bool Peek(char c) => _pos < _s.Length && _s[_pos] == c;

            private void Expect(char c)
            {
                if (_pos >= _s.Length || _s[_pos] != c) throw new InvalidDataException("Expected '" + c + "' in JSON.");
                _pos++;
            }
        }
    }
}
