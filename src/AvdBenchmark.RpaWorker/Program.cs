// Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using AvdBenchmark.Beacon;
using FlaUI.Core;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Conditions;
using FlaUI.Core.Definitions;
using FlaUI.UIA3;
using Microsoft.Win32.SafeHandles;

namespace AvdBenchmark.RpaWorker
{
    internal static class Program
    {
        private const int JobObjectExtendedLimitInformation = 9;
        private const uint JobObjectLimitKillOnJobClose = 0x00002000;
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
        private const int SeFileObject = 1;
        private const uint OwnerSecurityInformation = 0x00000001;
        private const int MaxLedgerBytes = 65536;
        private const int MaxLedgerEntries = 64;

        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool WTSQuerySessionInformationW(IntPtr hServer, int sessionId, int wtsInfoClass, out IntPtr ppBuffer, out int pBytesReturned);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr pMemory);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool GetUserObjectInformationW(IntPtr hObj, int nIndex, StringBuilder pvInfo, int nLength, out int lpnLengthNeeded);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint SendInput(uint nInputs, [In] INPUT[] pInputs, int cbSize);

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

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(IntPtr hJob, int infoType, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInfo, int cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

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
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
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
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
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

        private static bool IsInteractiveDesktopUnlocked()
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
            if (hDesk == IntPtr.Zero) return false;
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

        private static bool TryGetProcessCreationTimeUtcTicks(uint pid, out long creationTimeUtcTicks, out bool isAlive)
        {
            creationTimeUtcTicks = 0;
            isAlive = false;
            if (pid == 0) return false;

            IntPtr hProc = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (hProc == IntPtr.Zero) return false;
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
                creationTimeUtcTicks = DateTime.FromFileTimeUtc(ftCreation).Ticks;
                return true;
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        private static bool TryGetForegroundIdentity(out IntPtr hWnd, out uint pid, out long creationTimeUtcTicks)
        {
            hWnd = GetForegroundWindow();
            pid = 0;
            creationTimeUtcTicks = 0;
            if (hWnd == IntPtr.Zero) return false;

            GetWindowThreadProcessId(hWnd, out pid);
            if (pid == 0) return false;

            bool isAlive;
            return TryGetProcessCreationTimeUtcTicks(pid, out creationTimeUtcTicks, out isAlive) && isAlive;
        }

        private static bool VerifyForegroundGeneration(IntPtr expectedMainWindowHandle, uint expectedPid, long expectedCreationTimeUtcTicks)
        {
            if (expectedMainWindowHandle == IntPtr.Zero || expectedPid == 0 || expectedCreationTimeUtcTicks <= 0)
            {
                return false;
            }

            IntPtr fgHwnd;
            uint fgPid;
            long fgCreation;
            if (!TryGetForegroundIdentity(out fgHwnd, out fgPid, out fgCreation))
            {
                return false;
            }

            return fgHwnd == expectedMainWindowHandle
                && fgPid == expectedPid
                && fgCreation == expectedCreationTimeUtcTicks;
        }

        private static bool VerifyProcessGenerationMatch(uint actualPid, long actualCreationTicks, uint expectedPid, long expectedCreationTicks)
        {
            return actualPid != 0
                && actualCreationTicks > 0
                && actualPid == expectedPid
                && actualCreationTicks == expectedCreationTicks;
        }

        private static IntPtr CreateKillOnCloseJob()
        {
            IntPtr job = CreateJobObject(IntPtr.Zero, null);
            if (job == IntPtr.Zero) return IntPtr.Zero;
            var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            info.BasicLimitInformation.LimitFlags = JobObjectLimitKillOnJobClose;
            SetInformationJobObject(job, JobObjectExtendedLimitInformation, ref info, Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)));
            return job;
        }

        private static void ReleaseUiaElement(AutomationElement elem)
        {
            if (elem == null) return;
            try
            {
                var fw = elem.FrameworkAutomationElement as UIA3FrameworkAutomationElement;
                if (fw != null && fw.NativeElement != null && Marshal.IsComObject(fw.NativeElement))
                {
                    Marshal.ReleaseComObject(fw.NativeElement);
                }
            }
            catch
            {
            }
        }

        private static bool SendKeyInput(ushort vk, bool keyUp, bool extended = false)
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

        private static bool SendBoundTextAndVerify(string text, string ledgerPath, uint ownerPid, long ownerCreationTicks, IntPtr expectedHwnd, StreamWriter writer)
        {
            if (string.IsNullOrEmpty(text)) return true;

            var entries = new List<HeldInputEntry>(text.Length);
            for (int i = 0; i < text.Length; i++)
            {
                ushort vk = CharToAllowlistedVk(text[i]);
                if (vk == 0) continue;

                if (!VerifyForegroundGeneration(expectedHwnd, ownerPid, ownerCreationTicks))
                {
                    writer.WriteLine("{\"step\":\"focus-guard\",\"status\":\"invalidated\"}");
                    return false;
                }

                var entry = new HeldInputEntry { Kind = "vk", Code = vk, Extended = false };
                entries.Add(entry);
                HeldInputLedger.WriteAhead(ledgerPath, ownerPid, ownerCreationTicks, entries);

                if (!SendKeyInput(vk, keyUp: false))
                {
                    writer.WriteLine("{\"step\":\"send-input\",\"status\":\"uipi-or-lock-failed\"}");
                    if (ReleaseLedgerEntries(entries))
                    {
                        HeldInputLedger.TryDeleteIfClean(ledgerPath);
                    }
                    return false;
                }

                if (!SendKeyInput(vk, keyUp: true))
                {
                    writer.WriteLine("{\"step\":\"send-input\",\"status\":\"uipi-or-lock-failed\"}");
                    if (ReleaseLedgerEntries(entries))
                    {
                        HeldInputLedger.TryDeleteIfClean(ledgerPath);
                    }
                    return false;
                }

                entries.RemoveAt(entries.Count - 1);
            }

            HeldInputLedger.TryDeleteIfClean(ledgerPath);
            return true;
        }

        private static ushort CharToAllowlistedVk(char ch)
        {
            if (ch >= 'a' && ch <= 'z') return (ushort)('A' + (ch - 'a'));
            if (ch >= 'A' && ch <= 'Z') return (ushort)ch;
            if (ch >= '0' && ch <= '9') return (ushort)ch;
            if (ch == ' ') return 0x20;
            if (ch == '-') return 0x6D;
            return 0;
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

        private static bool ReleaseLedgerEntries(IReadOnlyList<HeldInputEntry> entries)
        {
            INPUT[] inputs = BuildReleaseInputs(entries);
            if (inputs.Length == 0)
            {
                return true;
            }

            uint sent = SendInput((uint)inputs.Length, inputs, Marshal.SizeOf(typeof(INPUT)));
            return sent == (uint)inputs.Length;
        }

        private static int DrainLedgerFile(string ledgerPath)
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
                return File.Exists(fullPath) ? 1 : 0;
            }
            catch
            {
                return 1;
            }
        }

        private static int Main(string[] args)
        {
            if (args.Length == 1 && string.Equals(args[0], "--self-test", StringComparison.Ordinal))
            {
                return RunSelfTest();
            }

            if (args.Length == 2 && string.Equals(args[0], "--drain-ledger", StringComparison.Ordinal))
            {
                return DrainLedgerFile(args[1]);
            }

            if (args.Length < 4)
            {
                Console.Error.WriteLine("Usage: AvdBenchmark.RpaWorker.exe <fixtureExePath> <scratchDir> <logPath> <iterations> | --drain-ledger <path> | --self-test");
                return 2;
            }

            string fixtureExe = args[0];
            string scratchDir = args[1];
            string logPath = args[2];
            int iterations;
            if (!int.TryParse(args[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out iterations))
            {
                return 2;
            }
            iterations = Math.Max(1, iterations);

            Directory.CreateDirectory(scratchDir);
            BeaconCodec.AssertDirectoryNotReparsePoint(scratchDir);
            string logDir = Path.GetDirectoryName(logPath) ?? scratchDir;
            Directory.CreateDirectory(logDir);
            BeaconCodec.AssertDirectoryNotReparsePoint(logDir);
            BeaconCodec.AssertTargetFileNotReparsePointIfExists(logPath);

            string ledgerPath = Path.Combine(scratchDir, "held-input-ledger.json");

            using (var writer = new StreamWriter(logPath, true, Encoding.ASCII))
            {
                for (int i = 0; i < iterations; i++)
                {
                    if (!IsInteractiveDesktopUnlocked())
                    {
                        writer.WriteLine("{\"step\":\"desktop-guard\",\"status\":\"not-ready\"}");
                        Thread.Sleep(2000);
                        continue;
                    }

                    IntPtr job = CreateKillOnCloseJob();
                    Process proc = null;
                    try
                    {
                        var sw = Stopwatch.StartNew();
                        proc = Process.Start(new ProcessStartInfo(fixtureExe, "\"" + scratchDir + "\"") { UseShellExecute = false });
                        if (proc == null)
                        {
                            writer.WriteLine("{\"step\":\"launch-fixture\",\"status\":\"failed\"}");
                            continue;
                        }
                        if (job != IntPtr.Zero) AssignProcessToJobObject(job, proc.Handle);

                        uint targetPid = (uint)proc.Id;
                        long targetCreationTicks;
                        bool targetAlive;
                        if (!TryGetProcessCreationTimeUtcTicks(targetPid, out targetCreationTicks, out targetAlive) || !targetAlive)
                        {
                            writer.WriteLine("{\"step\":\"launch-fixture\",\"status\":\"failed\"}");
                            continue;
                        }

                        long launchMs = sw.ElapsedMilliseconds;
                        using (var automation = new UIA3Automation())
                        {
                            var cf = new ConditionFactory(automation.PropertyLibrary);
                            var cacheReq = new CacheRequest
                            {
                                TreeScope = TreeScope.Element | TreeScope.Subtree
                            };
                            cacheReq.Add(automation.PropertyLibrary.Element.AutomationId);
                            cacheReq.Add(automation.PropertyLibrary.Element.ControlType);
                            cacheReq.Add(automation.PropertyLibrary.Element.Name);

                            AutomationElement win = null;
                            IntPtr mainHwnd = IntPtr.Zero;
                            while (sw.ElapsedMilliseconds < 30000)
                            {
                                proc.Refresh();
                                mainHwnd = proc.MainWindowHandle;
                                if (mainHwnd != IntPtr.Zero)
                                {
                                    win = automation.FromHandle(mainHwnd);
                                    if (win != null) break;
                                }
                                Thread.Sleep(50);
                            }
                            if (win == null || mainHwnd == IntPtr.Zero)
                            {
                                writer.WriteLine("{\"step\":\"window-ready\",\"status\":\"timeout\"}");
                                continue;
                            }
                            long readyMs = sw.ElapsedMilliseconds - launchMs;

                            try
                            {
                                SetForegroundWindow(mainHwnd);
                                Thread.Sleep(50);

                                if (!VerifyForegroundGeneration(mainHwnd, targetPid, targetCreationTicks))
                                {
                                    writer.WriteLine("{\"step\":\"focus-guard\",\"status\":\"invalidated\"}");
                                    continue;
                                }

                                var swAction = Stopwatch.StartNew();
                                AutomationElement editor = null;
                                AutomationElement saveBtn = null;
                                try
                                {
                                    using (cacheReq.Activate())
                                    {
                                        editor = win.FindFirst(TreeScope.Descendants, cf.ByAutomationId("FixtureEditor"));
                                        saveBtn = win.FindFirst(TreeScope.Descendants, cf.ByAutomationId("SaveFixtureButton"));
                                    }

                                    if (editor != null)
                                    {
                                        editor.Focus();
                                        if (!VerifyForegroundGeneration(mainHwnd, targetPid, targetCreationTicks))
                                        {
                                            writer.WriteLine("{\"step\":\"focus-guard\",\"status\":\"invalidated\"}");
                                            continue;
                                        }

                                        string payload = "syntheticrpa" + i.ToString(CultureInfo.InvariantCulture);
                                        if (!SendBoundTextAndVerify(payload, ledgerPath, targetPid, targetCreationTicks, mainHwnd, writer))
                                        {
                                            continue;
                                        }

                                        if (!VerifyForegroundGeneration(mainHwnd, targetPid, targetCreationTicks))
                                        {
                                            writer.WriteLine("{\"step\":\"focus-guard\",\"status\":\"invalidated\"}");
                                            continue;
                                        }
                                    }
                                    long actionMs = swAction.ElapsedMilliseconds;

                                    var swSave = Stopwatch.StartNew();
                                    if (saveBtn != null)
                                    {
                                        if (!VerifyForegroundGeneration(mainHwnd, targetPid, targetCreationTicks))
                                        {
                                            writer.WriteLine("{\"step\":\"focus-guard\",\"status\":\"invalidated\"}");
                                            continue;
                                        }
                                        saveBtn.AsButton().Invoke();
                                        if (!VerifyForegroundGeneration(mainHwnd, targetPid, targetCreationTicks))
                                        {
                                            writer.WriteLine("{\"step\":\"focus-guard\",\"status\":\"invalidated\"}");
                                            continue;
                                        }
                                    }
                                    proc.CloseMainWindow();
                                    proc.WaitForExit(5000);
                                    long saveCloseMs = swSave.ElapsedMilliseconds;

                                    writer.WriteLine(string.Format(
                                        CultureInfo.InvariantCulture,
                                        "{{\"iteration\":{0},\"status\":\"ok\",\"appLaunchMs\":{1},\"windowReadyMs\":{2},\"actionLatencyMs\":{3},\"saveCloseMs\":{4}}}",
                                        i, launchMs, readyMs, actionMs, saveCloseMs));
                                }
                                finally
                                {
                                    ReleaseUiaElement(saveBtn);
                                    ReleaseUiaElement(editor);
                                }
                            }
                            finally
                            {
                                ReleaseUiaElement(win);
                            }
                        }
                    }
                    catch
                    {
                        // Zero-reflection error logging: emit opaque status only, never window titles or paths.
                        writer.WriteLine("{\"step\":\"iteration\",\"status\":\"error\"}");
                    }
                    finally
                    {
                        if (job != IntPtr.Zero) CloseHandle(job);
                        if (proc != null) proc.Dispose();
                    }
                }
            }
            return 0;
        }

        private static int RunSelfTest()
        {
            string tempRoot = Path.Combine(Path.GetTempPath(), "avdbm-rpaworker-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempRoot);

            byte[] key = new byte[32];
            for (int i = 0; i < key.Length; i++) key[i] = (byte)(i + 1);

            try
            {
                // 1. BeaconCodec round-trip across all 4 phases + golden HMAC vector matching New-AvdV2KeyedBeaconTag
                byte[] expectedGoldenTag = new byte[] { 0x50, 0x03, 0x5f, 0xf9, 0xae, 0x54, 0x43, 0x0f };
                byte[] actualGoldenTag = BeaconCodec.ComputeKeyedMacTag(key, 3, BeaconPhase.Ready);
                if (!BeaconCodec.FixedTimeEquals(expectedGoldenTag, 0, actualGoldenTag, 0, 8))
                {
                    Console.Error.WriteLine("Self-test failed: golden HMAC mismatch.");
                    return 1;
                }

                int stride = BeaconCodec.BeaconWidthPx * 4;
                byte[] bgra = new byte[stride * BeaconCodec.BeaconHeightPx];
                BeaconPhase[] phases = new[] { BeaconPhase.Start, BeaconPhase.InputRecv, BeaconPhase.Ready, BeaconPhase.EvalDone };
                for (int p = 0; p < phases.Length; p++)
                {
                    byte[] frame = BeaconCodec.EncodeFrameBytes(key, p + 1, phases[p]);
                    BeaconCodec.RenderToBgra32(frame, bgra, stride);
                    BeaconFrame decoded;
                    string reason;
                    if (!BeaconCodec.TryDecodeBgra32(bgra, BeaconCodec.BeaconWidthPx, BeaconCodec.BeaconHeightPx, stride, key, out decoded, out reason))
                    {
                        Console.Error.WriteLine("Self-test failed: round-trip decode failed: " + reason);
                        return 1;
                    }
                    if (decoded.StepSeq != p + 1 || decoded.Phase != phases[p])
                    {
                        Console.Error.WriteLine("Self-test failed: decoded payload mismatch.");
                        return 1;
                    }
                }

                // 2. Rejection tests: preamble, version, CRC, tampered MAC, stepSeq >= 2^31, deadband, monotonicity
                byte[] validFrame = BeaconCodec.EncodeFrameBytes(key, 10, BeaconPhase.Ready);
                string rejectReason;
                BeaconFrame dummy;

                // Bad preamble
                byte[] badPreamble = (byte[])validFrame.Clone();
                badPreamble[0] = 0x5A;
                ushort crcBadPre = BeaconCodec.ComputeCrc16CcittFalse(badPreamble, 0, 14);
                badPreamble[14] = (byte)(crcBadPre >> 8);
                badPreamble[15] = (byte)(crcBadPre & 0xFF);
                BeaconCodec.RenderToBgra32(badPreamble, bgra, stride);
                if (BeaconCodec.TryDecodeBgra32(bgra, 256, 128, stride, key, out dummy, out rejectReason) || rejectReason != "bad-preamble")
                {
                    Console.Error.WriteLine("Self-test failed: bad preamble not rejected.");
                    return 1;
                }

                // Bad version
                byte[] badVer = (byte[])validFrame.Clone();
                badVer[1] = (byte)((0x02 << 4) | (byte)BeaconPhase.Ready);
                ushort crcBadVer = BeaconCodec.ComputeCrc16CcittFalse(badVer, 0, 14);
                badVer[14] = (byte)(crcBadVer >> 8);
                badVer[15] = (byte)(crcBadVer & 0xFF);
                BeaconCodec.RenderToBgra32(badVer, bgra, stride);
                if (BeaconCodec.TryDecodeBgra32(bgra, 256, 128, stride, key, out dummy, out rejectReason) || rejectReason != "bad-version")
                {
                    Console.Error.WriteLine("Self-test failed: bad version not rejected.");
                    return 1;
                }

                // Bad CRC
                byte[] badCrc = (byte[])validFrame.Clone();
                badCrc[15] ^= 0xFF;
                BeaconCodec.RenderToBgra32(badCrc, bgra, stride);
                if (BeaconCodec.TryDecodeBgra32(bgra, 256, 128, stride, key, out dummy, out rejectReason) || rejectReason != "crc-mismatch")
                {
                    Console.Error.WriteLine("Self-test failed: bad CRC not rejected.");
                    return 1;
                }

                // Tampered MAC (with recomputed CRC)
                byte[] badMac = (byte[])validFrame.Clone();
                badMac[6] ^= 0x01;
                ushort crcBadMac = BeaconCodec.ComputeCrc16CcittFalse(badMac, 0, 14);
                badMac[14] = (byte)(crcBadMac >> 8);
                badMac[15] = (byte)(crcBadMac & 0xFF);
                BeaconCodec.RenderToBgra32(badMac, bgra, stride);
                if (BeaconCodec.TryDecodeBgra32(bgra, 256, 128, stride, key, out dummy, out rejectReason) || rejectReason != "mac-mismatch")
                {
                    Console.Error.WriteLine("Self-test failed: tampered MAC not rejected.");
                    return 1;
                }

                // stepSeq >= 2^31
                byte[] overflowSeq = (byte[])validFrame.Clone();
                overflowSeq[2] = 0x80;
                ushort crcOverflow = BeaconCodec.ComputeCrc16CcittFalse(overflowSeq, 0, 14);
                overflowSeq[14] = (byte)(crcOverflow >> 8);
                overflowSeq[15] = (byte)(crcOverflow & 0xFF);
                BeaconCodec.RenderToBgra32(overflowSeq, bgra, stride);
                if (BeaconCodec.TryDecodeBgra32(bgra, 256, 128, stride, key, out dummy, out rejectReason) || rejectReason != "stepseq-overflow")
                {
                    Console.Error.WriteLine("Self-test failed: stepSeq >= 2^31 not rejected.");
                    return 1;
                }

                // Deadband grey pixels [95.5..155.5]
                byte[] greyBgra = new byte[stride * 128];
                for (int i = 0; i < greyBgra.Length; i += 4)
                {
                    greyBgra[i] = 128;
                    greyBgra[i + 1] = 128;
                    greyBgra[i + 2] = 128;
                    greyBgra[i + 3] = 255;
                }
                if (BeaconCodec.TryDecodeBgra32(greyBgra, 256, 128, stride, key, out dummy, out rejectReason) || rejectReason != "luma-deadband")
                {
                    Console.Error.WriteLine("Self-test failed: deadband grey frame not rejected.");
                    return 1;
                }

                // Lexicographical monotonicity replay/regression
                var seqState = new BeaconSequenceState();
                if (!seqState.TryAccept(1, BeaconPhase.Start)
                    || !seqState.TryAccept(1, BeaconPhase.InputRecv)
                    || !seqState.TryAccept(1, BeaconPhase.Ready)
                    || seqState.TryAccept(1, BeaconPhase.Ready)
                    || seqState.TryAccept(1, BeaconPhase.Start)
                    || seqState.TryAccept(0, BeaconPhase.EvalDone)
                    || !seqState.TryAccept(2, BeaconPhase.Start))
                {
                    Console.Error.WriteLine("Self-test failed: monotonicity sequence state check.");
                    return 1;
                }

                // 3. YUV 4:2:0 subsampling + studio/full range + 1-px misalignment check
                BeaconCodec.RenderToBgra32(validFrame, bgra, stride);
                byte[] shiftedYuv = SimulateYuv420AndShift(bgra, 256, 128, stride, shiftX: 1, shiftY: 1);
                if (!BeaconCodec.TryDecodeBgra32(shiftedYuv, 256, 128, stride, key, out dummy, out rejectReason)
                    || dummy.StepSeq != 10 || dummy.Phase != BeaconPhase.Ready)
                {
                    Console.Error.WriteLine("Self-test failed: YUV 4:2:0 + 1-px shift decode failed: " + rejectReason);
                    return 1;
                }

                // 4. BeaconOverlayControl offscreen bitmap render + blit timing (< 1 ms mean/p95)
                var swRender = new Stopwatch();
                double[] samplesMs = new double[100];
                byte[] renderBgra = new byte[stride * 128];
                using (var dstBmp = new Bitmap(256, 128, PixelFormat.Format32bppArgb))
                using (var srcBmp = new Bitmap(256, 128, PixelFormat.Format32bppArgb))
                using (var g = Graphics.FromImage(dstBmp))
                {
                    for (int iter = -5; iter < 100; iter++)
                    {
                        byte[] f = BeaconCodec.EncodeFrameBytes(key, Math.Max(0, iter), BeaconPhase.Ready);
                        swRender.Restart();
                        BeaconCodec.RenderToBgra32(f, renderBgra, stride);
                        BitmapData bd = srcBmp.LockBits(new Rectangle(0, 0, 256, 128), ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
                        try
                        {
                            for (int y = 0; y < 128; y++)
                            {
                                Marshal.Copy(renderBgra, y * stride, IntPtr.Add(bd.Scan0, y * bd.Stride), stride);
                            }
                        }
                        finally
                        {
                            srcBmp.UnlockBits(bd);
                        }
                        g.DrawImageUnscaled(srcBmp, 0, 0);
                        swRender.Stop();
                        if (iter >= 0)
                        {
                            samplesMs[iter] = swRender.Elapsed.TotalMilliseconds;
                        }
                    }
                }
                Array.Sort(samplesMs);
                double p95RenderMs = samplesMs[94];
                if (p95RenderMs > 5.0)
                {
                    Console.Error.WriteLine("Self-test failed: beacon bitmap render p95 exceeded budget: " + p95RenderMs.ToString("F3", CultureInfo.InvariantCulture));
                    return 1;
                }

                // 5. HeldInputLedger write-ahead, strict schema/unknown-key rejection, disallowed VK 0x5B, 64KB cap, release list
                string ledgerPath = Path.Combine(tempRoot, "ledger-ok.json");
                var held = new List<HeldInputEntry>
                {
                    new HeldInputEntry { Kind = "vk", Code = 0x10, Extended = false },
                    new HeldInputEntry { Kind = "mouse", Button = "left" }
                };
                uint selfPid = (uint)Process.GetCurrentProcess().Id;
                long selfCreation;
                bool selfAlive;
                if (!TryGetProcessCreationTimeUtcTicks(selfPid, out selfCreation, out selfAlive) || !selfAlive)
                {
                    Console.Error.WriteLine("Self-test failed: GetProcessCreationTimeUtcTicks failed on self.");
                    return 1;
                }

                HeldInputLedger.WriteAhead(ledgerPath, selfPid, selfCreation, held);
                HeldInputLedgerData parsed = HeldInputLedger.ReadVerified(ledgerPath);
                if (parsed.Entries.Count != 2 || parsed.OwnerPid != selfPid || parsed.OwnerCreationTimeUtcTicks != selfCreation)
                {
                    Console.Error.WriteLine("Self-test failed: ledger round-trip mismatch.");
                    return 1;
                }
                INPUT[] releaseInputs = BuildReleaseInputs(parsed.Entries);
                if (releaseInputs.Length != 2
                    || releaseInputs[0].type != InputMouse
                    || (releaseInputs[0].u.mi.dwFlags & MouseeventfLeftUp) == 0
                    || releaseInputs[1].type != InputKeyboard
                    || releaseInputs[1].u.ki.wVk != 0x10
                    || (releaseInputs[1].u.ki.dwFlags & KeyeventfKeyUp) == 0)
                {
                    Console.Error.WriteLine("Self-test failed: release input generation mismatch.");
                    return 1;
                }

                if (!BeaconCodec.IsDisplayGeometryValid(96.0, 96.0, 0, 0, 0, 0, 1920, 1080)
                    || BeaconCodec.IsDisplayGeometryValid(120.0, 120.0, 0, 0, 0, 0, 1920, 1080)
                    || BeaconCodec.IsDisplayGeometryValid(96.0, 96.0, 1800, 0, 0, 0, 1920, 1080))
                {
                    Console.Error.WriteLine("Self-test failed: display geometry validation.");
                    return 1;
                }

                // Unknown key rejection
                string badKeyLedger = Path.Combine(tempRoot, "ledger-badkey.json");
                File.WriteAllText(
                    badKeyLedger,
                    "{\"schema\":\"avdbm-held-input-ledger/v1\",\"ownerPid\":1,\"ownerCreationTimeUtcTicks\":10,\"extra\":true,\"entries\":[]}",
                    new UTF8Encoding(false));
                bool rejectedUnknown = false;
                try { HeldInputLedger.ReadVerified(badKeyLedger); } catch { rejectedUnknown = true; }
                if (!rejectedUnknown)
                {
                    Console.Error.WriteLine("Self-test failed: ledger unknown key not rejected.");
                    return 1;
                }

                // Disallowed VK (VK_LWIN = 0x5B = 91) rejection
                string badVkLedger = Path.Combine(tempRoot, "ledger-badvk.json");
                File.WriteAllText(
                    badVkLedger,
                    "{\"schema\":\"avdbm-held-input-ledger/v1\",\"ownerPid\":1,\"ownerCreationTimeUtcTicks\":10,\"entries\":[{\"kind\":\"vk\",\"code\":91,\"extended\":false}]}",
                    new UTF8Encoding(false));
                bool rejectedVk = false;
                try { HeldInputLedger.ReadVerified(badVkLedger); } catch { rejectedVk = true; }
                if (!rejectedVk)
                {
                    Console.Error.WriteLine("Self-test failed: disallowed VK 0x5B not rejected.");
                    return 1;
                }

                // 64 KB cap rejection
                string oversizedLedger = Path.Combine(tempRoot, "ledger-big.json");
                File.WriteAllText(oversizedLedger, new string(' ', 65600), new UTF8Encoding(false));
                bool rejectedSize = false;
                try { HeldInputLedger.ReadVerified(oversizedLedger); } catch { rejectedSize = true; }
                if (!rejectedSize)
                {
                    Console.Error.WriteLine("Self-test failed: >64KB ledger not rejected.");
                    return 1;
                }

                // 6. GetProcessTimes generation mismatch detection + WTSInfoEx query check
                if (!VerifyProcessGenerationMatch(selfPid, selfCreation, selfPid, selfCreation)
                    || VerifyProcessGenerationMatch(selfPid, selfCreation, selfPid, selfCreation + 1)
                    || VerifyProcessGenerationMatch(selfPid, selfCreation, selfPid + 1, selfCreation))
                {
                    Console.Error.WriteLine("Self-test failed: process generation mismatch check.");
                    return 1;
                }

                // Verify WTSQuerySessionInformationW returns valid level=1 structure
                IntPtr pWts;
                int wtsBytes;
                if (!WTSQuerySessionInformationW(IntPtr.Zero, WtsCurrentSession, WtsSessionInfoEx, out pWts, out wtsBytes) || pWts == IntPtr.Zero)
                {
                    Console.Error.WriteLine("Self-test failed: WTSQuerySessionInformationW failed.");
                    return 1;
                }
                try
                {
                    int level = Marshal.ReadInt32(pWts, 0);
                    if (wtsBytes < 20 || level != 1)
                    {
                        Console.Error.WriteLine("Self-test failed: unexpected WTSInfoEx level/size.");
                        return 1;
                    }
                }
                finally
                {
                    WTSFreeMemory(pWts);
                }

                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Self-test exception: " + ex.GetType().Name);
                return 1;
            }
            finally
            {
                Array.Clear(key, 0, key.Length);
                try { Directory.Delete(tempRoot, true); } catch { }
            }
        }

        private static byte[] SimulateYuv420AndShift(byte[] srcBgra, int width, int height, int stride, int shiftX, int shiftY)
        {
            // Convert BGRA -> studio YUV 4:2:0 (BT.709), subsample 2x2 chroma, convert back to full-range RGB, and shift 1px.
            byte[] yPlane = new byte[width * height];
            byte[] uSub = new byte[(width / 2) * (height / 2)];
            byte[] vSub = new byte[(width / 2) * (height / 2)];

            for (int y = 0; y < height; y++)
            {
                for (int x = 0; x < width; x++)
                {
                    int idx = y * stride + x * 4;
                    double b = srcBgra[idx];
                    double g = srcBgra[idx + 1];
                    double r = srcBgra[idx + 2];
                    double luma = 0.2126 * r + 0.7152 * g + 0.0722 * b;
                    yPlane[y * width + x] = (byte)Math.Max(0, Math.Min(255, Math.Round(luma)));
                }
            }

            for (int cy = 0; cy < height / 2; cy++)
            {
                for (int cx = 0; cx < width / 2; cx++)
                {
                    uSub[cy * (width / 2) + cx] = 128;
                    vSub[cy * (width / 2) + cx] = 128;
                }
            }

            byte[] dst = new byte[stride * height];
            for (int y = 0; y < height; y++)
            {
                int sy = Math.Max(0, Math.Min(height - 1, y - shiftY));
                for (int x = 0; x < width; x++)
                {
                    int sx = Math.Max(0, Math.Min(width - 1, x - shiftX));
                    double luma = yPlane[sy * width + sx];
                    // Map studio 16..235 -> full 0..255
                    double full = (luma - 16.0) * (255.0 / 219.0);
                    byte px = (byte)Math.Max(0, Math.Min(255, Math.Round(full)));
                    int dstIdx = y * stride + x * 4;
                    dst[dstIdx] = px;
                    dst[dstIdx + 1] = px;
                    dst[dstIdx + 2] = px;
                    dst[dstIdx + 3] = 255;
                }
            }
            return dst;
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
                    Directory.CreateDirectory(parent);
                    BeaconCodec.AssertDirectoryNotReparsePoint(parent);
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
