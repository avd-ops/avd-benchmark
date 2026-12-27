// Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using AvdBenchmark.Beacon;

namespace AvdBenchmark.DriverCapture
{
    internal static class Program
    {
        private const int ExitOk = 0;
        private const int ExitSelfTestFail = 1;
        private const int ExitConfigError = 2;
        private const int ExitDesktopOrSessionFail = 3;
        private const int ExitDxgiUnsupportedRequired = 4;
        private const int ExitIntegrityFail = 5;
        private const int ExitCaptureLost = 6;

        private static int Main(string[] args)
        {
            bool selfTest = false;
            bool requireDxgi = false;
            string clientPath = null;
            string scratchDir = null;
            string beaconKeyPath = null;
            string sessionId = null;
            string drainLedgerPath = null;
            int durationMs = 5000;
            double stallThresholdMs = CaptureMetricsCalculator.DefaultStallThresholdMs;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (string.Equals(arg, "--self-test", StringComparison.Ordinal))
                {
                    selfTest = true;
                }
                else if (string.Equals(arg, "--require-dxgi", StringComparison.Ordinal))
                {
                    requireDxgi = true;
                }
                else if (string.Equals(arg, "--client-path", StringComparison.Ordinal))
                {
                    if (i + 1 >= args.Length) return ExitConfigError;
                    clientPath = args[++i];
                }
                else if (string.Equals(arg, "--scratch-dir", StringComparison.Ordinal))
                {
                    if (i + 1 >= args.Length) return ExitConfigError;
                    scratchDir = args[++i];
                }
                else if (string.Equals(arg, "--beacon-key-path", StringComparison.Ordinal))
                {
                    if (i + 1 >= args.Length) return ExitConfigError;
                    beaconKeyPath = args[++i];
                }
                else if (string.Equals(arg, "--session-id", StringComparison.Ordinal))
                {
                    if (i + 1 >= args.Length) return ExitConfigError;
                    sessionId = args[++i];
                }
                else if (string.Equals(arg, "--drain-ledger", StringComparison.Ordinal))
                {
                    if (i + 1 >= args.Length) return ExitConfigError;
                    drainLedgerPath = args[++i];
                }
                else if (string.Equals(arg, "--duration-ms", StringComparison.Ordinal))
                {
                    if (i + 1 >= args.Length
                        || !int.TryParse(args[++i], NumberStyles.Integer, CultureInfo.InvariantCulture, out durationMs)
                        || durationMs <= 0
                        || durationMs > 3600000)
                    {
                        return ExitConfigError;
                    }
                }
                else if (string.Equals(arg, "--stall-threshold-ms", StringComparison.Ordinal))
                {
                    if (i + 1 >= args.Length
                        || !double.TryParse(args[++i], NumberStyles.Float, CultureInfo.InvariantCulture, out stallThresholdMs)
                        || stallThresholdMs <= 0.0
                        || double.IsNaN(stallThresholdMs)
                        || double.IsInfinity(stallThresholdMs))
                    {
                        return ExitConfigError;
                    }
                }
                else
                {
                    Console.Error.WriteLine("Unknown argument: " + arg);
                    return ExitConfigError;
                }
            }

            if (selfTest)
            {
                return RunSelfTest();
            }

            if (!string.IsNullOrWhiteSpace(drainLedgerPath))
            {
                return WindowAndInputGuard.DrainLedgerFile(drainLedgerPath);
            }

            if (string.IsNullOrWhiteSpace(clientPath)
                || string.IsNullOrWhiteSpace(scratchDir)
                || string.IsNullOrWhiteSpace(beaconKeyPath)
                || string.IsNullOrWhiteSpace(sessionId)
                || !IsValidSessionIdToken(sessionId))
            {
                Console.Error.WriteLine("Missing or invalid required arguments (--client-path, --scratch-dir, --beacon-key-path, --session-id).");
                return ExitConfigError;
            }

            string verifiedClientFullPath;
            try
            {
                verifiedClientFullPath = WindowAndInputGuard.VerifySafeExecutablePath(clientPath);
            }
            catch (UnauthorizedAccessException)
            {
                return ExitIntegrityFail;
            }
            catch (FileNotFoundException)
            {
                return ExitConfigError;
            }
            catch
            {
                return ExitIntegrityFail;
            }

            string verifiedScratchDir;
            try
            {
                verifiedScratchDir = WindowAndInputGuard.EnsureSafeDirectoryNoReparse(scratchDir);
            }
            catch
            {
                return ExitIntegrityFail;
            }

            byte[] sessionBeaconKey = null;
            try
            {
                sessionBeaconKey = BeaconCodec.ReadAndShredBeaconKeyFile(beaconKeyPath);
            }
            catch
            {
                return ExitIntegrityFail;
            }

            try
            {
                if (!WindowAndInputGuard.IsInteractiveDesktopUnlocked())
                {
                    WriteRedactedSummary(verifiedScratchDir, new CaptureRunSummary
                    {
                        CaptureBackend = requireDxgi ? "dxgi" : "gdi-beacon-only",
                        ClientDecodedFpsValid = false,
                        DisplayGeometryValid = false,
                        IntervalInvalidated = true,
                        ExitCode = ExitDesktopOrSessionFail,
                        Status = "desktop-locked"
                    });
                    return ExitDesktopOrSessionFail;
                }

                ClientProcessIdentity pinnedClient;
                IntPtr clientHwnd;
                if (!WindowAndInputGuard.TryFindPinnedClientProcess(verifiedClientFullPath, out pinnedClient, out clientHwnd))
                {
                    WriteRedactedSummary(verifiedScratchDir, new CaptureRunSummary
                    {
                        CaptureBackend = requireDxgi ? "dxgi" : "gdi-beacon-only",
                        ClientDecodedFpsValid = false,
                        DisplayGeometryValid = false,
                        IntervalInvalidated = true,
                        ExitCode = ExitDesktopOrSessionFail,
                        Status = "client-process-not-pinned"
                    });
                    return ExitDesktopOrSessionFail;
                }

                CaptureRunSummary summary = DxgiCapture.RunCapture(
                    sessionBeaconKey,
                    pinnedClient,
                    clientHwnd,
                    requireDxgi,
                    durationMs,
                    stallThresholdMs);

                WriteRedactedSummary(verifiedScratchDir, summary);
                return summary.ExitCode;
            }
            catch
            {
                return ExitCaptureLost;
            }
            finally
            {
                if (sessionBeaconKey != null)
                {
                    Array.Clear(sessionBeaconKey, 0, sessionBeaconKey.Length);
                }
            }
        }

        private static bool IsValidSessionIdToken(string sessionId)
        {
            if (string.IsNullOrEmpty(sessionId) || sessionId.Length > 64)
            {
                return false;
            }
            for (int i = 0; i < sessionId.Length; i++)
            {
                char c = sessionId[i];
                bool ok = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '-'
                    || c == '_';
                if (!ok) return false;
            }
            return true;
        }

        private static void WriteRedactedSummary(string scratchDir, CaptureRunSummary summary)
        {
            string summaryPath = Path.Combine(scratchDir, "driver-capture-summary.json");
            BeaconCodec.AssertDirectoryNotReparsePoint(scratchDir);
            BeaconCodec.AssertTargetFileNotReparsePointIfExists(summaryPath);

            var sb = new StringBuilder(1024);
            sb.Append("{\n");
            sb.Append("  \"schema\": \"avdbm-driver-capture/v1\",\n");
            sb.Append("  \"captureBackend\": \"").Append(summary.CaptureBackend ?? "dxgi").Append("\",\n");
            sb.Append("  \"clientDecodedFpsValid\": ").Append(summary.ClientDecodedFpsValid ? "true" : "false").Append(",\n");
            sb.Append("  \"displayGeometryValid\": ").Append(summary.DisplayGeometryValid ? "true" : "false").Append(",\n");
            sb.Append("  \"intervalInvalidated\": ").Append(summary.IntervalInvalidated ? "true" : "false").Append(",\n");
            sb.Append("  \"status\": \"").Append(summary.Status ?? "unknown").Append("\",\n");
            sb.Append("  \"totalFramesObserved\": ").Append(summary.TotalFramesObserved.ToString(CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("  \"validBeaconsDecoded\": ").Append(summary.ValidBeaconsDecoded.ToString(CultureInfo.InvariantCulture)).Append(",\n");

            if (summary.ClientDecodedFpsValid && summary.ClientDecodedFps != null)
            {
                sb.Append("  \"clientDecodedFps\": {\n");
                sb.Append("    \"n\": ").Append(summary.ClientDecodedFps.Count.ToString(CultureInfo.InvariantCulture)).Append(",\n");
                sb.Append("    \"p10\": ").Append(summary.ClientDecodedFps.P10.ToString("F4", CultureInfo.InvariantCulture)).Append(",\n");
                sb.Append("    \"p50\": ").Append(summary.ClientDecodedFps.P50.ToString("F4", CultureInfo.InvariantCulture)).Append(",\n");
                sb.Append("    \"p90\": ").Append(summary.ClientDecodedFps.P90.ToString("F4", CultureInfo.InvariantCulture)).Append("\n");
                sb.Append("  },\n");
            }
            else
            {
                sb.Append("  \"clientDecodedFps\": null,\n");
            }

            sb.Append("  \"frameInterarrivalJitterMs\": ");
            sb.Append(summary.FrameInterarrivalJitterMs.HasValue
                ? summary.FrameInterarrivalJitterMs.Value.ToString("F4", CultureInfo.InvariantCulture)
                : "null");
            sb.Append(",\n");

            sb.Append("  \"stallRatio\": ");
            sb.Append(summary.StallRatio.HasValue
                ? summary.StallRatio.Value.ToString("F6", CultureInfo.InvariantCulture)
                : "null");
            sb.Append(",\n");

            sb.Append("  \"beaconEvents\": [");
            for (int i = 0; i < summary.BeaconEvents.Count; i++)
            {
                DecodedBeaconEvent ev = summary.BeaconEvents[i];
                if (i > 0) sb.Append(',');
                sb.Append("\n    { \"stepSeq\": ").Append(ev.StepSeq.ToString(CultureInfo.InvariantCulture))
                  .Append(", \"phase\": \"").Append(BeaconCodec.GetPhaseName(ev.Phase))
                  .Append("\", \"captureElapsedMs\": ").Append(ev.CaptureElapsedMs.ToString("F3", CultureInfo.InvariantCulture))
                  .Append(" }");
            }
            if (summary.BeaconEvents.Count > 0) sb.Append('\n');
            sb.Append("  ]\n}\n");

            File.WriteAllText(summaryPath, sb.ToString(), new UTF8Encoding(false));
        }

        private static int RunSelfTest()
        {
            string tempRoot = Path.Combine(Path.GetTempPath(), "avdbm-drivercapture-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempRoot);

            byte[] key = new byte[32];
            for (int i = 0; i < key.Length; i++) key[i] = (byte)(i + 1);

            try
            {
                // 1. BeaconCodec golden HMAC parity with New-AvdV2KeyedBeaconTag & round-trip across all 4 phases
                byte[] expectedGoldenTag = new byte[] { 0x50, 0x03, 0x5f, 0xf9, 0xae, 0x54, 0x43, 0x0f };
                byte[] actualGoldenTag = BeaconCodec.ComputeKeyedMacTag(key, 3, BeaconPhase.Ready);
                if (!BeaconCodec.FixedTimeEquals(expectedGoldenTag, 0, actualGoldenTag, 0, 8))
                {
                    Console.Error.WriteLine("Self-test failed: golden HMAC mismatch.");
                    return ExitSelfTestFail;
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
                    if (!BeaconCodec.TryDecodeBgra32(bgra, BeaconCodec.BeaconWidthPx, BeaconCodec.BeaconHeightPx, stride, key, out decoded, out reason)
                        || decoded.StepSeq != p + 1
                        || decoded.Phase != phases[p])
                    {
                        Console.Error.WriteLine("Self-test failed: BeaconCodec round-trip: " + reason);
                        return ExitSelfTestFail;
                    }
                }

                // 2. YUV 4:2:0 subsampling + studio 16..235 -> full 0..255 range + 1-px misalignment
                byte[] sampleFrame = BeaconCodec.EncodeFrameBytes(key, 17, BeaconPhase.EvalDone);
                BeaconCodec.RenderToBgra32(sampleFrame, bgra, stride);
                byte[] yuvShifted = SimulateYuv420AndShift(bgra, BeaconCodec.BeaconWidthPx, BeaconCodec.BeaconHeightPx, stride, 1, 1);
                BeaconFrame yuvDecoded;
                string yuvReason;
                if (!BeaconCodec.TryDecodeBgra32(yuvShifted, BeaconCodec.BeaconWidthPx, BeaconCodec.BeaconHeightPx, stride, key, out yuvDecoded, out yuvReason)
                    || yuvDecoded.StepSeq != 17
                    || yuvDecoded.Phase != BeaconPhase.EvalDone)
                {
                    Console.Error.WriteLine("Self-test failed: YUV 4:2:0 / 1-px shift decode: " + yuvReason);
                    return ExitSelfTestFail;
                }

                // Display geometry check
                if (!BeaconCodec.IsDisplayGeometryValid(96.0, 96.0, 0, 0, 0, 0, 1920, 1080)
                    || BeaconCodec.IsDisplayGeometryValid(144.0, 144.0, 0, 0, 0, 0, 1920, 1080)
                    || BeaconCodec.IsDisplayGeometryValid(96.0, 96.0, 1800, 0, 0, 0, 1920, 1080))
                {
                    Console.Error.WriteLine("Self-test failed: IsDisplayGeometryValid.");
                    return ExitSelfTestFail;
                }

                // 3. Synthetic FPS (p10, p50, p90), frameInterarrivalJitterMs, and stallRatio math
                long syntheticFreq = 10000000L; // 100ns ticks (10 MHz -> 10,000 ticks = 1 ms)
                // Intervals (ms): [20, 20, 25, 25, 200] -> FPS: [50, 50, 40, 40, 5]
                // Sorted FPS: [5, 40, 40, 50, 50]
                // HF-7 p10 (rank 0.4): 5 + 0.4*(40-5) = 19.0
                // HF-7 p50 (rank 2.0): 40.0
                // HF-7 p90 (rank 3.6): 50.0
                // Consecutive interval deltas: |20-20|=0, |25-20|=5, |25-25|=0, |200-25|=175 -> mean = 180/4 = 45.0 ms
                // Stall ratio (>100ms): 1/5 = 0.2
                long[] syntheticTicks = new long[]
                {
                    1000000L,
                    1200000L, // +20 ms
                    1400000L, // +20 ms
                    1650000L, // +25 ms
                    1900000L, // +25 ms
                    3900000L  // +200 ms
                };
                DistributionSummary fps;
                double jitterMs;
                double stallRatio;
                CaptureMetricsCalculator.ComputeFpsAndStallMetrics(
                    syntheticTicks,
                    syntheticFreq,
                    100.0,
                    out fps,
                    out jitterMs,
                    out stallRatio);

                if (fps == null
                    || fps.Count != 5
                    || Math.Abs(fps.P10 - 19.0) > 1e-6
                    || Math.Abs(fps.P50 - 40.0) > 1e-6
                    || Math.Abs(fps.P90 - 50.0) > 1e-6
                    || Math.Abs(jitterMs - 45.0) > 1e-6
                    || Math.Abs(stallRatio - 0.2) > 1e-6)
                {
                    Console.Error.WriteLine("Self-test failed: FPS/jitter/stall calculation mismatch.");
                    return ExitSelfTestFail;
                }

                // 4. HeldInputLedger write-ahead + allowlist + release + ancestor junction refusal
                ClientProcessIdentity selfIdentity;
                bool selfAlive;
                if (!WindowAndInputGuard.TryGetProcessIdentity((uint)Process.GetCurrentProcess().Id, out selfIdentity, out selfAlive)
                    || !selfAlive)
                {
                    Console.Error.WriteLine("Self-test failed: TryGetProcessIdentity on self.");
                    return ExitSelfTestFail;
                }

                if (!WindowAndInputGuard.VerifyProcessIdentityMatch(selfIdentity, true, selfIdentity))
                {
                    Console.Error.WriteLine("Self-test failed: VerifyProcessIdentityMatch on self.");
                    return ExitSelfTestFail;
                }

                var alteredCreation = new ClientProcessIdentity
                {
                    Pid = selfIdentity.Pid,
                    CreationTimeUtcTicks = selfIdentity.CreationTimeUtcTicks + 1,
                    FullExePath = selfIdentity.FullExePath
                };
                if (WindowAndInputGuard.VerifyProcessIdentityMatch(selfIdentity, true, alteredCreation))
                {
                    Console.Error.WriteLine("Self-test failed: altered creationTime accepted.");
                    return ExitSelfTestFail;
                }

                var alteredExe = new ClientProcessIdentity
                {
                    Pid = selfIdentity.Pid,
                    CreationTimeUtcTicks = selfIdentity.CreationTimeUtcTicks,
                    FullExePath = Path.Combine(tempRoot, "other.exe")
                };
                if (WindowAndInputGuard.VerifyProcessIdentityMatch(selfIdentity, true, alteredExe))
                {
                    Console.Error.WriteLine("Self-test failed: altered exe path accepted.");
                    return ExitSelfTestFail;
                }

                string ledgerPath = Path.Combine(tempRoot, "held-input-ledger.json");
                var entries = new List<HeldInputEntry>
                {
                    new HeldInputEntry { Kind = "vk", Code = 0x10, Extended = false },
                    new HeldInputEntry { Kind = "mouse", Button = "left" }
                };
                WindowAndInputGuard.HeldInputLedger.WriteAhead(ledgerPath, selfIdentity.Pid, selfIdentity.CreationTimeUtcTicks, entries);
                HeldInputLedgerData loadedLedger = WindowAndInputGuard.HeldInputLedger.ReadVerified(ledgerPath);
                if (loadedLedger.Entries.Count != 2 || loadedLedger.OwnerPid != selfIdentity.Pid)
                {
                    Console.Error.WriteLine("Self-test failed: HeldInputLedger round-trip.");
                    return ExitSelfTestFail;
                }

                int releaseCount;
                if (!WindowAndInputGuard.HasKeyUpReleaseInput(loadedLedger.Entries, out releaseCount) || releaseCount != 2)
                {
                    Console.Error.WriteLine("Self-test failed: release input build.");
                    return ExitSelfTestFail;
                }

                if (WindowAndInputGuard.HeldInputLedger.IsAllowedVirtualKey(0x5B)
                    || WindowAndInputGuard.HeldInputLedger.IsAllowedVirtualKey(0x5C)
                    || !WindowAndInputGuard.HeldInputLedger.IsAllowedVirtualKey(0x10))
                {
                    Console.Error.WriteLine("Self-test failed: VK allowlist check.");
                    return ExitSelfTestFail;
                }

                // Ancestor directory junction refusal test (strictly inside Path.GetTempPath())
                string realTargetDir = Path.Combine(tempRoot, "real-target");
                Directory.CreateDirectory(realTargetDir);
                string realLedger = Path.Combine(realTargetDir, "held-input-ledger.json");
                WindowAndInputGuard.HeldInputLedger.WriteAhead(realLedger, selfIdentity.Pid, selfIdentity.CreationTimeUtcTicks, entries);

                string junctionDir = Path.Combine(tempRoot, "junction-dir");
                bool junctionCreated = TryCreateDirectoryJunction(junctionDir, realTargetDir);
                if (junctionCreated)
                {
                    string junctionLedger = Path.Combine(junctionDir, "held-input-ledger.json");
                    int drainExit = WindowAndInputGuard.DrainLedgerFile(junctionLedger);
                    if (drainExit != ExitIntegrityFail || !File.Exists(realLedger))
                    {
                        Console.Error.WriteLine("Self-test failed: ancestor junction was not refused (exit=" + drainExit + ").");
                        return ExitSelfTestFail;
                    }

                    string nestedUnderJunction = Path.Combine(junctionDir, "created-subdir");
                    bool refusedNestedCreate = false;
                    try
                    {
                        WindowAndInputGuard.EnsureSafeDirectoryNoReparse(nestedUnderJunction);
                    }
                    catch (UnauthorizedAccessException)
                    {
                        refusedNestedCreate = true;
                    }
                    if (!refusedNestedCreate || Directory.Exists(Path.Combine(realTargetDir, "created-subdir")))
                    {
                        Console.Error.WriteLine("Self-test failed: EnsureSafeDirectoryNoReparse created subdir under junction.");
                        return ExitSelfTestFail;
                    }
                }

                // 5. DXGI_ERROR_UNSUPPORTED (0x887A0004) policy checks
                CaptureRunSummary reqDxgi = DxgiCapture.EvaluateDxgiUnsupportedPolicy(DxgiCapture.DxgiErrorUnsupported, requireDxgi: true);
                if (reqDxgi.ExitCode != ExitDxgiUnsupportedRequired || reqDxgi.ClientDecodedFpsValid)
                {
                    Console.Error.WriteLine("Self-test failed: --require-dxgi policy did not return exit 4.");
                    return ExitSelfTestFail;
                }

                CaptureRunSummary gdiFallback = DxgiCapture.EvaluateDxgiUnsupportedPolicy(DxgiCapture.DxgiErrorUnsupported, requireDxgi: false);
                if (gdiFallback.ExitCode != ExitOk
                    || !string.Equals(gdiFallback.CaptureBackend, "gdi-beacon-only", StringComparison.Ordinal)
                    || gdiFallback.ClientDecodedFpsValid
                    || gdiFallback.ClientDecodedFps != null
                    || gdiFallback.FrameInterarrivalJitterMs != null
                    || gdiFallback.StallRatio != null)
                {
                    Console.Error.WriteLine("Self-test failed: DXGI fallback policy mismatch.");
                    return ExitSelfTestFail;
                }

                // 6. WTSInfoEx structure check
                int wtsLevel, wtsState, wtsFlags;
                if (!WindowAndInputGuard.TryGetWtsSessionInfo(out wtsLevel, out wtsState, out wtsFlags) || wtsLevel != 1)
                {
                    Console.Error.WriteLine("Self-test failed: WTSInfoEx check failed.");
                    return ExitSelfTestFail;
                }

                return ExitOk;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Self-test exception: " + ex.GetType().Name + ": " + ex.Message);
                return ExitSelfTestFail;
            }
            finally
            {
                Array.Clear(key, 0, key.Length);
                try { Directory.Delete(tempRoot, true); } catch { }
            }
        }

        private static bool TryCreateDirectoryJunction(string junctionPath, string targetPath)
        {
            try
            {
                var psi = new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + junctionPath + "\" \"" + targetPath + "\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = Process.Start(psi))
                {
                    if (p == null) return false;
                    p.WaitForExit(5000);
                    return p.ExitCode == 0 && Directory.Exists(junctionPath);
                }
            }
            catch
            {
                return false;
            }
        }

        private static byte[] SimulateYuv420AndShift(byte[] srcBgra, int width, int height, int stride, int shiftX, int shiftY)
        {
            byte[] yPlane = new byte[width * height];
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

            byte[] dst = new byte[stride * height];
            for (int y = 0; y < height; y++)
            {
                int sy = Math.Max(0, Math.Min(height - 1, y - shiftY));
                for (int x = 0; x < width; x++)
                {
                    int sx = Math.Max(0, Math.Min(width - 1, x - shiftX));
                    double luma = yPlane[sy * width + sx];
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
    }
}
