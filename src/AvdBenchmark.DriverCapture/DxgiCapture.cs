// Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Threading;
using AvdBenchmark.Beacon;

namespace AvdBenchmark.DriverCapture
{
    internal sealed class DecodedBeaconEvent
    {
        public int StepSeq;
        public BeaconPhase Phase;
        public long CaptureTimestampTicks;
        public double CaptureElapsedMs;
    }

    internal sealed class DistributionSummary
    {
        public int Count;
        public double P10;
        public double P50;
        public double P90;
    }

    internal sealed class CaptureRunSummary
    {
        public string CaptureBackend;
        public bool ClientDecodedFpsValid;
        public bool DisplayGeometryValid;
        public DistributionSummary ClientDecodedFps;
        public double? FrameInterarrivalJitterMs;
        public double? StallRatio;
        public int TotalFramesObserved;
        public int ValidBeaconsDecoded;
        public bool IntervalInvalidated;
        public int ExitCode;
        public string Status;
        public List<DecodedBeaconEvent> BeaconEvents = new List<DecodedBeaconEvent>();
    }

    internal static class CaptureMetricsCalculator
    {
        public const double DefaultStallThresholdMs = 100.0;

        public static double ComputePercentileHf7(double[] sortedValues, double percentileZeroToOne)
        {
            if (sortedValues == null || sortedValues.Length == 0)
            {
                throw new ArgumentException("At least one sample is required.", nameof(sortedValues));
            }
            if (percentileZeroToOne < 0.0 || percentileZeroToOne > 1.0)
            {
                throw new ArgumentOutOfRangeException(nameof(percentileZeroToOne));
            }
            if (sortedValues.Length == 1)
            {
                return sortedValues[0];
            }

            double rank = percentileZeroToOne * (sortedValues.Length - 1);
            int lo = (int)Math.Floor(rank);
            int hi = (int)Math.Ceiling(rank);
            if (lo == hi)
            {
                return sortedValues[lo];
            }
            double frac = rank - lo;
            return sortedValues[lo] + frac * (sortedValues[hi] - sortedValues[lo]);
        }

        public static void ComputeFpsAndStallMetrics(
            IReadOnlyList<long> frameTimestampsTicks,
            long stopwatchFrequency,
            double stallThresholdMs,
            out DistributionSummary fpsSummary,
            out double jitterMs,
            out double stallRatio)
        {
            fpsSummary = null;
            jitterMs = 0.0;
            stallRatio = 0.0;

            if (frameTimestampsTicks == null || frameTimestampsTicks.Count < 2 || stopwatchFrequency <= 0)
            {
                return;
            }

            int intervalCount = frameTimestampsTicks.Count - 1;
            double[] intervalsMs = new double[intervalCount];
            double[] fpsValues = new double[intervalCount];
            int stallCount = 0;

            for (int i = 0; i < intervalCount; i++)
            {
                long delta = frameTimestampsTicks[i + 1] - frameTimestampsTicks[i];
                if (delta <= 0)
                {
                    throw new ArgumentException("Timestamps must be strictly increasing.", nameof(frameTimestampsTicks));
                }
                double dtMs = (1000.0 * delta) / stopwatchFrequency;
                intervalsMs[i] = dtMs;
                fpsValues[i] = 1000.0 / dtMs;
                if (dtMs > stallThresholdMs)
                {
                    stallCount++;
                }
            }

            if (intervalCount >= 2)
            {
                double sumAbsDelta = 0.0;
                for (int i = 1; i < intervalCount; i++)
                {
                    sumAbsDelta += Math.Abs(intervalsMs[i] - intervalsMs[i - 1]);
                }
                jitterMs = sumAbsDelta / (intervalCount - 1);
            }

            stallRatio = (double)stallCount / intervalCount;

            Array.Sort(fpsValues);
            fpsSummary = new DistributionSummary
            {
                Count = intervalCount,
                P10 = ComputePercentileHf7(fpsValues, 0.10),
                P50 = ComputePercentileHf7(fpsValues, 0.50),
                P90 = ComputePercentileHf7(fpsValues, 0.90)
            };
        }
    }

    internal static class DxgiCapture
    {
        public const int HResultOk = 0;
        public const int DxgiErrorNotFound = unchecked((int)0x887A0002);
        public const int DxgiErrorUnsupported = unchecked((int)0x887A0004);
        public const int DxgiErrorAccessLost = unchecked((int)0x887A0026);
        public const int DxgiErrorWaitTimeout = unchecked((int)0x887A0027);
        public const int DxgiErrorSessionDisconnected = unchecked((int)0x887A0028);

        private const int D3dDriverTypeUnknown = 0;
        private const uint D3d11SdkVersion = 7;
        private const uint DxgiFormatB8G8R8A8Unorm = 87;
        private const uint D3d11UsageStaging = 3;
        private const uint D3d11CpuAccessRead = 0x20000;
        private const uint D3d11MapRead = 1;
        private const uint SrcCopy = 0x00CC0020;

        private static readonly Guid IidIDxgiFactory1 = new Guid("770aae78-f26f-4dba-a829-253c83d1b387");
        private static readonly Guid IidIDxgiOutput1 = new Guid("00cddea8-939b-4b83-a340-a685226666cc");
        private static readonly Guid IidID3d11Texture2D = new Guid("6f15aaf2-d208-4e89-9ab4-489535d34f9c");

        [DllImport("dxgi.dll", CallingConvention = CallingConvention.StdCall)]
        private static extern int CreateDXGIFactory1(ref Guid riid, out IntPtr ppFactory);

        [DllImport("d3d11.dll", CallingConvention = CallingConvention.StdCall)]
        private static extern int D3D11CreateDevice(
            IntPtr pAdapter,
            int driverType,
            IntPtr software,
            uint flags,
            IntPtr pFeatureLevels,
            uint featureLevels,
            uint sdkVersion,
            out IntPtr ppDevice,
            out int pFeatureLevel,
            out IntPtr ppImmediateContext);

        [DllImport("user32.dll")]
        private static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("user32.dll")]
        private static extern int GetSystemMetrics(int nIndex);

        [DllImport("gdi32.dll")]
        private static extern IntPtr CreateCompatibleDC(IntPtr hdc);

        [DllImport("gdi32.dll")]
        private static extern bool DeleteDC(IntPtr hdc);

        [DllImport("gdi32.dll")]
        private static extern IntPtr CreateDIBSection(
            IntPtr hdc,
            ref BITMAPINFO pbmi,
            uint usage,
            out IntPtr ppvBits,
            IntPtr hSection,
            uint offset);

        [DllImport("gdi32.dll")]
        private static extern IntPtr SelectObject(IntPtr hdc, IntPtr hgdiobj);

        [DllImport("gdi32.dll")]
        private static extern bool DeleteObject(IntPtr hObject);

        [DllImport("gdi32.dll")]
        private static extern bool BitBlt(
            IntPtr hdcDest,
            int xDest,
            int yDest,
            int wDest,
            int hDest,
            IntPtr hdcSrc,
            int xSrc,
            int ySrc,
            uint rop);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int EnumAdapters1Delegate(IntPtr factory, uint adapter, out IntPtr ppAdapter);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int AdapterGetDesc1Delegate(IntPtr adapter, out DXGI_ADAPTER_DESC1 pDesc);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int EnumOutputsDelegate(IntPtr adapter, uint output, out IntPtr ppOutput);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int OutputGetDescDelegate(IntPtr output, out DXGI_OUTPUT_DESC pDesc);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int DuplicateOutputDelegate(IntPtr output1, IntPtr pDevice, out IntPtr ppOutputDuplication);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int AcquireNextFrameDelegate(
            IntPtr dupl,
            uint timeoutInMilliseconds,
            out DXGI_OUTDUPL_FRAME_INFO pFrameInfo,
            out IntPtr ppDesktopResource);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int ReleaseFrameDelegate(IntPtr dupl);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int CreateTexture2DDelegate(
            IntPtr device,
            ref D3D11_TEXTURE2D_DESC pDesc,
            IntPtr pInitialData,
            out IntPtr ppTexture2D);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate void CopySubresourceRegionDelegate(
            IntPtr ctx,
            IntPtr pDstResource,
            uint dstSubresource,
            uint dstX,
            uint dstY,
            uint dstZ,
            IntPtr pSrcResource,
            uint srcSubresource,
            ref D3D11_BOX pSrcBox);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int MapDelegate(
            IntPtr ctx,
            IntPtr pResource,
            uint subresource,
            uint mapType,
            uint mapFlags,
            out D3D11_MAPPED_SUBRESOURCE pMappedResource);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate void UnmapDelegate(IntPtr ctx, IntPtr pResource, uint subresource);

        [StructLayout(LayoutKind.Sequential)]
        private struct RECT
        {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct DXGI_ADAPTER_DESC1
        {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
            public string Description;
            public uint VendorId;
            public uint DeviceId;
            public uint SubSysId;
            public uint Revision;
            public UIntPtr DedicatedVideoMemory;
            public UIntPtr DedicatedSystemMemory;
            public UIntPtr SharedSystemMemory;
            public LUID AdapterLuid;
            public uint Flags;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct DXGI_OUTPUT_DESC
        {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string DeviceName;
            public RECT DesktopCoordinates;
            public int AttachedToDesktop;
            public int Rotation;
            public IntPtr Monitor;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct POINT
        {
            public int X;
            public int Y;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DXGI_OUTDUPL_POINTER_POSITION
        {
            public POINT Position;
            public int Visible;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DXGI_OUTDUPL_FRAME_INFO
        {
            public long LastPresentTime;
            public long LastMouseUpdateTime;
            public uint AccumulatedFrames;
            public int RectsCoalesced;
            public int ProtectedContentMaskedOut;
            public DXGI_OUTDUPL_POINTER_POSITION PointerPosition;
            public uint TotalMetadataBufferSize;
            public uint PointerShapeBufferSize;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DXGI_SAMPLE_DESC
        {
            public uint Count;
            public uint Quality;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct D3D11_TEXTURE2D_DESC
        {
            public uint Width;
            public uint Height;
            public uint MipLevels;
            public uint ArraySize;
            public uint Format;
            public DXGI_SAMPLE_DESC SampleDesc;
            public uint Usage;
            public uint BindFlags;
            public uint CPUAccessFlags;
            public uint MiscFlags;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct D3D11_BOX
        {
            public uint Left;
            public uint Top;
            public uint Front;
            public uint Right;
            public uint Bottom;
            public uint Back;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct D3D11_MAPPED_SUBRESOURCE
        {
            public IntPtr pData;
            public uint RowPitch;
            public uint DepthPitch;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BITMAPINFOHEADER
        {
            public uint biSize;
            public int biWidth;
            public int biHeight;
            public ushort biPlanes;
            public ushort biBitCount;
            public uint biCompression;
            public uint biSizeImage;
            public int biXPelsPerMeter;
            public int biYPelsPerMeter;
            public uint biClrUsed;
            public uint biClrImportant;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BITMAPINFO
        {
            public BITMAPINFOHEADER bmiHeader;
            public uint bmiColors;
        }

        public static CaptureRunSummary EvaluateDxgiUnsupportedPolicy(int hresult, bool requireDxgi)
        {
            if (hresult != DxgiErrorUnsupported)
            {
                return new CaptureRunSummary
                {
                    CaptureBackend = "dxgi",
                    ClientDecodedFpsValid = true,
                    ExitCode = 6,
                    Status = "capture-error"
                };
            }

            if (requireDxgi)
            {
                return new CaptureRunSummary
                {
                    CaptureBackend = "dxgi",
                    ClientDecodedFpsValid = false,
                    ExitCode = 4,
                    Status = "dxgi-unsupported-required"
                };
            }

            return new CaptureRunSummary
            {
                CaptureBackend = "gdi-beacon-only",
                ClientDecodedFpsValid = false,
                ClientDecodedFps = null,
                FrameInterarrivalJitterMs = null,
                StallRatio = null,
                ExitCode = 0,
                Status = "ok"
            };
        }

        public static bool IsCaptureLostHResult(int hresult)
        {
            return hresult == DxgiErrorAccessLost || hresult == DxgiErrorSessionDisconnected;
        }

        public static CaptureRunSummary RunCapture(
            byte[] sessionBeaconKey,
            ClientProcessIdentity pinnedClient,
            IntPtr clientHwnd,
            bool requireDxgi,
            int maxDurationMs,
            double stallThresholdMs)
        {
            var summary = new CaptureRunSummary
            {
                CaptureBackend = "dxgi",
                ClientDecodedFpsValid = true,
                DisplayGeometryValid = false,
                ExitCode = 0,
                Status = "ok"
            };

            IntPtr factory = IntPtr.Zero;
            IntPtr adapter = IntPtr.Zero;
            IntPtr output = IntPtr.Zero;
            IntPtr output1 = IntPtr.Zero;
            IntPtr d3dDevice = IntPtr.Zero;
            IntPtr d3dCtx = IntPtr.Zero;
            IntPtr dupl = IntPtr.Zero;
            IntPtr stagingTex = IntPtr.Zero;

            try
            {
                int probeHr = TryInitializeDxgiDuplication(
                    out factory,
                    out adapter,
                    out output,
                    out output1,
                    out d3dDevice,
                    out d3dCtx,
                    out dupl,
                    out stagingTex,
                    out DXGI_OUTPUT_DESC outputDesc);

                if (probeHr == DxgiErrorUnsupported)
                {
                    CaptureRunSummary policy = EvaluateDxgiUnsupportedPolicy(probeHr, requireDxgi);
                    if (requireDxgi)
                    {
                        return policy;
                    }

                    return RunGdiBeaconOnlyCapture(
                        sessionBeaconKey,
                        pinnedClient,
                        clientHwnd,
                        maxDurationMs);
                }

                if (IsCaptureLostHResult(probeHr))
                {
                    summary.ClientDecodedFpsValid = false;
                    summary.IntervalInvalidated = true;
                    summary.ExitCode = 6;
                    summary.Status = "capture-lost";
                    return summary;
                }

                if (probeHr != HResultOk || dupl == IntPtr.Zero || stagingTex == IntPtr.Zero)
                {
                    if (requireDxgi)
                    {
                        summary.ClientDecodedFpsValid = false;
                        summary.ExitCode = 4;
                        summary.Status = "dxgi-probe-failed";
                        return summary;
                    }

                    return RunGdiBeaconOnlyCapture(
                        sessionBeaconKey,
                        pinnedClient,
                        clientHwnd,
                        maxDurationMs);
                }

                double dpiX, dpiY;
                WindowAndInputGuard.GetDisplayDpi(clientHwnd, out dpiX, out dpiY);
                summary.DisplayGeometryValid = BeaconCodec.IsDisplayGeometryValid(
                    dpiX,
                    dpiY,
                    outputDesc.DesktopCoordinates.Left,
                    outputDesc.DesktopCoordinates.Top,
                    outputDesc.DesktopCoordinates.Left,
                    outputDesc.DesktopCoordinates.Top,
                    outputDesc.DesktopCoordinates.Right,
                    outputDesc.DesktopCoordinates.Bottom);

                if (!summary.DisplayGeometryValid)
                {
                    summary.ClientDecodedFpsValid = false;
                    summary.IntervalInvalidated = true;
                    summary.ExitCode = 5;
                    summary.Status = "invalid-display-geometry";
                    return summary;
                }

                const int cropStride = BeaconCodec.BeaconWidthPx * 4;
                byte[] cropBgra = new byte[cropStride * BeaconCodec.BeaconHeightPx];
                var seqState = new BeaconSequenceState();
                var timestamps = new List<long>();
                long startTicks = Stopwatch.GetTimestamp();
                long deadlineTicks = startTicks + (long)((maxDurationMs / 1000.0) * Stopwatch.Frequency);

                var acquireNextFrame = GetVtableDelegate<AcquireNextFrameDelegate>(dupl, 8);
                var releaseFrame = GetVtableDelegate<ReleaseFrameDelegate>(dupl, 14);
                var copyRegion = GetVtableDelegate<CopySubresourceRegionDelegate>(d3dCtx, 46);
                var map = GetVtableDelegate<MapDelegate>(d3dCtx, 14);
                var unmap = GetVtableDelegate<UnmapDelegate>(d3dCtx, 15);

                while (Stopwatch.GetTimestamp() < deadlineTicks)
                {
                    if (!WindowAndInputGuard.IsInteractiveDesktopUnlocked())
                    {
                        summary.IntervalInvalidated = true;
                        summary.ClientDecodedFpsValid = false;
                        summary.ExitCode = 3;
                        summary.Status = "desktop-locked";
                        return summary;
                    }

                    ClientProcessIdentity liveIdentity;
                    bool isAlive;
                    if (!WindowAndInputGuard.TryGetProcessIdentity(pinnedClient.Pid, out liveIdentity, out isAlive)
                        || !WindowAndInputGuard.VerifyProcessIdentityMatch(liveIdentity, isAlive, pinnedClient))
                    {
                        summary.IntervalInvalidated = true;
                        summary.ClientDecodedFpsValid = false;
                        summary.ExitCode = 3;
                        summary.Status = "client-identity-changed";
                        return summary;
                    }

                    DXGI_OUTDUPL_FRAME_INFO frameInfo;
                    IntPtr desktopResource = IntPtr.Zero;
                    int hr = acquireNextFrame(dupl, 100, out frameInfo, out desktopResource);
                    if (hr == DxgiErrorWaitTimeout)
                    {
                        continue;
                    }
                    if (IsCaptureLostHResult(hr))
                    {
                        summary.IntervalInvalidated = true;
                        summary.ClientDecodedFpsValid = false;
                        summary.ExitCode = 6;
                        summary.Status = "capture-lost";
                        return summary;
                    }
                    if (hr < 0)
                    {
                        summary.IntervalInvalidated = true;
                        summary.ClientDecodedFpsValid = false;
                        summary.ExitCode = 6;
                        summary.Status = "acquire-failed";
                        return summary;
                    }

                    try
                    {
                        long frameTicks = Stopwatch.GetTimestamp();
                        if (frameInfo.LastPresentTime != 0 && desktopResource != IntPtr.Zero)
                        {
                            summary.TotalFramesObserved++;
                            timestamps.Add(frameTicks);

                            Guid texGuid = IidID3d11Texture2D;
                            IntPtr desktopTex = IntPtr.Zero;
                            int qiHr = Marshal.QueryInterface(desktopResource, ref texGuid, out desktopTex);
                            if (qiHr == HResultOk && desktopTex != IntPtr.Zero)
                            {
                                try
                                {
                                    var box = new D3D11_BOX
                                    {
                                        Left = 0,
                                        Top = 0,
                                        Front = 0,
                                        Right = (uint)BeaconCodec.BeaconWidthPx,
                                        Bottom = (uint)BeaconCodec.BeaconHeightPx,
                                        Back = 1
                                    };
                                    copyRegion(d3dCtx, stagingTex, 0, 0, 0, 0, desktopTex, 0, ref box);

                                    D3D11_MAPPED_SUBRESOURCE mapped;
                                    int mapHr = map(d3dCtx, stagingTex, 0, D3d11MapRead, 0, out mapped);
                                    if (mapHr == HResultOk && mapped.pData != IntPtr.Zero)
                                    {
                                        try
                                        {
                                            for (int y = 0; y < BeaconCodec.BeaconHeightPx; y++)
                                            {
                                                IntPtr srcRow = IntPtr.Add(mapped.pData, y * (int)mapped.RowPitch);
                                                Marshal.Copy(srcRow, cropBgra, y * cropStride, cropStride);
                                            }
                                        }
                                        finally
                                        {
                                            unmap(d3dCtx, stagingTex, 0);
                                        }

                                        BeaconFrame decoded;
                                        string rejectReason;
                                        if (BeaconCodec.TryDecodeBgra32(
                                            cropBgra,
                                            BeaconCodec.BeaconWidthPx,
                                            BeaconCodec.BeaconHeightPx,
                                            cropStride,
                                            sessionBeaconKey,
                                            out decoded,
                                            out rejectReason)
                                            && seqState.TryAccept(decoded.StepSeq, decoded.Phase))
                                        {
                                            summary.ValidBeaconsDecoded++;
                                            summary.BeaconEvents.Add(new DecodedBeaconEvent
                                            {
                                                StepSeq = decoded.StepSeq,
                                                Phase = decoded.Phase,
                                                CaptureTimestampTicks = frameTicks,
                                                CaptureElapsedMs = (1000.0 * (frameTicks - startTicks)) / Stopwatch.Frequency
                                            });
                                        }
                                    }
                                }
                                finally
                                {
                                    Marshal.Release(desktopTex);
                                }
                            }
                        }
                    }
                    finally
                    {
                        if (desktopResource != IntPtr.Zero)
                        {
                            Marshal.Release(desktopResource);
                        }
                        releaseFrame(dupl);
                    }
                }

                DistributionSummary fpsSummary;
                double jitterMs;
                double stallRatio;
                CaptureMetricsCalculator.ComputeFpsAndStallMetrics(
                    timestamps,
                    Stopwatch.Frequency,
                    stallThresholdMs,
                    out fpsSummary,
                    out jitterMs,
                    out stallRatio);

                if (fpsSummary == null)
                {
                    summary.ClientDecodedFpsValid = false;
                    summary.ClientDecodedFps = null;
                    summary.FrameInterarrivalJitterMs = null;
                    summary.StallRatio = null;
                }
                else
                {
                    summary.ClientDecodedFpsValid = true;
                    summary.ClientDecodedFps = fpsSummary;
                    summary.FrameInterarrivalJitterMs = jitterMs;
                    summary.StallRatio = stallRatio;
                }

                return summary;
            }
            finally
            {
                SafeReleaseCom(ref stagingTex);
                SafeReleaseCom(ref dupl);
                SafeReleaseCom(ref d3dCtx);
                SafeReleaseCom(ref d3dDevice);
                SafeReleaseCom(ref output1);
                SafeReleaseCom(ref output);
                SafeReleaseCom(ref adapter);
                SafeReleaseCom(ref factory);
            }
        }

        private static CaptureRunSummary RunGdiBeaconOnlyCapture(
            byte[] sessionBeaconKey,
            ClientProcessIdentity pinnedClient,
            IntPtr clientHwnd,
            int maxDurationMs)
        {
            var summary = new CaptureRunSummary
            {
                CaptureBackend = "gdi-beacon-only",
                ClientDecodedFpsValid = false,
                ClientDecodedFps = null,
                FrameInterarrivalJitterMs = null,
                StallRatio = null,
                ExitCode = 0,
                Status = "ok"
            };

            double dpiX, dpiY;
            WindowAndInputGuard.GetDisplayDpi(clientHwnd, out dpiX, out dpiY);
            int screenWidth = Math.Max(BeaconCodec.BeaconWidthPx, GetSystemMetrics(0 /* SM_CXSCREEN */));
            int screenHeight = Math.Max(BeaconCodec.BeaconHeightPx, GetSystemMetrics(1 /* SM_CYSCREEN */));
            summary.DisplayGeometryValid = BeaconCodec.IsDisplayGeometryValid(
                dpiX,
                dpiY,
                0,
                0,
                0,
                0,
                screenWidth,
                screenHeight);

            if (!summary.DisplayGeometryValid)
            {
                summary.IntervalInvalidated = true;
                summary.ExitCode = 5;
                summary.Status = "invalid-display-geometry";
                return summary;
            }

            const int width = BeaconCodec.BeaconWidthPx;
            const int height = BeaconCodec.BeaconHeightPx;
            const int stride = width * 4;
            byte[] cropBgra = new byte[stride * height];
            var seqState = new BeaconSequenceState();

            IntPtr screenDc = GetDC(IntPtr.Zero);
            if (screenDc == IntPtr.Zero)
            {
                summary.IntervalInvalidated = true;
                summary.ExitCode = 6;
                summary.Status = "gdi-dc-failed";
                return summary;
            }

            IntPtr memDc = IntPtr.Zero;
            IntPtr dib = IntPtr.Zero;
            IntPtr oldObj = IntPtr.Zero;
            IntPtr ppvBits = IntPtr.Zero;

            try
            {
                memDc = CreateCompatibleDC(screenDc);
                if (memDc == IntPtr.Zero)
                {
                    summary.IntervalInvalidated = true;
                    summary.ExitCode = 6;
                    summary.Status = "gdi-memdc-failed";
                    return summary;
                }

                var bmi = new BITMAPINFO
                {
                    bmiHeader = new BITMAPINFOHEADER
                    {
                        biSize = (uint)Marshal.SizeOf(typeof(BITMAPINFOHEADER)),
                        biWidth = width,
                        biHeight = -height,
                        biPlanes = 1,
                        biBitCount = 32,
                        biCompression = 0
                    }
                };

                dib = CreateDIBSection(memDc, ref bmi, 0, out ppvBits, IntPtr.Zero, 0);
                if (dib == IntPtr.Zero || ppvBits == IntPtr.Zero)
                {
                    summary.IntervalInvalidated = true;
                    summary.ExitCode = 6;
                    summary.Status = "gdi-dib-failed";
                    return summary;
                }

                oldObj = SelectObject(memDc, dib);
                long startTicks = Stopwatch.GetTimestamp();
                long deadlineTicks = startTicks + (long)((maxDurationMs / 1000.0) * Stopwatch.Frequency);

                while (Stopwatch.GetTimestamp() < deadlineTicks)
                {
                    if (!WindowAndInputGuard.IsInteractiveDesktopUnlocked())
                    {
                        summary.IntervalInvalidated = true;
                        summary.ExitCode = 3;
                        summary.Status = "desktop-locked";
                        return summary;
                    }

                    ClientProcessIdentity liveIdentity;
                    bool isAlive;
                    if (!WindowAndInputGuard.TryGetProcessIdentity(pinnedClient.Pid, out liveIdentity, out isAlive)
                        || !WindowAndInputGuard.VerifyProcessIdentityMatch(liveIdentity, isAlive, pinnedClient))
                    {
                        summary.IntervalInvalidated = true;
                        summary.ExitCode = 3;
                        summary.Status = "client-identity-changed";
                        return summary;
                    }

                    if (!BitBlt(memDc, 0, 0, width, height, screenDc, 0, 0, SrcCopy))
                    {
                        summary.IntervalInvalidated = true;
                        summary.ExitCode = 6;
                        summary.Status = "gdi-bitblt-failed";
                        return summary;
                    }

                    long frameTicks = Stopwatch.GetTimestamp();
                    summary.TotalFramesObserved++;
                    Marshal.Copy(ppvBits, cropBgra, 0, cropBgra.Length);

                    BeaconFrame decoded;
                    string rejectReason;
                    if (BeaconCodec.TryDecodeBgra32(
                        cropBgra,
                        width,
                        height,
                        stride,
                        sessionBeaconKey,
                        out decoded,
                        out rejectReason)
                        && seqState.TryAccept(decoded.StepSeq, decoded.Phase))
                    {
                        summary.ValidBeaconsDecoded++;
                        summary.BeaconEvents.Add(new DecodedBeaconEvent
                        {
                            StepSeq = decoded.StepSeq,
                            Phase = decoded.Phase,
                            CaptureTimestampTicks = frameTicks,
                            CaptureElapsedMs = (1000.0 * (frameTicks - startTicks)) / Stopwatch.Frequency
                        });
                    }

                    Thread.Sleep(16);
                }

                return summary;
            }
            finally
            {
                if (memDc != IntPtr.Zero && oldObj != IntPtr.Zero) SelectObject(memDc, oldObj);
                if (dib != IntPtr.Zero) DeleteObject(dib);
                if (memDc != IntPtr.Zero) DeleteDC(memDc);
                ReleaseDC(IntPtr.Zero, screenDc);
            }
        }

        private static int TryInitializeDxgiDuplication(
            out IntPtr factory,
            out IntPtr adapter,
            out IntPtr output,
            out IntPtr output1,
            out IntPtr d3dDevice,
            out IntPtr d3dCtx,
            out IntPtr dupl,
            out IntPtr stagingTex,
            out DXGI_OUTPUT_DESC selectedOutputDesc)
        {
            factory = IntPtr.Zero;
            adapter = IntPtr.Zero;
            output = IntPtr.Zero;
            output1 = IntPtr.Zero;
            d3dDevice = IntPtr.Zero;
            d3dCtx = IntPtr.Zero;
            dupl = IntPtr.Zero;
            stagingTex = IntPtr.Zero;
            selectedOutputDesc = default(DXGI_OUTPUT_DESC);

            Guid factoryGuid = IidIDxgiFactory1;
            int hr = CreateDXGIFactory1(ref factoryGuid, out factory);
            if (hr < 0 || factory == IntPtr.Zero)
            {
                return hr < 0 ? hr : DxgiErrorUnsupported;
            }

            var enumAdapters1 = GetVtableDelegate<EnumAdapters1Delegate>(factory, 12);
            bool sawUnsupported = false;
            var probeSw = Stopwatch.StartNew();

            for (uint adapterIdx = 0; probeSw.ElapsedMilliseconds < 30000; adapterIdx++)
            {
                IntPtr curAdapter;
                int aHr = enumAdapters1(factory, adapterIdx, out curAdapter);
                if (aHr == DxgiErrorNotFound)
                {
                    break;
                }
                if (aHr < 0 || curAdapter == IntPtr.Zero)
                {
                    continue;
                }

                var enumOutputs = GetVtableDelegate<EnumOutputsDelegate>(curAdapter, 7);
                for (uint outIdx = 0; probeSw.ElapsedMilliseconds < 30000; outIdx++)
                {
                    IntPtr curOutput;
                    int oHr = enumOutputs(curAdapter, outIdx, out curOutput);
                    if (oHr == DxgiErrorNotFound)
                    {
                        break;
                    }
                    if (oHr < 0 || curOutput == IntPtr.Zero)
                    {
                        continue;
                    }

                    var getOutputDesc = GetVtableDelegate<OutputGetDescDelegate>(curOutput, 7);
                    DXGI_OUTPUT_DESC desc;
                    if (getOutputDesc(curOutput, out desc) < 0 || desc.AttachedToDesktop == 0)
                    {
                        Marshal.Release(curOutput);
                        continue;
                    }

                    IntPtr curDev = IntPtr.Zero;
                    IntPtr curCtx = IntPtr.Zero;
                    int featureLevel;
                    int devHr = D3D11CreateDevice(
                        curAdapter,
                        D3dDriverTypeUnknown,
                        IntPtr.Zero,
                        0,
                        IntPtr.Zero,
                        0,
                        D3d11SdkVersion,
                        out curDev,
                        out featureLevel,
                        out curCtx);

                    if (devHr < 0 || curDev == IntPtr.Zero || curCtx == IntPtr.Zero)
                    {
                        SafeReleaseCom(ref curCtx);
                        SafeReleaseCom(ref curDev);
                        Marshal.Release(curOutput);
                        continue;
                    }

                    Guid out1Guid = IidIDxgiOutput1;
                    IntPtr curOut1;
                    int qiHr = Marshal.QueryInterface(curOutput, ref out1Guid, out curOut1);
                    if (qiHr < 0 || curOut1 == IntPtr.Zero)
                    {
                        SafeReleaseCom(ref curCtx);
                        SafeReleaseCom(ref curDev);
                        Marshal.Release(curOutput);
                        continue;
                    }

                    var duplicateOutput = GetVtableDelegate<DuplicateOutputDelegate>(curOut1, 22);
                    IntPtr curDupl;
                    int dupHr = duplicateOutput(curOut1, curDev, out curDupl);
                    if (dupHr == HResultOk && curDupl != IntPtr.Zero)
                    {
                        var createTex2D = GetVtableDelegate<CreateTexture2DDelegate>(curDev, 5);
                        var texDesc = new D3D11_TEXTURE2D_DESC
                        {
                            Width = (uint)BeaconCodec.BeaconWidthPx,
                            Height = (uint)BeaconCodec.BeaconHeightPx,
                            MipLevels = 1,
                            ArraySize = 1,
                            Format = DxgiFormatB8G8R8A8Unorm,
                            SampleDesc = new DXGI_SAMPLE_DESC { Count = 1, Quality = 0 },
                            Usage = D3d11UsageStaging,
                            BindFlags = 0,
                            CPUAccessFlags = D3d11CpuAccessRead,
                            MiscFlags = 0
                        };

                        IntPtr curStaging;
                        int texHr = createTex2D(curDev, ref texDesc, IntPtr.Zero, out curStaging);
                        if (texHr == HResultOk && curStaging != IntPtr.Zero)
                        {
                            adapter = curAdapter;
                            output = curOutput;
                            output1 = curOut1;
                            d3dDevice = curDev;
                            d3dCtx = curCtx;
                            dupl = curDupl;
                            stagingTex = curStaging;
                            selectedOutputDesc = desc;
                            return HResultOk;
                        }

                        SafeReleaseCom(ref curStaging);
                        SafeReleaseCom(ref curDupl);
                        SafeReleaseCom(ref curOut1);
                        SafeReleaseCom(ref curCtx);
                        SafeReleaseCom(ref curDev);
                        Marshal.Release(curOutput);
                        Marshal.Release(curAdapter);
                        return texHr < 0 ? texHr : DxgiErrorUnsupported;
                    }

                    if (dupHr == DxgiErrorUnsupported)
                    {
                        sawUnsupported = true;
                    }
                    else if (IsCaptureLostHResult(dupHr))
                    {
                        SafeReleaseCom(ref curOut1);
                        SafeReleaseCom(ref curCtx);
                        SafeReleaseCom(ref curDev);
                        Marshal.Release(curOutput);
                        Marshal.Release(curAdapter);
                        return dupHr;
                    }

                    SafeReleaseCom(ref curOut1);
                    SafeReleaseCom(ref curCtx);
                    SafeReleaseCom(ref curDev);
                    Marshal.Release(curOutput);
                }

                Marshal.Release(curAdapter);
            }

            return sawUnsupported ? DxgiErrorUnsupported : DxgiErrorUnsupported;
        }

        private static TDelegate GetVtableDelegate<TDelegate>(IntPtr comObject, int slotIndex) where TDelegate : class
        {
            IntPtr vtable = Marshal.ReadIntPtr(comObject);
            IntPtr fnPtr = Marshal.ReadIntPtr(vtable, slotIndex * IntPtr.Size);
            return Marshal.GetDelegateForFunctionPointer(fnPtr, typeof(TDelegate)) as TDelegate;
        }

        private static void SafeReleaseCom(ref IntPtr ptr)
        {
            if (ptr != IntPtr.Zero)
            {
                Marshal.Release(ptr);
                ptr = IntPtr.Zero;
            }
        }
    }
}
