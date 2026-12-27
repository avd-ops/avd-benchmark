// Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using AvdBenchmark.Beacon;
using Microsoft.Win32.SafeHandles;

namespace AvdBenchmark.FixtureApp
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            string scratchDir = null;
            string beaconKeyPath = null;
            int sessionId = Process.GetCurrentProcess().SessionId;
            bool pinTopLeft = false;
            bool selfTest = false;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (string.Equals(arg, "--self-test", StringComparison.Ordinal))
                {
                    selfTest = true;
                }
                else if (string.Equals(arg, "--pin-top-left", StringComparison.Ordinal))
                {
                    pinTopLeft = true;
                }
                else if (string.Equals(arg, "--scratch-dir", StringComparison.Ordinal) && i + 1 < args.Length)
                {
                    scratchDir = args[++i];
                }
                else if (string.Equals(arg, "--beacon-key-path", StringComparison.Ordinal) && i + 1 < args.Length)
                {
                    beaconKeyPath = args[++i];
                }
                else if (string.Equals(arg, "--session-id", StringComparison.Ordinal) && i + 1 < args.Length)
                {
                    if (!int.TryParse(args[++i], NumberStyles.Integer, CultureInfo.InvariantCulture, out sessionId) || sessionId < 0)
                    {
                        return 2;
                    }
                }
                else if (!arg.StartsWith("--", StringComparison.Ordinal) && scratchDir == null)
                {
                    scratchDir = arg;
                }
            }

            if (selfTest)
            {
                return RunSelfTest();
            }

            if (string.IsNullOrWhiteSpace(scratchDir))
            {
                scratchDir = Path.GetTempPath();
            }

            byte[] beaconKey = null;
            if (!string.IsNullOrWhiteSpace(beaconKeyPath))
            {
                beaconKey = BeaconCodec.ReadAndShredBeaconKeyFile(beaconKeyPath);
                pinTopLeft = true;
            }

            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new FixtureForm(scratchDir, beaconKey, sessionId, pinTopLeft));
                return 0;
            }
            finally
            {
                if (beaconKey != null)
                {
                    Array.Clear(beaconKey, 0, beaconKey.Length);
                }
            }
        }

        private static int RunSelfTest()
        {
            string tempRoot = Path.Combine(Path.GetTempPath(), "avdbm-fixture-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempRoot);
            byte[] key = new byte[32];
            for (int i = 0; i < key.Length; i++) key[i] = (byte)(i + 1);

            try
            {
                // 1. Key shred + owner/reparse check
                string keyPath = Path.Combine(tempRoot, "beacon.key");
                File.WriteAllBytes(keyPath, key);
                byte[] loadedKey = BeaconCodec.ReadAndShredBeaconKeyFile(keyPath);
                if (File.Exists(keyPath) || !BeaconCodec.FixedTimeEquals(key, 0, loadedKey, 0, 32))
                {
                    Console.Error.WriteLine("Self-test failed: key shred.");
                    return 1;
                }

                // 2. Layout & UIA control geometry check
                using (var form = new FixtureForm(tempRoot, loadedKey, 0, pinTopLeft: true, enablePipeServer: false, forceGdiFallback: true))
                {
                    form.CreateControl();
                    form.PerformLayout();
                    if (form.FormBorderStyle != FormBorderStyle.None || form.Location != new Point(0, 0))
                    {
                        Console.Error.WriteLine("Self-test failed: border/location: " + form.FormBorderStyle + " " + form.Location);
                        return 1;
                    }
                    if (form.BeaconOverlay.Location != new Point(0, 0) || form.BeaconOverlay.Size != new Size(256, 128))
                    {
                        Console.Error.WriteLine("Self-test failed: overlay bounds: " + form.BeaconOverlay.Bounds);
                        return 1;
                    }
                    int tabsTopInForm = form.ContentPanel.Top + form.TabsControl.Top;
                    if (form.ContentPanel.Top < 128 || tabsTopInForm < 128)
                    {
                        Console.Error.WriteLine("Self-test failed: contentPanel.Top=" + form.ContentPanel.Top + " tabsTopInForm=" + tabsTopInForm);
                        return 1;
                    }

                    byte[] frameBytes = BeaconCodec.EncodeFrameBytes(loadedKey, 3, BeaconPhase.Ready);
                    form.BeaconOverlay.UpdateBeaconFrame(frameBytes);

                    // 3. Render frame digest into tempRoot (never out/rpa-bundle)
                    form.ViewportCanvas.RenderNextFrame();
                    form.SaveFixturesToScratch();

                    string digestPath = Path.Combine(tempRoot, "gpu-frame-digest.json");
                    if (!File.Exists(digestPath))
                    {
                        Console.Error.WriteLine("Self-test failed: missing digest.");
                        return 1;
                    }
                    string digestJson = File.ReadAllText(digestPath, Encoding.UTF8);
                    if (digestJson.IndexOf("\"avdbm-gpu-frame-digest/v1\"", StringComparison.Ordinal) < 0
                        || digestJson.IndexOf("\"gdi-fallback\"", StringComparison.Ordinal) < 0)
                    {
                        Console.Error.WriteLine("Self-test failed: digest content.");
                        return 1;
                    }
                }

                // 4. Pipe security descriptor + local round-trip test
                using (var overlay = new BeaconOverlayControl())
                using (var server = new BeaconPipeServer(99999, loadedKey, overlay))
                {
                    server.Start();
                    using (var client = new NamedPipeClientStream(".", server.PipeName, PipeDirection.Out))
                    {
                        client.Connect(2000);
                        byte[] msg = Encoding.ASCII.GetBytes("READY 7\n");
                        client.Write(msg, 0, msg.Length);
                        client.Flush();
                    }
                    var swPipe = Stopwatch.StartNew();
                    while (swPipe.ElapsedMilliseconds < 500
                        && (overlay.LastAcceptedStepSeq != 7 || overlay.LastAcceptedPhase != BeaconPhase.Ready))
                    {
                        Thread.Sleep(10);
                    }
                    if (overlay.LastAcceptedStepSeq != 7 || overlay.LastAcceptedPhase != BeaconPhase.Ready)
                    {
                        Console.Error.WriteLine("Self-test failed: pipe seq=" + overlay.LastAcceptedStepSeq + " phase=" + overlay.LastAcceptedPhase);
                        return 1;
                    }
                }

                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Self-test exception: " + ex);
                return 1;
            }
            finally
            {
                Array.Clear(key, 0, key.Length);
                try { Directory.Delete(tempRoot, true); } catch { }
            }
        }
    }

    internal sealed class FixtureForm : Form
    {
        private readonly string _scratchDir;
        private readonly byte[] _beaconKey;
        private readonly TextBox _editor;
        private readonly TextBox _filterBox;
        private readonly ListBox _list;
        private readonly TabControl _tabs;
        private readonly Panel _contentPanel;
        private readonly Button _saveButton;
        private readonly Label _statusLabel;
        private readonly BeaconOverlayControl _beaconOverlay;
        private readonly FixtureViewportCanvas _viewportCanvas;
        private readonly BeaconPipeServer _pipeServer;

        internal BeaconOverlayControl BeaconOverlay => _beaconOverlay;
        internal Panel ContentPanel => _contentPanel;
        internal TabControl TabsControl => _tabs;
        internal FixtureViewportCanvas ViewportCanvas => _viewportCanvas;

        public FixtureForm(
            string scratchDir,
            byte[] beaconKey,
            int sessionId,
            bool pinTopLeft,
            bool enablePipeServer = true,
            bool forceGdiFallback = false)
        {
            _scratchDir = scratchDir;
            if (beaconKey != null && beaconKey.Length > 0)
            {
                _beaconKey = new byte[beaconKey.Length];
                Buffer.BlockCopy(beaconKey, 0, _beaconKey, 0, beaconKey.Length);
            }

            Name = "AvdBenchmarkFixtureMain";
            Text = "AVD Benchmark Fixture";
            MinimumSize = new Size(720, 480);
            Size = new Size(800, 520);

            if (pinTopLeft)
            {
                FormBorderStyle = FormBorderStyle.None;
                StartPosition = FormStartPosition.Manual;
                Location = new Point(0, 0);
            }
            else
            {
                StartPosition = FormStartPosition.CenterScreen;
            }

            var headerPanel = new Panel
            {
                Name = "BeaconHeaderPanel",
                Dock = DockStyle.Top,
                Height = BeaconCodec.BeaconHeightPx,
                BackColor = Color.FromArgb(24, 24, 24),
                Margin = Padding.Empty,
                Padding = Padding.Empty
            };

            _beaconOverlay = new BeaconOverlayControl
            {
                Name = "BeaconOverlayControl",
                Location = new Point(0, 0),
                Size = new Size(BeaconCodec.BeaconWidthPx, BeaconCodec.BeaconHeightPx),
                Dock = DockStyle.None,
                TabStop = false
            };
            headerPanel.Controls.Add(_beaconOverlay);
            _beaconOverlay.BringToFront();

            var bottomPanel = new FlowLayoutPanel
            {
                Name = "BottomControlPanel",
                Dock = DockStyle.Bottom,
                Height = 38
            };
            _saveButton = new Button { Name = "SaveFixtureButton", Text = "Save", Width = 90 };
            _saveButton.Click += OnSaveClick;
            _statusLabel = new Label { Name = "StatusLabel", Text = "Ready", AutoSize = true, Padding = new Padding(8, 6, 0, 0) };
            bottomPanel.Controls.Add(_saveButton);
            bottomPanel.Controls.Add(_statusLabel);

            _contentPanel = new Panel
            {
                Name = "FixtureContentPanel",
                Dock = DockStyle.Fill
            };

            _tabs = new TabControl { Name = "FixtureTabs", Dock = DockStyle.Fill };
            var tabEdit = new TabPage("Editor") { Name = "TabEditor" };
            var tabList = new TabPage("Catalog") { Name = "TabCatalog" };

            _editor = new TextBox
            {
                Name = "FixtureEditor",
                Multiline = true,
                ScrollBars = ScrollBars.Vertical,
                Dock = DockStyle.Fill
            };
            tabEdit.Controls.Add(_editor);

            _filterBox = new TextBox { Name = "FilterBox", Dock = DockStyle.Top };
            _filterBox.TextChanged += OnFilterChanged;
            _list = new ListBox { Name = "FixtureList", Dock = DockStyle.Fill };
            PopulateList(string.Empty);
            tabList.Controls.Add(_list);
            tabList.Controls.Add(_filterBox);

            _tabs.TabPages.Add(tabEdit);
            _tabs.TabPages.Add(tabList);

            var viewportPanel = new Panel
            {
                Name = "ViewportPanel",
                Dock = DockStyle.Right,
                Width = 300,
                Padding = new Padding(4)
            };
            _viewportCanvas = new FixtureViewportCanvas(forceGdiFallback)
            {
                Name = "FixtureViewportCanvas",
                Dock = DockStyle.Fill
            };
            viewportPanel.Controls.Add(_viewportCanvas);

            // Dock layout evaluates in reverse Controls order: Fill first, then Right/Top/Bottom.
            _contentPanel.Controls.Add(_tabs);
            _contentPanel.Controls.Add(viewportPanel);

            Controls.Add(_contentPanel);
            Controls.Add(bottomPanel);
            Controls.Add(headerPanel);

            if (enablePipeServer && _beaconKey != null && _beaconKey.Length >= BeaconCodec.MinKeyByteLength)
            {
                _pipeServer = new BeaconPipeServer(sessionId, _beaconKey, _beaconOverlay);
                _pipeServer.Start();
            }
        }

        private void PopulateList(string filter)
        {
            _list.BeginUpdate();
            _list.Items.Clear();
            for (int i = 1; i <= 200; i++)
            {
                string item = "item-" + i.ToString("D3", CultureInfo.InvariantCulture);
                if (string.IsNullOrEmpty(filter) || item.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    _list.Items.Add(item);
                }
            }
            _list.EndUpdate();
        }

        private void OnFilterChanged(object sender, EventArgs e)
        {
            PopulateList(_filterBox.Text);
        }

        private void OnSaveClick(object sender, EventArgs e)
        {
            SaveFixturesToScratch();
        }

        internal void SaveFixturesToScratch()
        {
            Directory.CreateDirectory(_scratchDir);
            BeaconCodec.AssertDirectoryNotReparsePoint(_scratchDir);

            string docPath = Path.Combine(_scratchDir, "fixture-doc.txt");
            BeaconCodec.AssertTargetFileNotReparsePointIfExists(docPath);
            File.WriteAllText(docPath, _editor.Text ?? string.Empty, new UTF8Encoding(false));

            _viewportCanvas.RenderNextFrame();
            string digestPath = Path.Combine(_scratchDir, "gpu-frame-digest.json");
            BeaconCodec.AssertTargetFileNotReparsePointIfExists(digestPath);
            string digestJson = string.Format(
                CultureInfo.InvariantCulture,
                "{{\"schema\":\"avdbm-gpu-frame-digest/v1\",\"viewportRenderer\":\"{0}\",\"frameCount\":{1},\"frameSequenceSha256\":\"{2}\"}}\n",
                _viewportCanvas.ViewportRenderer,
                _viewportCanvas.FrameCount,
                _viewportCanvas.GetFrameSequenceSha256());
            File.WriteAllText(digestPath, digestJson, new UTF8Encoding(false));

            _statusLabel.Text = "Saved";
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_pipeServer != null) _pipeServer.Dispose();
                if (_beaconKey != null) Array.Clear(_beaconKey, 0, _beaconKey.Length);
            }
            base.Dispose(disposing);
        }
    }

    internal sealed class BeaconOverlayControl : Control
    {
        private readonly object _bitmapLock = new object();
        private Bitmap _activeBitmap;
        private int _lastStepSeq = -1;
        private BeaconPhase _lastPhase = BeaconPhase.Start;

        internal int LastAcceptedStepSeq
        {
            get { lock (_bitmapLock) return _lastStepSeq; }
        }

        internal BeaconPhase LastAcceptedPhase
        {
            get { lock (_bitmapLock) return _lastPhase; }
        }

        public BeaconOverlayControl()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint
                | ControlStyles.UserPaint
                | ControlStyles.Opaque
                | ControlStyles.OptimizedDoubleBuffer,
                true);
            UpdateStyles();
        }

        public void UpdateBeaconFrame(byte[] frameBytes, int stepSeq = -1, BeaconPhase phase = BeaconPhase.Start)
        {
            int stride = BeaconCodec.BeaconWidthPx * 4;
            byte[] bgra = new byte[stride * BeaconCodec.BeaconHeightPx];
            BeaconCodec.RenderToBgra32(frameBytes, bgra, stride);

            var next = new Bitmap(BeaconCodec.BeaconWidthPx, BeaconCodec.BeaconHeightPx, PixelFormat.Format32bppArgb);
            BitmapData bmpData = next.LockBits(
                new Rectangle(0, 0, BeaconCodec.BeaconWidthPx, BeaconCodec.BeaconHeightPx),
                ImageLockMode.WriteOnly,
                PixelFormat.Format32bppArgb);
            try
            {
                for (int y = 0; y < BeaconCodec.BeaconHeightPx; y++)
                {
                    IntPtr dstRow = IntPtr.Add(bmpData.Scan0, y * bmpData.Stride);
                    Marshal.Copy(bgra, y * stride, dstRow, stride);
                }
            }
            finally
            {
                next.UnlockBits(bmpData);
            }

            Bitmap old;
            lock (_bitmapLock)
            {
                old = _activeBitmap;
                _activeBitmap = next;
                if (stepSeq >= 0)
                {
                    _lastStepSeq = stepSeq;
                    _lastPhase = phase;
                }
            }
            if (old != null) old.Dispose();

            if (IsHandleCreated && !IsDisposed)
            {
                try
                {
                    BeginInvoke((Action)(() =>
                    {
                        if (!IsDisposed)
                        {
                            Invalidate(new Rectangle(0, 0, BeaconCodec.BeaconWidthPx, BeaconCodec.BeaconHeightPx));
                        }
                    }));
                }
                catch (InvalidOperationException)
                {
                }
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Bitmap snapshot = null;
            lock (_bitmapLock)
            {
                snapshot = _activeBitmap;
                if (snapshot != null)
                {
                    e.Graphics.DrawImageUnscaled(snapshot, 0, 0);
                    return;
                }
            }

            using (var brush = new SolidBrush(Color.FromArgb(BeaconCodec.StudioLowLuma, BeaconCodec.StudioLowLuma, BeaconCodec.StudioLowLuma)))
            {
                e.Graphics.FillRectangle(brush, 0, 0, Width, Height);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                lock (_bitmapLock)
                {
                    if (_activeBitmap != null)
                    {
                        _activeBitmap.Dispose();
                        _activeBitmap = null;
                    }
                }
            }
            base.Dispose(disposing);
        }
    }

    internal sealed class BeaconPipeServer : IDisposable
    {
        private const uint PipeAccessInbound = 0x00000001;
        private const uint PipeTypeMessage = 0x00000004;
        private const uint PipeReadmodeMessage = 0x00000002;
        private const uint PipeWait = 0x00000000;
        private const uint PipeRejectRemoteClients = 0x00000008;
        private const int ErrorPipeConnected = 535;
        private const int ErrorNoData = 232;
        private const uint ThreadTerminate = 0x0001;

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public bool bInheritHandle;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateNamedPipeW(
            string lpName,
            uint dwOpenMode,
            uint dwPipeMode,
            uint nMaxInstances,
            uint nOutBufferSize,
            uint nInBufferSize,
            uint nDefaultTimeOut,
            ref SECURITY_ATTRIBUTES lpSecurityAttributes);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ConnectNamedPipe(SafePipeHandle hNamedPipe, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DisconnectNamedPipe(SafePipeHandle hNamedPipe);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadFile(
            SafePipeHandle hFile,
            byte[] lpBuffer,
            int nNumberOfBytesToRead,
            out int lpNumberOfBytesRead,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentThreadId();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenThread(uint dwDesiredAccess, bool bInheritHandle, uint dwThreadId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CancelSynchronousIo(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private readonly string _pipeName;
        private readonly byte[] _sessionKey;
        private readonly BeaconOverlayControl _overlay;
        private readonly BeaconSequenceState _seqState = new BeaconSequenceState();
        private volatile bool _stopping;
        private SafePipeHandle _pipeHandle;
        private Thread _workerThread;
        private volatile uint _workerWin32ThreadId;

        internal string PipeName => _pipeName;

        public BeaconPipeServer(int sessionId, byte[] sessionKey, BeaconOverlayControl overlay)
        {
            _pipeName = string.Format(
                CultureInfo.InvariantCulture,
                "avdbm-beacon-{0}-{1}",
                sessionId,
                Process.GetCurrentProcess().Id);
            _sessionKey = new byte[sessionKey.Length];
            Buffer.BlockCopy(sessionKey, 0, _sessionKey, 0, sessionKey.Length);
            _overlay = overlay;
        }

        public void Start()
        {
            _pipeHandle = CreateHardenedPipeHandle(_pipeName);
            _workerThread = new Thread(ListenLoop)
            {
                IsBackground = true,
                Name = "BeaconPipeListener"
            };
            _workerThread.Start();
        }

        private static SafePipeHandle CreateHardenedPipeHandle(string pipeName)
        {
            SecurityIdentifier currentUserSid;
            using (var identity = WindowsIdentity.GetCurrent())
            {
                currentUserSid = identity != null ? identity.User : null;
            }
            if (currentUserSid == null)
            {
                throw new InvalidOperationException("Unable to resolve current user SID for pipe ACL.");
            }

            string sddl = "D:P(A;;GA;;;SY)(A;;GA;;;" + currentUserSid.Value + ")";
            var sd = new CommonSecurityDescriptor(false, false, sddl);
            byte[] sdBytes = new byte[sd.BinaryLength];
            sd.GetBinaryForm(sdBytes, 0);

            GCHandle pinnedSd = GCHandle.Alloc(sdBytes, GCHandleType.Pinned);
            try
            {
                var sa = new SECURITY_ATTRIBUTES
                {
                    nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)),
                    lpSecurityDescriptor = pinnedSd.AddrOfPinnedObject(),
                    bInheritHandle = false
                };

                IntPtr rawHandle = CreateNamedPipeW(
                    @"\\.\pipe\" + pipeName,
                    PipeAccessInbound,
                    PipeTypeMessage | PipeReadmodeMessage | PipeWait | PipeRejectRemoteClients,
                    1,
                    256,
                    256,
                    0,
                    ref sa);

                var safeHandle = new SafePipeHandle(rawHandle, true);
                if (safeHandle.IsInvalid)
                {
                    int err = Marshal.GetLastWin32Error();
                    safeHandle.Dispose();
                    throw new IOException("CreateNamedPipeW failed with Win32 error " + err.ToString(CultureInfo.InvariantCulture));
                }

                return safeHandle;
            }
            finally
            {
                pinnedSd.Free();
            }
        }

        private void ListenLoop()
        {
            _workerWin32ThreadId = GetCurrentThreadId();
            byte[] buffer = new byte[128];
            while (!_stopping)
            {
                SafePipeHandle hPipe = _pipeHandle;
                if (hPipe == null || hPipe.IsClosed || hPipe.IsInvalid) break;

                try
                {
                    bool connected = ConnectNamedPipe(hPipe, IntPtr.Zero);
                    if (_stopping) break;

                    int err = connected ? 0 : Marshal.GetLastWin32Error();
                    if (connected || err == ErrorPipeConnected || err == ErrorNoData)
                    {
                        int bytesRead;
                        if (ReadFile(hPipe, buffer, buffer.Length, out bytesRead, IntPtr.Zero) && bytesRead > 0)
                        {
                            string msg = Encoding.ASCII.GetString(buffer, 0, bytesRead).Trim();
                            ProcessMessage(msg);
                        }
                        DisconnectNamedPipe(hPipe);
                    }
                    else
                    {
                        Thread.Sleep(10);
                    }
                }
                catch
                {
                    if (_stopping) break;
                    try { DisconnectNamedPipe(hPipe); } catch { }
                    Thread.Sleep(10);
                }
            }
        }

        private void ProcessMessage(string message)
        {
            if (string.IsNullOrWhiteSpace(message)) return;
            string[] parts = message.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2) return;

            BeaconPhase phase;
            if (!BeaconCodec.TryParsePhaseName(parts[0], out phase)) return;

            int stepSeq;
            if (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out stepSeq) || stepSeq < 0)
            {
                return;
            }

            if (!_seqState.TryAccept(stepSeq, phase))
            {
                return;
            }

            byte[] frameBytes = BeaconCodec.EncodeFrameBytes(_sessionKey, stepSeq, phase);
            _overlay.UpdateBeaconFrame(frameBytes, stepSeq, phase);
        }

        public void Dispose()
        {
            _stopping = true;
            uint tid = _workerWin32ThreadId;
            if (tid != 0)
            {
                IntPtr hThread = OpenThread(ThreadTerminate, false, tid);
                if (hThread != IntPtr.Zero)
                {
                    CancelSynchronousIo(hThread);
                    CloseHandle(hThread);
                }
            }
            if (_workerThread != null && _workerThread.IsAlive)
            {
                _workerThread.Join(500);
            }
            if (_pipeHandle != null)
            {
                try { _pipeHandle.Dispose(); } catch { }
                _pipeHandle = null;
            }
            Array.Clear(_sessionKey, 0, _sessionKey.Length);
        }
    }

    internal sealed class FixtureViewportCanvas : Control
    {
        private const int D3dDriverTypeHardware = 1;
        private const uint D3d11SdkVersion = 7;
        private const uint DxgiFormatR8G8B8A8Unorm = 28;
        private const uint DxgiUsageRenderTargetOutput = 0x20;
        private const uint DxgiSwapEffectDiscard = 0;

        [StructLayout(LayoutKind.Sequential)]
        private struct DXGI_RATIONAL
        {
            public uint Numerator;
            public uint Denominator;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DXGI_MODE_DESC
        {
            public uint Width;
            public uint Height;
            public DXGI_RATIONAL RefreshRate;
            public uint Format;
            public uint ScanlineOrdering;
            public uint Scaling;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DXGI_SAMPLE_DESC
        {
            public uint Count;
            public uint Quality;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DXGI_SWAP_CHAIN_DESC
        {
            public DXGI_MODE_DESC BufferDesc;
            public DXGI_SAMPLE_DESC SampleDesc;
            public uint BufferUsage;
            public uint BufferCount;
            public IntPtr OutputWindow;
            [MarshalAs(UnmanagedType.Bool)]
            public bool Windowed;
            public uint SwapEffect;
            public uint Flags;
        }

        [DllImport("d3d11.dll")]
        private static extern int D3D11CreateDeviceAndSwapChain(
            IntPtr pAdapter,
            int driverType,
            IntPtr software,
            uint flags,
            IntPtr pFeatureLevels,
            uint featureLevels,
            uint sdkVersion,
            ref DXGI_SWAP_CHAIN_DESC pSwapChainDesc,
            out IntPtr ppSwapChain,
            out IntPtr ppDevice,
            out uint pFeatureLevel,
            out IntPtr ppImmediateContext);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int GetBufferDelegate(IntPtr swapChain, uint buffer, ref Guid riid, out IntPtr ppSurface);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int CreateRenderTargetViewDelegate(IntPtr device, IntPtr pResource, IntPtr pDesc, out IntPtr ppRTView);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate void ClearRenderTargetViewDelegate(IntPtr context, IntPtr pRenderTargetView, float[] colorRgba);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int PresentDelegate(IntPtr swapChain, uint syncInterval, uint flags);

        private readonly bool _forceGdiFallback;
        private readonly object _renderLock = new object();
        private IntPtr _swapChain;
        private IntPtr _device;
        private IntPtr _context;
        private IntPtr _rtv;
        private int _frameCount;
        private byte[] _chainHash = new byte[32];

        internal string ViewportRenderer { get; private set; }
        internal int FrameCount { get { lock (_renderLock) return _frameCount; } }

        public FixtureViewportCanvas(bool forceGdiFallback)
        {
            _forceGdiFallback = forceGdiFallback;
            ViewportRenderer = "gdi-fallback";
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer, true);
            MouseDown += OnCanvasInteract;
            MouseMove += OnCanvasMove;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            if (!_forceGdiFallback)
            {
                TryInitD3D11();
            }
        }

        private void TryInitD3D11()
        {
            ReleaseD3D11();
            try
            {
                var desc = new DXGI_SWAP_CHAIN_DESC
                {
                    BufferDesc = new DXGI_MODE_DESC
                    {
                        Width = (uint)Math.Max(1, ClientSize.Width),
                        Height = (uint)Math.Max(1, ClientSize.Height),
                        RefreshRate = new DXGI_RATIONAL { Numerator = 60, Denominator = 1 },
                        Format = DxgiFormatR8G8B8A8Unorm
                    },
                    SampleDesc = new DXGI_SAMPLE_DESC { Count = 1, Quality = 0 },
                    BufferUsage = DxgiUsageRenderTargetOutput,
                    BufferCount = 1,
                    OutputWindow = Handle,
                    Windowed = true,
                    SwapEffect = DxgiSwapEffectDiscard,
                    Flags = 0
                };

                IntPtr swapChain;
                IntPtr device;
                uint featureLevel;
                IntPtr context;
                int hr = D3D11CreateDeviceAndSwapChain(
                    IntPtr.Zero,
                    D3dDriverTypeHardware,
                    IntPtr.Zero,
                    0,
                    IntPtr.Zero,
                    0,
                    D3d11SdkVersion,
                    ref desc,
                    out swapChain,
                    out device,
                    out featureLevel,
                    out context);

                if (hr < 0 || swapChain == IntPtr.Zero || device == IntPtr.Zero || context == IntPtr.Zero)
                {
                    SafeReleaseCom(swapChain);
                    SafeReleaseCom(device);
                    SafeReleaseCom(context);
                    ViewportRenderer = "gdi-fallback";
                    return;
                }

                Guid iidTexture2D = new Guid(0x6f15aaf2, 0xd208, 0x4e89, 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c);
                var getBuffer = GetVtableDelegate<GetBufferDelegate>(swapChain, 9);
                IntPtr backBuffer;
                hr = getBuffer(swapChain, 0, ref iidTexture2D, out backBuffer);
                if (hr < 0 || backBuffer == IntPtr.Zero)
                {
                    SafeReleaseCom(swapChain);
                    SafeReleaseCom(device);
                    SafeReleaseCom(context);
                    ViewportRenderer = "gdi-fallback";
                    return;
                }

                IntPtr rtv;
                var createRtv = GetVtableDelegate<CreateRenderTargetViewDelegate>(device, 9);
                hr = createRtv(device, backBuffer, IntPtr.Zero, out rtv);
                SafeReleaseCom(backBuffer);
                if (hr < 0 || rtv == IntPtr.Zero)
                {
                    SafeReleaseCom(swapChain);
                    SafeReleaseCom(device);
                    SafeReleaseCom(context);
                    ViewportRenderer = "gdi-fallback";
                    return;
                }

                _swapChain = swapChain;
                _device = device;
                _context = context;
                _rtv = rtv;
                ViewportRenderer = "d3d11";
            }
            catch
            {
                ReleaseD3D11();
                ViewportRenderer = "gdi-fallback";
            }
        }

        private void OnCanvasInteract(object sender, MouseEventArgs e)
        {
            RenderNextFrame();
        }

        private void OnCanvasMove(object sender, MouseEventArgs e)
        {
            if (e.Button != MouseButtons.None)
            {
                RenderNextFrame();
            }
        }

        internal void RenderNextFrame()
        {
            lock (_renderLock)
            {
                _frameCount++;
                using (var sha = SHA256.Create())
                {
                    byte[] stepBytes = Encoding.ASCII.GetBytes(
                        string.Format(CultureInfo.InvariantCulture, "{0}:{1}", ViewportRenderer, _frameCount));
                    byte[] combined = new byte[_chainHash.Length + stepBytes.Length];
                    Buffer.BlockCopy(_chainHash, 0, combined, 0, _chainHash.Length);
                    Buffer.BlockCopy(stepBytes, 0, combined, _chainHash.Length, stepBytes.Length);
                    _chainHash = sha.ComputeHash(combined);
                }

                if (ViewportRenderer == "d3d11" && _context != IntPtr.Zero && _rtv != IntPtr.Zero && _swapChain != IntPtr.Zero)
                {
                    float tint = ((_frameCount * 17) % 200) / 255.0f;
                    var clear = GetVtableDelegate<ClearRenderTargetViewDelegate>(_context, 50);
                    clear(_context, _rtv, new float[] { 0.1f, 0.25f + (tint * 0.5f), 0.45f, 1.0f });
                    var present = GetVtableDelegate<PresentDelegate>(_swapChain, 8);
                    present(_swapChain, 1, 0);
                    return;
                }
            }

            if (IsHandleCreated && !IsDisposed)
            {
                Invalidate();
            }
        }

        internal string GetFrameSequenceSha256()
        {
            lock (_renderLock)
            {
                return BitConverter.ToString(_chainHash).Replace("-", string.Empty).ToLowerInvariant();
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            if (ViewportRenderer == "d3d11" && _swapChain != IntPtr.Zero)
            {
                RenderNextFrame();
                return;
            }

            int frame;
            lock (_renderLock)
            {
                frame = _frameCount;
            }

            e.Graphics.Clear(Color.FromArgb(26, 48, 72));
            int stripeX = (frame * 13) % Math.Max(16, Width - 16);
            using (var brush = new SolidBrush(Color.FromArgb(80, 180, 230)))
            {
                e.Graphics.FillRectangle(brush, stripeX, 12, 24, Math.Max(24, Height - 24));
            }
        }

        private static TDelegate GetVtableDelegate<TDelegate>(IntPtr comPtr, int slotIndex) where TDelegate : class
        {
            IntPtr vtable = Marshal.ReadIntPtr(comPtr);
            IntPtr fnPtr = Marshal.ReadIntPtr(vtable, slotIndex * IntPtr.Size);
            return Marshal.GetDelegateForFunctionPointer(fnPtr, typeof(TDelegate)) as TDelegate;
        }

        private static void SafeReleaseCom(IntPtr comPtr)
        {
            if (comPtr != IntPtr.Zero)
            {
                Marshal.Release(comPtr);
            }
        }

        private void ReleaseD3D11()
        {
            SafeReleaseCom(_rtv);
            SafeReleaseCom(_context);
            SafeReleaseCom(_device);
            SafeReleaseCom(_swapChain);
            _rtv = IntPtr.Zero;
            _context = IntPtr.Zero;
            _device = IntPtr.Zero;
            _swapChain = IntPtr.Zero;
        }

        protected override void Dispose(bool disposing)
        {
            ReleaseD3D11();
            base.Dispose(disposing);
        }
    }
}
