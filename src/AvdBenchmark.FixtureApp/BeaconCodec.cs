// Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AvdBenchmark.Beacon
{
    public enum BeaconPhase : byte
    {
        Start = 0,
        InputRecv = 1,
        Ready = 2,
        EvalDone = 3
    }

    public struct BeaconFrame
    {
        public byte Preamble;
        public byte Version;
        public BeaconPhase Phase;
        public int StepSeq;
        public byte[] MacTag;
        public ushort Crc16;
    }

    public sealed class BeaconSequenceState
    {
        private bool _hasLast;
        private int _lastStepSeq;
        private BeaconPhase _lastPhase;

        public bool HasLast => _hasLast;
        public int LastStepSeq => _lastStepSeq;
        public BeaconPhase LastPhase => _lastPhase;

        public bool TryAccept(int stepSeq, BeaconPhase phase)
        {
            if (stepSeq < 0 || !BeaconCodec.IsValidPhase(phase))
            {
                return false;
            }

            if (_hasLast)
            {
                if (stepSeq < _lastStepSeq)
                {
                    return false;
                }
                if (stepSeq == _lastStepSeq && (byte)phase <= (byte)_lastPhase)
                {
                    return false;
                }
            }

            _hasLast = true;
            _lastStepSeq = stepSeq;
            _lastPhase = phase;
            return true;
        }

        public void Reset()
        {
            _hasLast = false;
            _lastStepSeq = 0;
            _lastPhase = BeaconPhase.Start;
        }
    }

    public static class BeaconCodec
    {
        public const int Cols = 16;
        public const int Rows = 8;
        public const int BlockSizePx = 16;
        public const int BeaconWidthPx = 256;
        public const int BeaconHeightPx = 128;
        public const int CoreOffsetPx = 4;
        public const int CoreSizePx = 8;
        public const byte StudioHighLuma = 235;
        public const byte StudioLowLuma = 16;
        public const double MidpointLuma = 125.5;
        public const double DefaultDeadband = 30.0;
        public const byte PreambleByte = 0xA5;
        public const byte ProtocolVersion = 0x01;
        public const int FrameByteLength = 16;
        public const int MacTagLength = 8;
        public const int KeyByteLength = 32;
        public const int MinKeyByteLength = 16;
        public const int MaxStepSeq = int.MaxValue;

        private const uint GenericRead = 0x80000000;
        private const uint GenericWrite = 0x40000000;
        private const uint FileShareRead = 0x00000001;
        private const uint OpenExisting = 3;
        private const uint FileAttributeReparsePoint = 0x00000400;
        private const uint FileAttributeDirectory = 0x00000010;
        private const uint FileFlagOpenReparsePoint = 0x00200000;
        private const uint FileFlagBackupSemantics = 0x02000000;
        private const uint InvalidFileAttributes = 0xFFFFFFFF;
        private const int SeFileObject = 1;
        private const uint OwnerSecurityInformation = 0x00000001;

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

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadFile(
            SafeFileHandle hFile,
            byte[] lpBuffer,
            int nNumberOfBytesToRead,
            out int lpNumberOfBytesRead,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool WriteFile(
            SafeFileHandle hFile,
            byte[] lpBuffer,
            int nNumberOfBytesToWrite,
            out int lpNumberOfBytesWritten,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFilePointerEx(
            SafeFileHandle hFile,
            long liDistanceToMove,
            out long lpNewFilePointer,
            uint dwMoveMethod);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FlushFileBuffers(SafeFileHandle hFile);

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

        public static bool IsValidPhase(BeaconPhase phase)
        {
            return phase == BeaconPhase.Start
                || phase == BeaconPhase.InputRecv
                || phase == BeaconPhase.Ready
                || phase == BeaconPhase.EvalDone;
        }

        public static string GetPhaseName(BeaconPhase phase)
        {
            switch (phase)
            {
                case BeaconPhase.Start:
                    return "START";
                case BeaconPhase.InputRecv:
                    return "INPUT_RECV";
                case BeaconPhase.Ready:
                    return "READY";
                case BeaconPhase.EvalDone:
                    return "EVAL_DONE";
                default:
                    throw new ArgumentOutOfRangeException(nameof(phase), "Unsupported beacon phase.");
            }
        }

        public static bool TryParsePhaseName(string name, out BeaconPhase phase)
        {
            phase = BeaconPhase.Start;
            if (string.IsNullOrEmpty(name))
            {
                return false;
            }

            switch (name)
            {
                case "START":
                    phase = BeaconPhase.Start;
                    return true;
                case "INPUT_RECV":
                    phase = BeaconPhase.InputRecv;
                    return true;
                case "READY":
                    phase = BeaconPhase.Ready;
                    return true;
                case "EVAL_DONE":
                    phase = BeaconPhase.EvalDone;
                    return true;
                default:
                    return false;
            }
        }

        public static ushort ComputeCrc16CcittFalse(byte[] data, int offset, int length)
        {
            if (data == null) throw new ArgumentNullException(nameof(data));
            if (offset < 0 || length < 0 || offset + length > data.Length)
            {
                throw new ArgumentOutOfRangeException(nameof(length));
            }

            ushort crc = 0xFFFF;
            for (int i = 0; i < length; i++)
            {
                crc ^= (ushort)(data[offset + i] << 8);
                for (int bit = 0; bit < 8; bit++)
                {
                    if ((crc & 0x8000) != 0)
                    {
                        crc = (ushort)((crc << 1) ^ 0x1021);
                    }
                    else
                    {
                        crc <<= 1;
                    }
                }
            }
            return crc;
        }

        public static byte[] ComputeKeyedMacTag(byte[] sessionKey, int stepSeq, BeaconPhase phase)
        {
            if (sessionKey == null || sessionKey.Length < MinKeyByteLength)
            {
                throw new ArgumentException("Session key must be at least 16 bytes.", nameof(sessionKey));
            }
            if (stepSeq < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(stepSeq), "Step sequence must be non-negative.");
            }
            string phaseName = GetPhaseName(phase);
            byte[] payload = Encoding.UTF8.GetBytes(stepSeq.ToString(System.Globalization.CultureInfo.InvariantCulture) + ":" + phaseName);
            using (var hmac = new HMACSHA256(sessionKey))
            {
                byte[] digest = hmac.ComputeHash(payload);
                byte[] tag = new byte[MacTagLength];
                Buffer.BlockCopy(digest, 0, tag, 0, MacTagLength);
                Array.Clear(digest, 0, digest.Length);
                return tag;
            }
        }

        public static byte[] EncodeFrameBytes(byte[] sessionKey, int stepSeq, BeaconPhase phase)
        {
            if (sessionKey == null || sessionKey.Length < MinKeyByteLength)
            {
                throw new ArgumentException("Session key must be at least 16 bytes.", nameof(sessionKey));
            }
            if (stepSeq < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(stepSeq), "Step sequence must be within [0, int.MaxValue].");
            }
            if (!IsValidPhase(phase))
            {
                throw new ArgumentOutOfRangeException(nameof(phase), "Unsupported beacon phase.");
            }

            byte[] frame = new byte[FrameByteLength];
            frame[0] = PreambleByte;
            frame[1] = (byte)((ProtocolVersion << 4) | ((byte)phase & 0x0F));

            uint seq = (uint)stepSeq;
            frame[2] = (byte)((seq >> 24) & 0xFF);
            frame[3] = (byte)((seq >> 16) & 0xFF);
            frame[4] = (byte)((seq >> 8) & 0xFF);
            frame[5] = (byte)(seq & 0xFF);

            byte[] mac = ComputeKeyedMacTag(sessionKey, stepSeq, phase);
            Buffer.BlockCopy(mac, 0, frame, 6, MacTagLength);

            ushort crc = ComputeCrc16CcittFalse(frame, 0, 14);
            frame[14] = (byte)((crc >> 8) & 0xFF);
            frame[15] = (byte)(crc & 0xFF);
            return frame;
        }

        public static void RenderToBgra32(byte[] frameBytes, byte[] bgraBuffer, int strideBytes)
        {
            if (frameBytes == null || frameBytes.Length != FrameByteLength)
            {
                throw new ArgumentException("Frame must be exactly 16 bytes.", nameof(frameBytes));
            }
            if (bgraBuffer == null)
            {
                throw new ArgumentNullException(nameof(bgraBuffer));
            }
            if (strideBytes < BeaconWidthPx * 4)
            {
                throw new ArgumentOutOfRangeException(nameof(strideBytes), "Stride must be at least 1024 bytes.");
            }
            if (bgraBuffer.Length < strideBytes * BeaconHeightPx)
            {
                throw new ArgumentException("BGRA buffer is smaller than required height * stride.", nameof(bgraBuffer));
            }

            for (int bitIndex = 0; bitIndex < FrameByteLength * 8; bitIndex++)
            {
                int byteIndex = bitIndex >> 3;
                int bitInByte = 7 - (bitIndex & 7);
                bool isOne = ((frameBytes[byteIndex] >> bitInByte) & 1) != 0;
                byte luma = isOne ? StudioHighLuma : StudioLowLuma;

                int row = bitIndex / Cols;
                int col = bitIndex % Cols;
                int startY = row * BlockSizePx;
                int startX = col * BlockSizePx;

                for (int dy = 0; dy < BlockSizePx; dy++)
                {
                    int rowOffset = (startY + dy) * strideBytes + (startX * 4);
                    for (int dx = 0; dx < BlockSizePx; dx++)
                    {
                        int pxOffset = rowOffset + (dx * 4);
                        bgraBuffer[pxOffset] = luma;
                        bgraBuffer[pxOffset + 1] = luma;
                        bgraBuffer[pxOffset + 2] = luma;
                        bgraBuffer[pxOffset + 3] = 255;
                    }
                }
            }
        }

        public static bool TryDecodeBgra32(
            byte[] bgraBuffer,
            int width,
            int height,
            int strideBytes,
            byte[] sessionKey,
            out BeaconFrame decoded,
            out string rejectReason,
            double deadband = DefaultDeadband)
        {
            decoded = default(BeaconFrame);
            rejectReason = null;

            if (bgraBuffer == null)
            {
                rejectReason = "null-buffer";
                return false;
            }
            if (width < BeaconWidthPx || height < BeaconHeightPx)
            {
                rejectReason = "dimensions-too-small";
                return false;
            }
            if (strideBytes < width * 4 || bgraBuffer.Length < strideBytes * BeaconHeightPx)
            {
                rejectReason = "invalid-stride-or-length";
                return false;
            }
            if (sessionKey == null || sessionKey.Length < MinKeyByteLength)
            {
                rejectReason = "invalid-session-key";
                return false;
            }
            if (deadband < 0.0 || deadband >= 109.5)
            {
                rejectReason = "invalid-deadband";
                return false;
            }

            byte[] frameBytes = new byte[FrameByteLength];
            const int coreSamples = CoreSizePx * CoreSizePx;

            for (int bitIndex = 0; bitIndex < FrameByteLength * 8; bitIndex++)
            {
                int row = bitIndex / Cols;
                int col = bitIndex % Cols;
                int coreStartX = (col * BlockSizePx) + CoreOffsetPx;
                int coreStartY = (row * BlockSizePx) + CoreOffsetPx;

                double sumLuma = 0.0;
                for (int dy = 0; dy < CoreSizePx; dy++)
                {
                    int rowOffset = (coreStartY + dy) * strideBytes + (coreStartX * 4);
                    for (int dx = 0; dx < CoreSizePx; dx++)
                    {
                        int pxOffset = rowOffset + (dx * 4);
                        byte b = bgraBuffer[pxOffset];
                        byte g = bgraBuffer[pxOffset + 1];
                        byte r = bgraBuffer[pxOffset + 2];
                        sumLuma += (0.2126 * r) + (0.7152 * g) + (0.0722 * b);
                    }
                }

                double avgLuma = sumLuma / coreSamples;
                if (Math.Abs(avgLuma - MidpointLuma) <= deadband)
                {
                    rejectReason = "luma-deadband";
                    return false;
                }

                if (avgLuma > MidpointLuma)
                {
                    int byteIndex = bitIndex >> 3;
                    int bitInByte = 7 - (bitIndex & 7);
                    frameBytes[byteIndex] |= (byte)(1 << bitInByte);
                }
            }

            byte preamble = frameBytes[0];
            if (preamble != PreambleByte)
            {
                rejectReason = "bad-preamble";
                return false;
            }

            byte version = (byte)((frameBytes[1] >> 4) & 0x0F);
            if (version != ProtocolVersion)
            {
                rejectReason = "bad-version";
                return false;
            }

            byte phaseByte = (byte)(frameBytes[1] & 0x0F);
            if (phaseByte > (byte)BeaconPhase.EvalDone)
            {
                rejectReason = "invalid-phase";
                return false;
            }
            BeaconPhase phase = (BeaconPhase)phaseByte;

            uint rawStepSeq = ((uint)frameBytes[2] << 24)
                | ((uint)frameBytes[3] << 16)
                | ((uint)frameBytes[4] << 8)
                | frameBytes[5];
            if (rawStepSeq > int.MaxValue)
            {
                rejectReason = "stepseq-overflow";
                return false;
            }
            int stepSeq = (int)rawStepSeq;

            ushort expectedCrc = ComputeCrc16CcittFalse(frameBytes, 0, 14);
            ushort actualCrc = (ushort)((frameBytes[14] << 8) | frameBytes[15]);
            if (expectedCrc != actualCrc)
            {
                rejectReason = "crc-mismatch";
                return false;
            }

            byte[] expectedMac = ComputeKeyedMacTag(sessionKey, stepSeq, phase);
            if (!FixedTimeEquals(expectedMac, 0, frameBytes, 6, MacTagLength))
            {
                rejectReason = "mac-mismatch";
                return false;
            }

            byte[] macCopy = new byte[MacTagLength];
            Buffer.BlockCopy(frameBytes, 6, macCopy, 0, MacTagLength);

            decoded = new BeaconFrame
            {
                Preamble = preamble,
                Version = version,
                Phase = phase,
                StepSeq = stepSeq,
                MacTag = macCopy,
                Crc16 = actualCrc
            };
            return true;
        }

        public static bool FixedTimeEquals(byte[] a, int aOffset, byte[] b, int bOffset, int length)
        {
            if (a == null || b == null) return false;
            if (aOffset < 0 || bOffset < 0 || length < 0) return false;
            if (aOffset + length > a.Length || bOffset + length > b.Length) return false;

            int diff = 0;
            for (int i = 0; i < length; i++)
            {
                diff |= a[aOffset + i] ^ b[bOffset + i];
            }
            return diff == 0;
        }

        public static bool IsDisplayGeometryValid(
            double dpiX,
            double dpiY,
            int beaconLeft,
            int beaconTop,
            int monitorLeft,
            int monitorTop,
            int monitorRight,
            int monitorBottom)
        {
            if (Math.Abs(dpiX - 96.0) >= 0.5 || Math.Abs(dpiY - 96.0) >= 0.5)
            {
                return false;
            }

            return beaconLeft >= monitorLeft
                && beaconTop >= monitorTop
                && (beaconLeft + BeaconWidthPx) <= monitorRight
                && (beaconTop + BeaconHeightPx) <= monitorBottom;
        }

        public static void AssertNoReparsePointsInAncestors(string fileOrDirPath)
        {
            if (string.IsNullOrWhiteSpace(fileOrDirPath))
            {
                throw new ArgumentException("Path is required.", nameof(fileOrDirPath));
            }

            string fullPath = Path.GetFullPath(fileOrDirPath);
            string root = Path.GetPathRoot(fullPath);
            string trimmed = fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (string.IsNullOrEmpty(trimmed) || (!string.IsNullOrEmpty(root) && trimmed.Length < root.Length))
            {
                trimmed = root;
            }

            uint leafAttrs = GetFileAttributesW(trimmed);
            if (leafAttrs != InvalidFileAttributes && (leafAttrs & FileAttributeReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException("Refusing reparse point in path.");
            }

            string current = Path.GetDirectoryName(trimmed);
            if (string.IsNullOrEmpty(current))
            {
                current = root;
            }

            while (!string.IsNullOrEmpty(current))
            {
                using (SafeFileHandle handle = CreateFileW(
                    current,
                    0,
                    FileShareRead | 0x00000002 | 0x00000004,
                    IntPtr.Zero,
                    OpenExisting,
                    FileFlagOpenReparsePoint | FileFlagBackupSemantics,
                    IntPtr.Zero))
                {
                    if (handle.IsInvalid)
                    {
                        throw new IOException("Unable to inspect ancestor directory.", new Win32Exception(Marshal.GetLastWin32Error()));
                    }

                    BY_HANDLE_FILE_INFORMATION info;
                    if (!GetFileInformationByHandle(handle, out info))
                    {
                        throw new IOException("Unable to query ancestor directory attributes.", new Win32Exception(Marshal.GetLastWin32Error()));
                    }
                    if ((info.FileAttributes & FileAttributeReparsePoint) != 0)
                    {
                        throw new UnauthorizedAccessException("Refusing ancestor directory reparse point.");
                    }
                    if ((info.FileAttributes & FileAttributeDirectory) == 0)
                    {
                        throw new IOException("Ancestor path component is not a directory.");
                    }
                }

                DirectoryInfo parentInfo = Directory.GetParent(current);
                current = parentInfo != null ? parentInfo.FullName : null;
            }
        }

        public static void AssertDirectoryNotReparsePoint(string directoryPath)
        {
            if (string.IsNullOrWhiteSpace(directoryPath))
            {
                throw new ArgumentException("Directory path is required.", nameof(directoryPath));
            }

            string fullPath = Path.GetFullPath(directoryPath);
            AssertNoReparsePointsInAncestors(fullPath);

            using (SafeFileHandle handle = CreateFileW(
                fullPath,
                0,
                FileShareRead | 0x00000002 | 0x00000004,
                IntPtr.Zero,
                OpenExisting,
                FileFlagOpenReparsePoint | FileFlagBackupSemantics,
                IntPtr.Zero))
            {
                if (handle.IsInvalid)
                {
                    throw new IOException("Unable to inspect target directory.", new Win32Exception(Marshal.GetLastWin32Error()));
                }

                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(handle, out info))
                {
                    throw new IOException("Unable to query directory attributes.", new Win32Exception(Marshal.GetLastWin32Error()));
                }
                if ((info.FileAttributes & FileAttributeReparsePoint) != 0)
                {
                    throw new UnauthorizedAccessException("Refusing directory reparse point.");
                }
                if ((info.FileAttributes & FileAttributeDirectory) == 0)
                {
                    throw new IOException("Expected a directory path.");
                }
            }
        }

        public static void AssertTargetFileNotReparsePointIfExists(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath))
            {
                throw new ArgumentException("File path is required.", nameof(filePath));
            }

            string fullPath = Path.GetFullPath(filePath);
            AssertNoReparsePointsInAncestors(fullPath);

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
                    int err = Marshal.GetLastWin32Error();
                    if (err == 2 || err == 3) // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND
                    {
                        return;
                    }
                    throw new IOException("Unable to inspect target file.", new Win32Exception(err));
                }

                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(handle, out info))
                {
                    throw new IOException("Unable to query target file attributes.", new Win32Exception(Marshal.GetLastWin32Error()));
                }
                if ((info.FileAttributes & FileAttributeReparsePoint) != 0 || (info.FileAttributes & FileAttributeDirectory) != 0)
                {
                    throw new UnauthorizedAccessException("Refusing reparse point or directory at target file path.");
                }
            }
        }

        public static byte[] ReadAndShredBeaconKeyFile(string keyFilePath)
        {
            if (string.IsNullOrWhiteSpace(keyFilePath))
            {
                throw new ArgumentException("Beacon key file path is required.", nameof(keyFilePath));
            }

            string fullPath = Path.GetFullPath(keyFilePath);
            AssertNoReparsePointsInAncestors(fullPath);
            byte[] keyBytes = new byte[KeyByteLength];

            using (SafeFileHandle handle = CreateFileW(
                fullPath,
                GenericRead | GenericWrite,
                0,
                IntPtr.Zero,
                OpenExisting,
                FileFlagOpenReparsePoint,
                IntPtr.Zero))
            {
                if (handle.IsInvalid)
                {
                    throw new IOException("Failed to open beacon key file.", new Win32Exception(Marshal.GetLastWin32Error()));
                }

                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(handle, out info))
                {
                    throw new IOException("Failed to query beacon key file metadata.", new Win32Exception(Marshal.GetLastWin32Error()));
                }
                if ((info.FileAttributes & FileAttributeReparsePoint) != 0 || (info.FileAttributes & FileAttributeDirectory) != 0)
                {
                    throw new UnauthorizedAccessException("Refusing reparse point or directory as beacon key file.");
                }
                if (info.FileSizeHigh != 0 || info.FileSizeLow != KeyByteLength)
                {
                    throw new InvalidDataException("Beacon key file must be exactly 32 bytes.");
                }

                AssertTrustedOwner(handle);

                int bytesRead;
                if (!ReadFile(handle, keyBytes, KeyByteLength, out bytesRead, IntPtr.Zero) || bytesRead != KeyByteLength)
                {
                    Array.Clear(keyBytes, 0, keyBytes.Length);
                    throw new IOException("Failed to read complete 32-byte beacon key.");
                }

                long newPos;
                if (!SetFilePointerEx(handle, 0, out newPos, 0))
                {
                    Array.Clear(keyBytes, 0, keyBytes.Length);
                    throw new IOException("Failed to rewind beacon key file for shredding.", new Win32Exception(Marshal.GetLastWin32Error()));
                }

                byte[] zeros = new byte[KeyByteLength];
                int bytesWritten;
                if (!WriteFile(handle, zeros, KeyByteLength, out bytesWritten, IntPtr.Zero) || bytesWritten != KeyByteLength)
                {
                    Array.Clear(keyBytes, 0, keyBytes.Length);
                    throw new IOException("Failed to zero-fill beacon key file.", new Win32Exception(Marshal.GetLastWin32Error()));
                }
                if (!FlushFileBuffers(handle))
                {
                    Array.Clear(keyBytes, 0, keyBytes.Length);
                    throw new IOException("Failed to flush shredded beacon key file.", new Win32Exception(Marshal.GetLastWin32Error()));
                }
            }

            File.Delete(fullPath);
            if (File.Exists(fullPath))
            {
                Array.Clear(keyBytes, 0, keyBytes.Length);
                throw new IOException("Failed to delete shredded beacon key file.");
            }

            return keyBytes;
        }

        private static void AssertTrustedOwner(SafeFileHandle handle)
        {
            IntPtr pSidOwner;
            IntPtr pSidGroup;
            IntPtr pDacl;
            IntPtr pSacl;
            IntPtr pSecDesc;

            uint secErr = GetSecurityInfo(
                handle,
                SeFileObject,
                OwnerSecurityInformation,
                out pSidOwner,
                out pSidGroup,
                out pDacl,
                out pSacl,
                out pSecDesc);

            if (secErr != 0)
            {
                throw new UnauthorizedAccessException("Unable to inspect beacon key file owner.");
            }

            try
            {
                if (pSidOwner == IntPtr.Zero)
                {
                    throw new UnauthorizedAccessException("Beacon key file has no owner SID.");
                }

                var ownerSid = new SecurityIdentifier(pSidOwner);
                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

                SecurityIdentifier currentUserSid = null;
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    currentUserSid = identity != null ? identity.User : null;
                }

                bool trusted = ownerSid.Equals(systemSid)
                    || ownerSid.Equals(adminsSid)
                    || (currentUserSid != null && ownerSid.Equals(currentUserSid));

                if (!trusted)
                {
                    throw new UnauthorizedAccessException("Untrusted owner on beacon key file.");
                }
            }
            finally
            {
                if (pSecDesc != IntPtr.Zero)
                {
                    LocalFree(pSecDesc);
                }
            }
        }
    }
}
