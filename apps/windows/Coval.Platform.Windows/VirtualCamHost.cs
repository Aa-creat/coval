using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Coval.Core.Media;

namespace Coval.Platform.Windows;

/// <summary>
/// Non-elevated Session 1 host for Coval.VirtualCamSource.dll.
/// Creates the explicit-SDDL ready pipe (FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS)
/// and maps the Session 0 LOCAL SERVICE-owned Global\CovalVCam_<Nonce> shared ring upon ready signal.
/// </summary>
public sealed partial class VirtualCamHost : IDisposable
{
    public const string ReadyPipeSddl = "D:P(A;;GA;;;OW)(A;;GRGW;;;LS)";
    private const uint PipeAccessInbound = 0x00000001u;
    private const uint FileFlagFirstPipeInstance = 0x00080000u;
    private const uint PipeTypeByte = 0x00000000u;
    private const uint PipeRejectRemoteClients = 0x00000008u;
    private const uint FileMapWrite = 0x0002u;
    private const uint FileMapAllAccess = 0x000F001Fu;
    private const uint PageReadWrite = 0x04u;
    private const uint SddlRevision1 = 1u;

    public static readonly Guid DevPropCategoryGuid = new("7d814f10-5b6a-4e81-9f1e-32a90c7a2010");
    public const uint DevPropPidSessionNonce = 2u;
    public const uint DevPropPidUserSid = 3u;

    private nint _pipeHandle;
    private nint _mapHandle;
    private nint _mapView;
    private int _mapSizeBytes;
    private int _mappedWidth;
    private int _mappedHeight;
    private long _frameSeq;

    public string SessionNonce { get; }
    public string UserSid { get; }
    public string PipeName => $@"\\.\pipe\CovalVCam_{SessionNonce}";
    public string SharedMappingName => $@"Global\CovalVCam_{SessionNonce}";
    public bool IsMapped => _mapView != 0;

    public VirtualCamHost(string? sessionNonce = null, string? userSid = null)
    {
        SessionNonce = string.IsNullOrWhiteSpace(sessionNonce) ? GenerateSessionNonceHex() : sessionNonce;
        UserSid = string.IsNullOrWhiteSpace(userSid) ? GetCurrentUserSidString() : userSid;
    }

    public static string GenerateSessionNonceHex()
    {
        Span<byte> bytes = stackalloc byte[16];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToHexStringLower(bytes);
    }

    public static string GetCurrentUserSidString()
    {
        using WindowsIdentity id = WindowsIdentity.GetCurrent();
        return id.User?.Value ?? throw new InvalidOperationException("Unable to resolve current user SID.");
    }

    public bool CreateReadyPipe()
    {
        if (_pipeHandle != 0) return true;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(ReadyPipeSddl, SddlRevision1, out nint sd, out _))
        {
            return false;
        }
        try
        {
            var sa = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(),
                SecurityDescriptor = sd,
                InheritHandle = 0
            };
            nint h = CreateNamedPipeW(
                PipeName,
                PipeAccessInbound | FileFlagFirstPipeInstance,
                PipeTypeByte | PipeRejectRemoteClients,
                1,
                0,
                64,
                5_000,
                in sa);
            if (h == 0 || h == -1) return false;
            _pipeHandle = h;
            return true;
        }
        finally
        {
            LocalFree(sd);
        }
    }

    public bool IsGlobalFrameServerAttached { get; private set; }
    private long _lastGlobalProbeMonoMs;

    public unsafe bool OpenSharedRingForWrite(int width, int height)
    {
        if (_mapView != 0 && IsGlobalFrameServerAttached) return true;
        int totalBytes = VirtualCamRingProtocol.ComputeTotalRingBytes(width, height);
        nint hMap = OpenFileMappingW(FileMapWrite, 0, SharedMappingName);
        if (hMap == 0) return false;

        nint view = MapViewOfFile(hMap, FileMapWrite, 0, 0, (nuint)totalBytes);
        if (view == 0)
        {
            CloseHandle(hMap);
            return false;
        }
        var hdr = new ReadOnlySpan<byte>((void*)view, VirtualCamRingProtocol.HeaderSizeBytes);
        uint magic = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(hdr[0..4]);
        uint ringW = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(hdr[8..12]);
        uint ringH = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(hdr[12..16]);
        if (magic != VirtualCamRingProtocol.Magic || ringW != (uint)width || ringH != (uint)height)
        {
            UnmapViewOfFile(view);
            CloseHandle(hMap);
            return false;
        }
        CloseMappingOnly();
        _mapHandle = hMap;
        _mapView = view;
        _mapSizeBytes = totalBytes;
        _mappedWidth = width;
        _mappedHeight = height;
        IsGlobalFrameServerAttached = true;
        return true;
    }

    public unsafe bool OpenOrCreateLocalRing(int width, int height)
    {
        if (_mapView != 0 && _mappedWidth == width && _mappedHeight == height)
        {
            if (IsGlobalFrameServerAttached) return true;
            long now = Environment.TickCount64;
            if (now - _lastGlobalProbeMonoMs >= 1_000)
            {
                _lastGlobalProbeMonoMs = now;
                OpenSharedRingForWrite(width, height);
            }
            return true;
        }
        CloseMappingOnly();
        if (OpenSharedRingForWrite(width, height)) return true;

        int totalBytes = VirtualCamRingProtocol.ComputeTotalRingBytes(width, height);
        string localName = $@"Local\CovalVCam_{SessionNonce}";
        nint hMap = CreateFileMappingW(-1, 0, PageReadWrite, 0, (uint)totalBytes, localName);
        if (hMap == 0) return false;

        nint view = MapViewOfFile(hMap, FileMapAllAccess, 0, 0, (nuint)totalBytes);
        if (view == 0)
        {
            CloseHandle(hMap);
            return false;
        }
        var span = new Span<byte>((void*)view, totalBytes);
        VirtualCamRingProtocol.InitializeHeader(span, width, height);
        _mapHandle = hMap;
        _mapView = view;
        _mapSizeBytes = totalBytes;
        _mappedWidth = width;
        _mappedHeight = height;
        _frameSeq = 0;
        IsGlobalFrameServerAttached = false;
        return true;
    }

    public unsafe bool TryReadLatestNv12Frame(Span<byte> destination, out long sequence, out long captureMonoUs)
    {
        sequence = 0;
        captureMonoUs = 0;
        if (_mapView == 0) return false;
        var span = new ReadOnlySpan<byte>((void*)_mapView, _mapSizeBytes);
        return VirtualCamRingProtocol.TryReadLatestNv12Frame(span, destination, out sequence, out captureMonoUs);
    }

    private void CloseMappingOnly()
    {
        IsGlobalFrameServerAttached = false;
        if (_mapView != 0)
        {
            UnmapViewOfFile(_mapView);
            _mapView = 0;
        }
        if (_mapHandle != 0)
        {
            CloseHandle(_mapHandle);
            _mapHandle = 0;
        }
        _mapSizeBytes = 0;
        _mappedWidth = 0;
        _mappedHeight = 0;
    }

    public unsafe bool TryPublishNv12Frame(ReadOnlySpan<byte> nv12, int width, int height, long captureMonoUs)
    {
        if (_mapView == 0) return false;
        var span = new Span<byte>((void*)_mapView, _mapSizeBytes);
        _frameSeq = VirtualCamRingProtocol.WriteNv12Frame(span, nv12, width, height, captureMonoUs, _frameSeq);
        return true;
    }

    public void Dispose()
    {
        if (_mapView != 0)
        {
            UnmapViewOfFile(_mapView);
            _mapView = 0;
        }
        if (_mapHandle != 0)
        {
            CloseHandle(_mapHandle);
            _mapHandle = 0;
        }
        if (_pipeHandle != 0)
        {
            CloseHandle(_pipeHandle);
            _pipeHandle = 0;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public nint SecurityDescriptor;
        public int InheritHandle;
    }

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor,
        uint stringSdRevision,
        out nint securityDescriptor,
        out uint securityDescriptorSize);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint CreateNamedPipeW(
        string name,
        uint openMode,
        uint pipeMode,
        uint maxInstances,
        uint outBufferSize,
        uint inBufferSize,
        uint defaultTimeOut,
        in SecurityAttributes securityAttributes);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint OpenFileMappingW(uint desiredAccess, int inheritHandle, string name);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint CreateFileMappingW(
        nint hFile,
        nint lpFileMappingAttributes,
        uint flProtect,
        uint dwMaximumSizeHigh,
        uint dwMaximumSizeLow,
        string lpName);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint MapViewOfFile(
        nint fileMappingObject,
        uint desiredAccess,
        uint fileOffsetHigh,
        uint fileOffsetLow,
        nuint numberOfBytesToMap);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnmapViewOfFile(nint baseAddress);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint LocalFree(nint mem);
}
