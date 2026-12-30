using System.Runtime.InteropServices;

namespace Coval.Platform.Windows;

[StructLayout(LayoutKind.Sequential)]
internal struct DevPropKey
{
    public Guid Fmtid;
    public uint Pid;
}

internal interface IVirtualCameraNativeOps
{
    bool IsOsApiAvailable();
    bool IsComSourceRegistered();
    int CreateVirtualCamera(string friendlyName, string sourceClsid, out nint virtualCamera);
    int AddStringProperty(nint virtualCamera, in DevPropKey key, string value);
    int Start(nint virtualCamera);
    int Stop(nint virtualCamera);
    int Remove(nint virtualCamera);
    int Shutdown(nint virtualCamera);
    void Release(nint virtualCamera);
}

/// <summary>
/// Zero-reflection Windows 11 Media Foundation virtual camera registrar using
/// MFCreateVirtualCamera (mfsensorgroup.dll) and direct IMFVirtualCamera VTable calls
/// for DEVPKEY_Coval_SessionNonce / DEVPKEY_Coval_UserSid injection and Start/Stop/Remove lifecycle.
/// </summary>
public sealed partial class VirtualCamRegistrar : IDisposable
{
    public const string SourceClsidString = "{7D814F10-5B6A-4E81-9F1E-32A90C7A2002}";
    private const string ClsidRegistrySubKey = @"CLSID\{7D814F10-5B6A-4E81-9F1E-32A90C7A2002}";

    private const int MFVirtualCameraTypeSoftwareCameraSource = 0;
    private const int MFVirtualCameraLifetimeSession = 0;
    private const int MFVirtualCameraAccessCurrentUser = 0;

    internal const uint DevPropTypeString = 0x00000012u;
    internal const int VTableSlotAddProperty = 34;
    internal const int VTableSlotStart = 36;
    internal const int VTableSlotStop = 37;
    internal const int VTableSlotRemove = 38;
    internal const int VTableSlotShutdown = 43;

    private static readonly nint HkeyClassesRoot = new(unchecked((int)0x80000000));
    private const uint KeyRead = 0x20019u;
    private const int HResultPointer = unchecked((int)0x80004003);

    private readonly IVirtualCameraNativeOps _ops;
    private nint _virtualCameraComPtr;
    private bool _isStarted;
    private bool _disposed;

    public VirtualCamRegistrar()
        : this(DefaultNativeOps.Instance)
    {
    }

    internal VirtualCamRegistrar(IVirtualCameraNativeOps ops)
    {
        _ops = ops;
    }

    public bool IsSystemCameraCreated => _virtualCameraComPtr != 0 && _isStarted;
    public string StatusMessage { get; private set; } = "未向系统注册";

    public static bool IsComSourceRegistered()
    {
        try
        {
            int rc = RegOpenKeyExW(HkeyClassesRoot, ClsidRegistrySubKey, 0, KeyRead, out nint hKey);
            if (rc == 0 && hKey != 0)
            {
                _ = RegCloseKey(hKey);
                return true;
            }
            return false;
        }
        catch (ExternalException)
        {
            return false;
        }
    }

    public static bool IsOsApiAvailable()
    {
        if (!NativeLibrary.TryLoad("mfsensorgroup.dll", out nint lib))
        {
            return false;
        }
        try
        {
            return NativeLibrary.TryGetExport(lib, "MFCreateVirtualCamera", out _);
        }
        finally
        {
            NativeLibrary.Free(lib);
        }
    }

    public bool TryCreateSessionCamera(string friendlyName, string sessionNonce, string userSid, out string statusMessage)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_virtualCameraComPtr != 0 && _isStarted)
        {
            statusMessage = StatusMessage;
            return true;
        }
        if (string.IsNullOrWhiteSpace(sessionNonce) || string.IsNullOrWhiteSpace(userSid))
        {
            StatusMessage = "虚拟摄像头会话凭据缺失，已回退本地预览";
            statusMessage = StatusMessage;
            return false;
        }
        if (!_ops.IsOsApiAvailable())
        {
            StatusMessage = "当前系统不支持 MFCreateVirtualCamera，已回退本地预览";
            statusMessage = StatusMessage;
            return false;
        }
        if (!_ops.IsComSourceRegistered())
        {
            StatusMessage = "尚未执行 regsvr32 注册 Coval.VirtualCamSource.dll，已回退本地预览";
            statusMessage = StatusMessage;
            return false;
        }

        nint vcamPtr = 0;
        bool started = false;
        try
        {
            int hr = _ops.CreateVirtualCamera(friendlyName, SourceClsidString, out vcamPtr);
            if (hr < 0 || vcamPtr == 0)
            {
                StatusMessage = $"MFCreateVirtualCamera 返回 0x{hr:X8}，已回退本地预览";
                statusMessage = StatusMessage;
                return false;
            }

            var nonceKey = new DevPropKey
            {
                Fmtid = VirtualCamHost.DevPropCategoryGuid,
                Pid = VirtualCamHost.DevPropPidSessionNonce
            };
            hr = _ops.AddStringProperty(vcamPtr, in nonceKey, sessionNonce);
            if (hr < 0)
            {
                CleanupVirtualCamera(vcamPtr, started: false);
                StatusMessage = $"虚拟摄像头写入会话标识失败（0x{hr:X8}），已回退本地预览";
                statusMessage = StatusMessage;
                return false;
            }

            var sidKey = new DevPropKey
            {
                Fmtid = VirtualCamHost.DevPropCategoryGuid,
                Pid = VirtualCamHost.DevPropPidUserSid
            };
            hr = _ops.AddStringProperty(vcamPtr, in sidKey, userSid);
            if (hr < 0)
            {
                CleanupVirtualCamera(vcamPtr, started: false);
                StatusMessage = $"虚拟摄像头写入用户安全标识失败（0x{hr:X8}），已回退本地预览";
                statusMessage = StatusMessage;
                return false;
            }

            hr = _ops.Start(vcamPtr);
            if (hr < 0)
            {
                CleanupVirtualCamera(vcamPtr, started: false);
                StatusMessage = $"虚拟摄像头启动失败（0x{hr:X8}），已回退本地预览";
                statusMessage = StatusMessage;
                return false;
            }

            started = true;
            _virtualCameraComPtr = vcamPtr;
            _isStarted = true;
            StatusMessage = "已向系统注册并启动虚拟摄像头";
            statusMessage = StatusMessage;
            return true;
        }
        catch (Exception ex)
        {
            if (vcamPtr != 0 && _virtualCameraComPtr == 0)
            {
                CleanupVirtualCamera(vcamPtr, started);
            }
            StatusMessage = $"系统虚拟摄像头初始化失败（{ex.GetType().Name}），已回退本地预览";
            statusMessage = StatusMessage;
            return false;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        nint ptr = _virtualCameraComPtr;
        bool wasStarted = _isStarted;
        _virtualCameraComPtr = 0;
        _isStarted = false;
        if (ptr != 0)
        {
            CleanupVirtualCamera(ptr, wasStarted);
        }
    }

    private void CleanupVirtualCamera(nint vcamPtr, bool started)
    {
        if (started)
        {
            _ = _ops.Stop(vcamPtr);
        }
        _ = _ops.Remove(vcamPtr);
        _ = _ops.Shutdown(vcamPtr);
        _ops.Release(vcamPtr);
    }

    internal static unsafe int InvokeAddStringProperty(nint vcamPtr, in DevPropKey key, string value)
    {
        if (vcamPtr == 0) return HResultPointer;
        nint* vtbl = *(nint**)vcamPtr;
        var fn = (delegate* unmanaged[Stdcall]<nint, DevPropKey*, uint, byte*, uint, int>)vtbl[VTableSlotAddProperty];
        string nullTerminated = value + "\0";
        uint byteLen = checked((uint)(nullTerminated.Length * sizeof(char)));
        fixed (DevPropKey* pKey = &key)
        fixed (char* pStr = nullTerminated)
        {
            return fn(vcamPtr, pKey, DevPropTypeString, (byte*)pStr, byteLen);
        }
    }

    internal static unsafe int InvokeStart(nint vcamPtr, nint asyncCallbackPtr = 0)
    {
        if (vcamPtr == 0) return HResultPointer;
        nint* vtbl = *(nint**)vcamPtr;
        var fn = (delegate* unmanaged[Stdcall]<nint, nint, int>)vtbl[VTableSlotStart];
        return fn(vcamPtr, asyncCallbackPtr);
    }

    internal static unsafe int InvokeStop(nint vcamPtr)
    {
        if (vcamPtr == 0) return HResultPointer;
        nint* vtbl = *(nint**)vcamPtr;
        var fn = (delegate* unmanaged[Stdcall]<nint, int>)vtbl[VTableSlotStop];
        return fn(vcamPtr);
    }

    internal static unsafe int InvokeRemove(nint vcamPtr)
    {
        if (vcamPtr == 0) return HResultPointer;
        nint* vtbl = *(nint**)vcamPtr;
        var fn = (delegate* unmanaged[Stdcall]<nint, int>)vtbl[VTableSlotRemove];
        return fn(vcamPtr);
    }

    internal static unsafe int InvokeShutdown(nint vcamPtr)
    {
        if (vcamPtr == 0) return HResultPointer;
        nint* vtbl = *(nint**)vcamPtr;
        var fn = (delegate* unmanaged[Stdcall]<nint, int>)vtbl[VTableSlotShutdown];
        return fn(vcamPtr);
    }

    private sealed class DefaultNativeOps : IVirtualCameraNativeOps
    {
        public static readonly DefaultNativeOps Instance = new();

        public bool IsOsApiAvailable() => VirtualCamRegistrar.IsOsApiAvailable();
        public bool IsComSourceRegistered() => VirtualCamRegistrar.IsComSourceRegistered();

        public int CreateVirtualCamera(string friendlyName, string sourceClsid, out nint virtualCamera) =>
            MFCreateVirtualCamera(
                MFVirtualCameraTypeSoftwareCameraSource,
                MFVirtualCameraLifetimeSession,
                MFVirtualCameraAccessCurrentUser,
                friendlyName,
                sourceClsid,
                nint.Zero,
                0,
                out virtualCamera);

        public int AddStringProperty(nint virtualCamera, in DevPropKey key, string value) =>
            InvokeAddStringProperty(virtualCamera, in key, value);

        public int Start(nint virtualCamera) => InvokeStart(virtualCamera);
        public int Stop(nint virtualCamera) => InvokeStop(virtualCamera);
        public int Remove(nint virtualCamera) => InvokeRemove(virtualCamera);
        public int Shutdown(nint virtualCamera) => InvokeShutdown(virtualCamera);
        public void Release(nint virtualCamera) => Marshal.Release(virtualCamera);
    }

    [LibraryImport("mfsensorgroup.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int MFCreateVirtualCamera(
        int type,
        int lifetime,
        int access,
        string friendlyName,
        string sourceId,
        nint categories,
        uint categoryCount,
        out nint virtualCamera);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegOpenKeyExW(
        nint hKey,
        string lpSubKey,
        uint ulOptions,
        uint samDesired,
        out nint phkResult);

    [LibraryImport("advapi32.dll")]
    private static partial int RegCloseKey(nint hKey);
}
