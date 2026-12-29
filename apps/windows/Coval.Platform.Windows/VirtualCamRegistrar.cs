using System.Runtime.InteropServices;

namespace Coval.Platform.Windows;

/// <summary>
/// Zero-reflection Windows 11 Media Foundation virtual camera registrar using
/// MFCreateVirtualCamera (mfsensorgroup.dll). Gracefully falls back to local
/// preview + shared ring mode when COM source registration or the OS API is absent.
/// </summary>
public sealed partial class VirtualCamRegistrar : IDisposable
{
    public const string SourceClsidString = "{7D814F10-5B6A-4E81-9F1E-32A90C7A2002}";
    private const string ClsidRegistrySubKey = @"CLSID\{7D814F10-5B6A-4E81-9F1E-32A90C7A2002}";

    private const int MFVirtualCameraTypeSoftwareCameraSource = 0;
    private const int MFVirtualCameraLifetimeSession = 0;
    private const int MFVirtualCameraAccessCurrentUser = 0;

    private static readonly nint HkeyClassesRoot = new(unchecked((int)0x80000000));
    private const uint KeyRead = 0x20019u;

    private nint _virtualCameraComPtr;
    private bool _disposed;

    public bool IsSystemCameraCreated => _virtualCameraComPtr != 0;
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
        catch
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

    public bool TryCreateSessionCamera(string friendlyName, out string statusMessage)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_virtualCameraComPtr != 0)
        {
            statusMessage = StatusMessage;
            return true;
        }
        if (!IsOsApiAvailable())
        {
            StatusMessage = "当前系统不支持 MFCreateVirtualCamera，已回退本地预览";
            statusMessage = StatusMessage;
            return false;
        }
        if (!IsComSourceRegistered())
        {
            StatusMessage = "尚未执行 regsvr32 注册 Coval.VirtualCamSource.dll，已回退本地预览";
            statusMessage = StatusMessage;
            return false;
        }

        try
        {
            int hr = MFCreateVirtualCamera(
                MFVirtualCameraTypeSoftwareCameraSource,
                MFVirtualCameraLifetimeSession,
                MFVirtualCameraAccessCurrentUser,
                friendlyName,
                SourceClsidString,
                nint.Zero,
                0,
                out nint vcamPtr);
            if (hr >= 0 && vcamPtr != 0)
            {
                _virtualCameraComPtr = vcamPtr;
                StatusMessage = "已创建系统虚拟摄像头会话（待 FrameServer 绑定）";
                statusMessage = StatusMessage;
                return true;
            }
            StatusMessage = $"MFCreateVirtualCamera 返回 0x{hr:X8}，已回退本地预览";
            statusMessage = StatusMessage;
            return false;
        }
        catch (Exception ex)
        {
            StatusMessage = $"系统虚拟摄像头初始化失败（{ex.GetType().Name}），已回退本地预览";
            statusMessage = StatusMessage;
            return false;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_virtualCameraComPtr != 0)
        {
            Marshal.Release(_virtualCameraComPtr);
            _virtualCameraComPtr = 0;
        }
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
