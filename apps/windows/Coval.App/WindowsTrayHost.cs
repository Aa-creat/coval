using System.Runtime.InteropServices;
using System.Text;

namespace Coval.App;

/// <summary>
/// Zero-reflection Win32 system tray icon (Shell_NotifyIconW), single-instance wake listener,
/// balloon notifications for background incoming Quick Pair requests (#173),
/// and HKCU\Software\Microsoft\Windows\CurrentVersion\Run auto-start manager.
/// </summary>
internal sealed unsafe partial class WindowsTrayHost : IDisposable
{
    public const string WakeEventName = @"Local\CovalWindowsAppShowWindowEvent";
    private const uint WM_APP_TRAY = 0x8001;
    private const uint WM_LBUTTONUP = 0x0202;
    private const uint WM_LBUTTONDBLCLK = 0x0203;
    private const uint WM_RBUTTONUP = 0x0205;
    private const uint NIN_BALLOONUSERCLICK = 0x0405;
    private const uint NIM_ADD = 0x00000000;
    private const uint NIM_MODIFY = 0x00000001;
    private const uint NIM_DELETE = 0x00000002;
    private const uint NIF_MESSAGE = 0x00000001;
    private const uint NIF_ICON = 0x00000002;
    private const uint NIF_TIP = 0x00000004;
    private const uint NIF_INFO = 0x00000010;
    private const uint NIIF_INFO = 0x00000001;
    private const uint IMAGE_ICON = 1;
    private const uint LR_LOADFROMFILE = 0x0010;
    private const uint LR_DEFAULTSIZE = 0x0040;
    private const uint MF_STRING = 0x0000;
    private const uint TPM_RETURNCMD = 0x0100;
    private const uint TPM_RIGHTBUTTON = 0x0002;
    private const uint ID_SHOW = 1001;
    private const uint ID_EXIT = 1002;

    private readonly Action _onShow;
    private readonly Action _onExit;
    private readonly WndProcDelegate _wndProc;
    private readonly CancellationTokenSource _wakeCts = new();
    private IntPtr _hwnd;
    private IntPtr _hIcon;
    private bool _iconAdded;

    public WindowsTrayHost(Action onShow, Action onExit)
    {
        _onShow = onShow;
        _onExit = onExit;
        _wndProc = OnWndProc;
        CreateMessageWindowAndTrayIcon();
        StartWakeEventListener();
    }

    public static void SignalExistingInstanceToShow()
    {
        try
        {
            if (EventWaitHandle.TryOpenExisting(WakeEventName, out EventWaitHandle? ev))
            {
                using (ev) { ev.Set(); }
            }
        }
        catch { }
    }

    public static bool IsAutoStartEnabled()
    {
        if (RegOpenKeyExW(HKEY_CURRENT_USER, @"Software\Microsoft\Windows\CurrentVersion\Run", 0, KEY_READ, out IntPtr hKey) != 0)
            return false;
        try
        {
            uint cb = 1024;
            byte[] buf = new byte[cb];
            return RegQueryValueExW(hKey, "Coval", IntPtr.Zero, out _, buf, ref cb) == 0 && cb > 2;
        }
        finally { _ = RegCloseKey(hKey); }
    }

    public static void SetAutoStartEnabled(bool enabled)
    {
        if (RegCreateKeyExW(HKEY_CURRENT_USER, @"Software\Microsoft\Windows\CurrentVersion\Run", 0, null, 0, KEY_WRITE, IntPtr.Zero, out IntPtr hKey, out _) != 0)
            return;
        try
        {
            if (enabled)
            {
                string? exe = Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(exe)) return;
                byte[] bytes = Encoding.Unicode.GetBytes($"\"{exe}\" --minimized\0");
                _ = RegSetValueExW(hKey, "Coval", 0, REG_SZ, bytes, (uint)bytes.Length);
            }
            else
            {
                _ = RegDeleteValueW(hKey, "Coval");
            }
        }
        finally { _ = RegCloseKey(hKey); }
    }

    private void CreateMessageWindowAndTrayIcon()
    {
        string className = $"CovalTrayHost_{Environment.ProcessId}";
        IntPtr hInstance = GetModuleHandleW(null);
        fixed (char* pClass = className)
        {
            var wc = new WNDCLASSEXW
            {
                cbSize = (uint)sizeof(WNDCLASSEXW),
                lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_wndProc),
                hInstance = hInstance,
                lpszClassName = pClass
            };
            _ = RegisterClassExW(in wc);
        }
        _hwnd = CreateWindowExW(0, className, "CovalTray", 0, 0, 0, 0, 0, IntPtr.Zero, IntPtr.Zero, hInstance, IntPtr.Zero);
        if (_hwnd == IntPtr.Zero) return;

        string icoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "coval.ico");
        if (File.Exists(icoPath))
            _hIcon = LoadImageW(IntPtr.Zero, icoPath, IMAGE_ICON, 16, 16, LR_LOADFROMFILE | LR_DEFAULTSIZE);

        var nid = new NOTIFYICONDATAW
        {
            cbSize = (uint)sizeof(NOTIFYICONDATAW),
            hWnd = _hwnd,
            uID = 1,
            uFlags = NIF_MESSAGE | NIF_TIP | (_hIcon != IntPtr.Zero ? NIF_ICON : 0u),
            uCallbackMessage = WM_APP_TRAY,
            hIcon = _hIcon
        };
        const string tip = "Coval 多设备协同（点击打开）";
        for (int i = 0; i < tip.Length && i < 127; i++) nid.szTip[i] = tip[i];
        _iconAdded = Shell_NotifyIconW(NIM_ADD, in nid);
    }

    private void StartWakeEventListener()
    {
        _ = Task.Run(() =>
        {
            try
            {
                using var ev = new EventWaitHandle(false, EventResetMode.AutoReset, WakeEventName);
                WaitHandle[] handles = [ev, _wakeCts.Token.WaitHandle];
                while (!_wakeCts.IsCancellationRequested)
                {
                    if (WaitHandle.WaitAny(handles) == 0) _onShow();
                }
            }
            catch { }
        });
    }

    private IntPtr OnWndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        if (msg == WM_APP_TRAY)
        {
            uint ev = (uint)lParam.ToInt64() & 0xFFFF;
            if (ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK || ev == NIN_BALLOONUSERCLICK)
            {
                _onShow();
            }
            else if (ev == WM_RBUTTONUP)
            {
                ShowContextMenu(hWnd);
            }
            return IntPtr.Zero;
        }
        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }

    private void ShowContextMenu(IntPtr hWnd)
    {
        IntPtr menu = CreatePopupMenu();
        if (menu == IntPtr.Zero) return;
        try
        {
            _ = AppendMenuW(menu, MF_STRING, new UIntPtr(ID_SHOW), "打开 Coval");
            _ = AppendMenuW(menu, MF_STRING, new UIntPtr(ID_EXIT), "退出 Coval");
            _ = GetCursorPos(out POINT pt);
            _ = SetForegroundWindow(hWnd);
            uint cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.X, pt.Y, 0, hWnd, IntPtr.Zero);
            if (cmd == ID_SHOW) _onShow();
            else if (cmd == ID_EXIT) _onExit();
        }
        finally { _ = DestroyMenu(menu); }
    }

    public void UpdateTooltip(string tooltip)
    {
        if (!_iconAdded || _hwnd == IntPtr.Zero) return;
        var nid = new NOTIFYICONDATAW
        {
            cbSize = (uint)sizeof(NOTIFYICONDATAW),
            hWnd = _hwnd,
            uID = 1,
            uFlags = NIF_TIP
        };
        string safe = string.IsNullOrWhiteSpace(tooltip) ? "Coval 多设备协同（点击打开）" : tooltip;
        for (int i = 0; i < safe.Length && i < 127; i++) nid.szTip[i] = safe[i];
        _ = Shell_NotifyIconW(NIM_MODIFY, in nid);
    }

    public void ShowBalloonNotification(string title, string message)
    {
        if (!_iconAdded || _hwnd == IntPtr.Zero) return;
        var nid = new NOTIFYICONDATAW
        {
            cbSize = (uint)sizeof(NOTIFYICONDATAW),
            hWnd = _hwnd,
            uID = 1,
            uFlags = NIF_INFO,
            dwInfoFlags = NIIF_INFO
        };
        string safeTitle = string.IsNullOrWhiteSpace(title) ? "Coval" : title;
        string safeMsg = message ?? string.Empty;
        for (int i = 0; i < safeTitle.Length && i < 63; i++) nid.szInfoTitle[i] = safeTitle[i];
        for (int i = 0; i < safeMsg.Length && i < 255; i++) nid.szInfo[i] = safeMsg[i];
        _ = Shell_NotifyIconW(NIM_MODIFY, in nid);
    }

    public void Dispose()
    {
        _wakeCts.Cancel();
        if (_iconAdded && _hwnd != IntPtr.Zero)
        {
            var nid = new NOTIFYICONDATAW { cbSize = (uint)sizeof(NOTIFYICONDATAW), hWnd = _hwnd, uID = 1 };
            _ = Shell_NotifyIconW(NIM_DELETE, in nid);
            _iconAdded = false;
        }
        if (_hIcon != IntPtr.Zero) { _ = DestroyIcon(_hIcon); _hIcon = IntPtr.Zero; }
        if (_hwnd != IntPtr.Zero) { _ = DestroyWindow(_hwnd); _hwnd = IntPtr.Zero; }
        _wakeCts.Dispose();
    }

    private static readonly IntPtr HKEY_CURRENT_USER = new(unchecked((int)0x80000001));
    private const uint KEY_READ = 0x20019;
    private const uint KEY_WRITE = 0x20006;
    private const uint REG_SZ = 1;

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate IntPtr WndProcDelegate(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT { public int X, Y; }

    [StructLayout(LayoutKind.Sequential)]
    private struct WNDCLASSEXW
    {
        public uint cbSize, style;
        public IntPtr lpfnWndProc;
        public int cbClsExtra, cbWndExtra;
        public IntPtr hInstance, hIcon, hCursor, hbrBackground;
        public char* lpszMenuName, lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NOTIFYICONDATAW
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID, uFlags, uCallbackMessage;
        public IntPtr hIcon;
        public fixed char szTip[128];
        public uint dwState, dwStateMask;
        public fixed char szInfo[256];
        public uint uTimeoutOrVersion;
        public fixed char szInfoTitle[64];
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)] private static partial IntPtr GetModuleHandleW(string? lpModuleName);
    [LibraryImport("user32.dll")] private static partial ushort RegisterClassExW(in WNDCLASSEXW lpwcx);
    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)] private static partial IntPtr CreateWindowExW(uint exStyle, string cls, string title, uint style, int x, int y, int w, int h, IntPtr parent, IntPtr menu, IntPtr inst, IntPtr param);
    [LibraryImport("user32.dll")] private static partial IntPtr DefWindowProcW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
    [LibraryImport("user32.dll")][return: MarshalAs(UnmanagedType.Bool)] private static partial bool DestroyWindow(IntPtr hWnd);
    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)] private static partial IntPtr LoadImageW(IntPtr hInst, string name, uint type, int cx, int cy, uint fuLoad);
    [LibraryImport("user32.dll")][return: MarshalAs(UnmanagedType.Bool)] private static partial bool DestroyIcon(IntPtr hIcon);
    [LibraryImport("user32.dll")] private static partial IntPtr CreatePopupMenu();
    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool AppendMenuW(IntPtr hMenu, uint uFlags, UIntPtr uIDNewItem, string lpNewItem);
    [LibraryImport("user32.dll")][return: MarshalAs(UnmanagedType.Bool)] private static partial bool DestroyMenu(IntPtr hMenu);
    [LibraryImport("user32.dll")][return: MarshalAs(UnmanagedType.Bool)] private static partial bool GetCursorPos(out POINT lpPoint);
    [LibraryImport("user32.dll")][return: MarshalAs(UnmanagedType.Bool)] private static partial bool SetForegroundWindow(IntPtr hWnd);
    [LibraryImport("user32.dll")] private static partial uint TrackPopupMenu(IntPtr hMenu, uint uFlags, int x, int y, int nReserved, IntPtr hWnd, IntPtr prcRect);
    [LibraryImport("shell32.dll")][return: MarshalAs(UnmanagedType.Bool)] private static partial bool Shell_NotifyIconW(uint dwMessage, in NOTIFYICONDATAW lpData);
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)] private static partial int RegOpenKeyExW(IntPtr hKey, string lpSubKey, uint ulOptions, uint samDesired, out IntPtr phkResult);
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)] private static partial int RegCreateKeyExW(IntPtr hKey, string lpSubKey, uint res, string? cls, uint opts, uint sam, IntPtr sa, out IntPtr phk, out uint disp);
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)] private static partial int RegQueryValueExW(IntPtr hKey, string lpValueName, IntPtr res, out uint type, byte[] data, ref uint cb);
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)] private static partial int RegSetValueExW(IntPtr hKey, string lpValueName, uint res, uint type, byte[] data, uint cb);
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)] private static partial int RegDeleteValueW(IntPtr hKey, string lpValueName);
    [LibraryImport("advapi32.dll")] private static partial int RegCloseKey(IntPtr hKey);
}
