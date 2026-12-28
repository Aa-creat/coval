using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Coval.App;

/// <summary>
/// PublishTrimmed-safe Win32/TSF3 1x1 child IME sink window (CovalImeSinkWnd).
/// Uses [LibraryImport] + [UnmanagedCallersOnly] with zero reflection or managed delegates.
/// Enforces Win11 TSF3 rules: MoveWindow + IMR_QUERYCHARPOSITION (ClientToScreen),
/// VK_SHIFT pass-through to DefWindowProc, GCS_RESULTSTR returning 0, and UTF-16 surrogate combining.
/// </summary>
internal sealed unsafe partial class WinCastImeSink : IDisposable
{
    private const uint WsChild = 0x40000000;
    private const uint WsVisible = 0x10000000;
    private const uint WmDestroy = 0x0002;
    private const uint WmKeyDown = 0x0100;
    private const uint WmKeyUp = 0x0101;
    private const uint WmChar = 0x0102;
    private const uint WmImeComposition = 0x010F;
    private const uint WmImeRequest = 0x0288;
    private const uint ImrQueryCharPosition = 0x0006;
    private const uint GcsResultStr = 0x0800;

    private const int VkBack = 0x08;
    private const int VkTab = 0x09;
    private const int VkReturn = 0x0D;
    private const int VkShift = 0x10;
    private const int VkControl = 0x11;
    private const int VkMenu = 0x12;
    private const int VkEscape = 0x1B;
    private const int VkPageUp = 0x21;
    private const int VkPageDown = 0x22;
    private const int VkEnd = 0x23;
    private const int VkHome = 0x24;
    private const int VkLeft = 0x25;
    private const int VkUp = 0x26;
    private const int VkRight = 0x27;
    private const int VkDown = 0x28;
    private const int VkDelete = 0x2E;

    private static readonly ConcurrentDictionary<nint, WinCastImeSink> ActiveSinks = new();
    private static readonly object ClassRegLock = new();
    private static bool _classRegistered;
    private const string WindowClassName = "CovalImeSinkWnd";

    private readonly nint _parentHwnd;
    private readonly Action<string> _onCommitText;
    private readonly Action<string, string[]?> _onLogicalKey;
    private nint _imeHwnd;
    private int _anchorX = 40;
    private int _anchorY = 40;
    private char _pendingHighSurrogate;
    private bool _disposed;

    [StructLayout(LayoutKind.Sequential)]
    private struct PointStruct { public int X; public int Y; }

    [StructLayout(LayoutKind.Sequential)]
    private struct RectStruct { public int Left; public int Top; public int Right; public int Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    private struct ImeCharPosition
    {
        public uint dwSize;
        public uint dwCharPos;
        public PointStruct pt;
        public uint cLineHeight;
        public RectStruct rcDocument;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WndClassExW
    {
        public uint cbSize;
        public uint style;
        public delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nint> lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public nint hInstance;
        public nint hIcon;
        public nint hCursor;
        public nint hbrBackground;
        public char* lpszMenuName;
        public char* lpszClassName;
        public nint hIconSm;
    }

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint GetModuleHandleW(string? lpModuleName);

    [LibraryImport("user32.dll")]
    private static partial ushort RegisterClassExW(ref WndClassExW lpwcx);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint CreateWindowExW(
        uint dwExStyle, string lpClassName, string lpWindowName, uint dwStyle,
        int x, int y, int nWidth, int nHeight, nint hWndParent, nint hMenu, nint hInstance, nint lpParam);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    private static partial nint DefWindowProcW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [LibraryImport("user32.dll")]
    private static partial nint SetFocus(nint hWnd);

    [LibraryImport("user32.dll")]
    private static partial nint GetForegroundWindow();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool MoveWindow(nint hWnd, int x, int y, int nWidth, int nHeight, [MarshalAs(UnmanagedType.Bool)] bool bRepaint);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ClientToScreen(nint hWnd, ref PointStruct lpPoint);

    [LibraryImport("user32.dll")]
    private static partial short GetKeyState(int nVirtKey);

    [LibraryImport("imm32.dll")]
    private static partial nint ImmGetContext(nint hWnd);

    [LibraryImport("imm32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ImmReleaseContext(nint hWnd, nint hImc);

    [LibraryImport("imm32.dll")]
    private static partial int ImmGetCompositionStringW(nint hImc, uint dwIndex, void* lpBuf, uint dwBufLen);

    public WinCastImeSink(nint parentHwnd, Action<string> onCommitText, Action<string, string[]?> onLogicalKey)
    {
        _parentHwnd = parentHwnd;
        _onCommitText = onCommitText;
        _onLogicalKey = onLogicalKey;
        EnsureWindowClassRegistered();
        nint hInst = GetModuleHandleW(null);
        _imeHwnd = CreateWindowExW(0, WindowClassName, string.Empty, WsChild | WsVisible, _anchorX, _anchorY, 1, 1, parentHwnd, 0, hInst, 0);
        if (_imeHwnd != 0)
        {
            ActiveSinks[_imeHwnd] = this;
        }
    }

    public bool IsReady => _imeHwnd != 0 && !_disposed;

    public void UpdateAnchorAndFocus(int clientX, int clientY, bool acquireFocus = true)
    {
        if (_disposed || _imeHwnd == 0) return;
        _anchorX = Math.Max(4, clientX);
        _anchorY = Math.Max(4, clientY);
        MoveWindow(_imeHwnd, _anchorX, _anchorY, 1, 1, false);
        if (acquireFocus) AcquireFocusIfParentActive();
    }

    public void AcquireFocusIfParentActive()
    {
        if (_disposed || _imeHwnd == 0) return;
        if (GetForegroundWindow() == _parentHwnd)
        {
            SetFocus(_imeHwnd);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        nint hwnd = Interlocked.Exchange(ref _imeHwnd, 0);
        if (hwnd != 0)
        {
            ActiveSinks.TryRemove(hwnd, out _);
            DestroyWindow(hwnd);
        }
    }

    private static void EnsureWindowClassRegistered()
    {
        lock (ClassRegLock)
        {
            if (_classRegistered) return;
            nint hInst = GetModuleHandleW(null);
            fixed (char* clsPtr = WindowClassName)
            {
                var wc = new WndClassExW
                {
                    cbSize = (uint)Marshal.SizeOf<WndClassExW>(),
                    lpfnWndProc = &StaticWndProc,
                    hInstance = hInst,
                    lpszClassName = clsPtr
                };
                RegisterClassExW(ref wc);
                _classRegistered = true;
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint StaticWndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        if (ActiveSinks.TryGetValue(hwnd, out WinCastImeSink? sink))
        {
            try
            {
                if (sink.HandleMessage(hwnd, msg, wParam, lParam, out nint result))
                {
                    return result;
                }
            }
            catch { }
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    private bool HandleMessage(nint hwnd, uint msg, nuint wParam, nint lParam, out nint result)
    {
        result = 0;
        switch (msg)
        {
            case WmImeRequest when (uint)wParam == ImrQueryCharPosition && lParam != 0:
            {
                var pos = (ImeCharPosition*)lParam;
                var pt = new PointStruct { X = _anchorX, Y = _anchorY };
                ClientToScreen(_parentHwnd, ref pt);
                pos->pt = pt;
                pos->cLineHeight = 24;
                pos->rcDocument = new RectStruct { Left = pt.X, Top = pt.Y, Right = pt.X + 200, Bottom = pt.Y + 40 };
                result = 1;
                return true;
            }
            case WmImeComposition when ((uint)lParam & GcsResultStr) != 0:
            {
                string committed = ReadImeResultString(hwnd);
                if (!string.IsNullOrEmpty(committed))
                {
                    _pendingHighSurrogate = '\0';
                    _onCommitText(committed);
                }
                result = 0; // Suppress duplicate WM_CHAR per Win11 TSF3 rule
                return true;
            }
            case WmChar:
            {
                char ch = (char)(wParam & 0xFFFF);
                if (char.IsHighSurrogate(ch))
                {
                    _pendingHighSurrogate = ch;
                    return true;
                }
                if (char.IsLowSurrogate(ch))
                {
                    if (_pendingHighSurrogate != '\0')
                    {
                        string pair = new([_pendingHighSurrogate, ch]);
                        _pendingHighSurrogate = '\0';
                        _onCommitText(pair);
                    }
                    return true;
                }
                _pendingHighSurrogate = '\0';
                if (!char.IsControl(ch))
                {
                    _onCommitText(ch.ToString());
                }
                return true;
            }
            case WmKeyDown:
            {
                int vk = (int)(wParam & 0xFFFF);
                // Win11 TSF3 rule: never swallow VK_SHIFT so CN/EN IME toggle works natively
                if (vk == VkShift || vk == VkControl || vk == VkMenu) return false;
                if (TryDispatchLogicalKey(vk)) return true;
                return false;
            }
            case WmKeyUp:
                return false;
            case WmDestroy:
                ActiveSinks.TryRemove(hwnd, out _);
                return false;
            default:
                return false;
        }
    }

    private bool TryDispatchLogicalKey(int vk)
    {
        bool ctrl = (GetKeyState(VkControl) & 0x8000) != 0;
        bool shift = (GetKeyState(VkShift) & 0x8000) != 0;
        bool alt = (GetKeyState(VkMenu) & 0x8000) != 0;

        if (ctrl && !alt)
        {
            string? shortcut = vk switch
            {
                'A' => "select_all",
                'C' => "copy",
                'X' => "cut",
                'V' => "paste",
                'Z' => shift ? "redo" : "undo",
                'Y' => "redo",
                _ => null
            };
            if (shortcut is not null)
            {
                _onLogicalKey(shortcut, null);
                return true;
            }
        }

        string? keyName = vk switch
        {
            VkBack => "backspace",
            VkDelete => "delete",
            VkReturn => "enter",
            VkTab => "tab",
            VkEscape => "esc",
            VkLeft => "left",
            VkRight => "right",
            VkUp => "up",
            VkDown => "down",
            VkHome => "home",
            VkEnd => "end",
            VkPageUp => "page_up",
            VkPageDown => "page_down",
            _ => null
        };
        if (keyName is null) return false;

        List<string>? mods = null;
        if (shift || ctrl || alt)
        {
            mods = [];
            if (shift) mods.Add("shift");
            if (ctrl) mods.Add("ctrl");
            if (alt) mods.Add("alt");
        }
        _onLogicalKey(keyName, mods?.ToArray());
        return true;
    }

    private static string ReadImeResultString(nint hwnd)
    {
        nint hImc = ImmGetContext(hwnd);
        if (hImc == 0) return string.Empty;
        try
        {
            int byteLen = ImmGetCompositionStringW(hImc, GcsResultStr, null, 0);
            if (byteLen <= 0 || byteLen > 65536) return string.Empty;
            int charLen = byteLen / 2;
            Span<char> buf = charLen <= 512 ? stackalloc char[charLen] : new char[charLen];
            fixed (char* ptr = buf)
            {
                int read = ImmGetCompositionStringW(hImc, GcsResultStr, ptr, (uint)byteLen);
                if (read <= 0) return string.Empty;
                return new string(buf[..(read / 2)]);
            }
        }
        finally
        {
            ImmReleaseContext(hwnd, hImc);
        }
    }
}
