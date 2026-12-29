using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;

namespace Coval.App;

/// <summary>
/// PublishTrimmed-safe Win32/TSF3 1x1 child IME sink window (CovalImeSinkWnd).
/// Uses [LibraryImport] + [UnmanagedCallersOnly] with zero reflection or managed delegates.
/// Enforces Win11 TSF3 rules: explicit IACE_DEFAULT IMM32 context association, deferred focus handoff
/// after DesktopWindowXamlSource pointer press/release, MoveWindow + IMR_QUERYCHARPOSITION +
/// ImmSetCompositionWindow/ImmSetCandidateWindow, VK_SHIFT/VK_PROCESSKEY pass-through, and GCS_RESULTSTR returning 0.
/// </summary>
internal sealed unsafe partial class WinCastImeSink : IDisposable
{
    private const uint WsChild = 0x40000000;
    private const uint WsVisible = 0x10000000;
    private const uint WsClipSiblings = 0x04000000;
    private const uint WmDestroy = 0x0002;
    private const uint WmSetFocus = 0x0007;
    private const uint WmKeyDown = 0x0100;
    private const uint WmKeyUp = 0x0101;
    private const uint WmChar = 0x0102;
    private const uint WmImeStartComposition = 0x010D;
    private const uint WmImeComposition = 0x010F;
    private const uint WmImeSetContext = 0x0281;
    private const uint WmImeRequest = 0x0288;
    private const uint ImrQueryCharPosition = 0x0006;
    private const uint GcsResultStr = 0x0800;
    private const uint IaceDefault = 0x0010;
    private const uint IscShowUiAll = 0xC000000F;
    private const uint CfsPoint = 0x0002;
    private const uint CfsCandidatePos = 0x0040;

    private const int VkBack = 0x08, VkTab = 0x09, VkReturn = 0x0D, VkEscape = 0x1B;
    private const int VkShift = 0x10, VkControl = 0x11, VkMenu = 0x12, VkDelete = 0x2E;
    private const int VkPageUp = 0x21, VkPageDown = 0x22, VkEnd = 0x23, VkHome = 0x24;
    private const int VkLeft = 0x25, VkUp = 0x26, VkRight = 0x27, VkDown = 0x28;

    private static readonly ConcurrentDictionary<nint, WinCastImeSink> ActiveSinks = new();
    private static readonly object ClassRegLock = new();
    private static bool _classRegistered;
    private const string WindowClassName = "CovalImeSinkWnd";

    private readonly nint _parentHwnd;
    private readonly Action<string> _onCommitText;
    private readonly Action<string, string[]?> _onLogicalKey;
    private readonly DispatcherQueue? _dispatcher;
    private nint _imeHwnd;
    private int _anchorX = 40;
    private int _anchorY = 40;
    private char _pendingHighSurrogate;
    private int _disposed;

    [StructLayout(LayoutKind.Sequential)]
    private struct PointStruct { public int X; public int Y; }

    [StructLayout(LayoutKind.Sequential)]
    private struct RectStruct { public int Left; public int Top; public int Right; public int Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    private struct CompositionForm { public uint dwStyle; public PointStruct ptCurrentPos; public RectStruct rcArea; }

    [StructLayout(LayoutKind.Sequential)]
    private struct CandidateForm { public uint dwIndex; public uint dwStyle; public PointStruct ptCurrentPos; public RectStruct rcArea; }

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
    private static partial nint GetFocus();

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
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ImmAssociateContextEx(nint hWnd, nint hImc, uint dwFlags);

    [LibraryImport("imm32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ImmSetCompositionWindow(nint hImc, ref CompositionForm lpCompForm);

    [LibraryImport("imm32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ImmSetCandidateWindow(nint hImc, ref CandidateForm lpCandidate);

    [LibraryImport("imm32.dll")]
    private static partial int ImmGetCompositionStringW(nint hImc, uint dwIndex, void* lpBuf, uint dwBufLen);

    public WinCastImeSink(nint parentHwnd, Action<string> onCommitText, Action<string, string[]?> onLogicalKey, DispatcherQueue? dispatcher = null)
    {
        _parentHwnd = parentHwnd;
        _onCommitText = onCommitText;
        _onLogicalKey = onLogicalKey;
        _dispatcher = dispatcher;
        EnsureWindowClassRegistered();
        nint hInst = GetModuleHandleW(null);
        _imeHwnd = CreateWindowExW(0, WindowClassName, string.Empty, WsChild | WsVisible | WsClipSiblings, _anchorX, _anchorY, 1, 1, parentHwnd, 0, hInst, 0);
        if (_imeHwnd != 0)
        {
            ActiveSinks[_imeHwnd] = this;
            ImmAssociateContextEx(_imeHwnd, 0, IaceDefault);
            UpdateImeWindowPosition(_imeHwnd);
        }
    }

    public bool IsReady => Volatile.Read(ref _imeHwnd) != 0 && Volatile.Read(ref _disposed) == 0;

    public void UpdateAnchorAndFocus(int clientX, int clientY, bool acquireFocus = true)
    {
        nint hwnd = Volatile.Read(ref _imeHwnd);
        if (Volatile.Read(ref _disposed) != 0 || hwnd == 0) return;
        _anchorX = Math.Max(4, clientX);
        _anchorY = Math.Max(4, clientY);
        MoveWindow(hwnd, _anchorX, _anchorY, 1, 1, false);
        UpdateImeWindowPosition(hwnd);
        if (acquireFocus)
        {
            AcquireFocusIfParentActive();
            ScheduleDeferredFocus();
        }
    }

    public void ScheduleDeferredFocus()
    {
        if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _imeHwnd) == 0) return;
        if (_dispatcher is not null) _dispatcher.TryEnqueue(DispatcherQueuePriority.Low, AcquireFocusIfParentActive);
        else AcquireFocusIfParentActive();
    }

    public void AcquireFocusIfParentActive()
    {
        nint hwnd = Volatile.Read(ref _imeHwnd);
        if (Volatile.Read(ref _disposed) != 0 || hwnd == 0) return;
        if (GetForegroundWindow() == _parentHwnd && GetFocus() != hwnd) SetFocus(hwnd);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        nint hwnd = Interlocked.Exchange(ref _imeHwnd, 0);
        if (hwnd != 0)
        {
            ActiveSinks.TryRemove(hwnd, out _);
            if (_dispatcher is not null && !_dispatcher.HasThreadAccess)
            {
                if (!_dispatcher.TryEnqueue(() => DestroyWindow(hwnd))) PostMessageW(hwnd, 0x0010, 0, 0);
            }
            else if (!DestroyWindow(hwnd))
            {
                PostMessageW(hwnd, 0x0010, 0, 0);
            }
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
            case WmSetFocus:
                EnsureDefaultImeContext(hwnd);
                UpdateImeWindowPosition(hwnd);
                return false;
            case WmImeSetContext:
                result = DefWindowProcW(hwnd, msg, wParam, wParam != 0 ? (nint)((nuint)lParam | IscShowUiAll) : lParam);
                return true;
            case WmImeStartComposition:
                UpdateImeWindowPosition(hwnd);
                return false;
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
                // Win11 TSF3 rule: never swallow modifiers, Win key, or VK_PROCESSKEY
                if (Coval.Core.Protocol.ImeKeyMap.IsImePassThroughVk(vk)) return false;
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

    private static void EnsureDefaultImeContext(nint hwnd)
    {
        nint hImc = ImmGetContext(hwnd);
        if (hImc == 0) ImmAssociateContextEx(hwnd, 0, IaceDefault);
        else ImmReleaseContext(hwnd, hImc);
    }

    private static void UpdateImeWindowPosition(nint hwnd)
    {
        nint hImc = ImmGetContext(hwnd);
        if (hImc == 0) return;
        try
        {
            var pt = new PointStruct { X = 0, Y = 0 };
            var comp = new CompositionForm { dwStyle = CfsPoint, ptCurrentPos = pt };
            ImmSetCompositionWindow(hImc, ref comp);
            var cand = new CandidateForm { dwIndex = 0, dwStyle = CfsCandidatePos, ptCurrentPos = pt };
            ImmSetCandidateWindow(hImc, ref cand);
        }
        finally { ImmReleaseContext(hwnd, hImc); }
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

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PostMessageW(nint hWnd, uint msg, nuint wParam, nint lParam);
}
