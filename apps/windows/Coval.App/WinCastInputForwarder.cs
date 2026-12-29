using System.Runtime.InteropServices;
using Coval.Core.Protocol;
using Microsoft.UI.Xaml;
using WinRT.Interop;

namespace Coval.App;

/// <summary>
/// 100% PublishTrimmed-safe remote input forwarder using pure Win32 user32 P/Invoke
/// (GetCursorPos + ScreenToClient + GetClientRect + GetAsyncKeyState), with zero dependency
/// on trimmed WinUI PointerPoint/PointerPointProperties projections.
/// </summary>
internal static partial class WinCastInputForwarder
{
    private const int VkLbutton = 0x01;
    private const int VkRbutton = 0x02;

    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint { public int X; public int Y; }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect { public int Left; public int Top; public int Right; public int Bottom; }

    [LibraryImport("user32.dll")]
    private static partial short GetAsyncKeyState(int vKey);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetCursorPos(out NativePoint lpPoint);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ScreenToClient(nint hWnd, ref NativePoint lpPoint);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetClientRect(nint hWnd, out NativeRect lpRect);

    public static void Attach(
        Window window,
        FrameworkElement hitLayer,
        Phase2SynergyHub hub,
        string peerId,
        Func<(int Width, int Height)> getStreamSize,
        Action<int, int>? onVideoClicked = null,
        Action? onPointerFocusRestore = null)
    {
        nint hwnd = WindowNative.GetWindowHandle(window);
        bool leftDown = false;
        long lastMoveMs = 0;

        bool TryNormalizeCursor(out float nx, out float ny, out int clientX, out int clientY)
        {
            nx = 0f; ny = 0f; clientX = 0; clientY = 0;
            if (hwnd == 0 || !GetCursorPos(out NativePoint pt) || !ScreenToClient(hwnd, ref pt) || !GetClientRect(hwnd, out NativeRect rc))
                return false;
            double viewW = rc.Right - rc.Left;
            double viewH = rc.Bottom - rc.Top;
            var (sw, sh) = getStreamSize();
            if (viewW <= 1 || viewH <= 1 || sw <= 0 || sh <= 0) return false;

            double scale = Math.Min(viewW / sw, viewH / sh);
            double drawW = sw * scale;
            double drawH = sh * scale;
            double offX = (viewW - drawW) * 0.5;
            double offY = (viewH - drawH) * 0.5;

            double px = pt.X - offX;
            double py = pt.Y - offY;
            if (px < 0 || py < 0 || px > drawW || py > drawH) return false;
            clientX = pt.X; clientY = pt.Y;
            nx = (float)Math.Clamp(px / drawW, 0.0, 1.0);
            ny = (float)Math.Clamp(py / drawH, 0.0, 1.0);
            return true;
        }

        hitLayer.PointerPressed += (_, e) =>
        {
            try
            {
                if (!TryNormalizeCursor(out float nx, out float ny, out int cx, out int cy)) return;
                if ((GetAsyncKeyState(VkRbutton) & 0x8000) != 0)
                {
                    _ = hub.SendInputEventAsync(peerId, new InputEventPayload("mouse_btn", Code: 2, Down: false, X: nx, Y: ny, CoordSpace: "norm"));
                    e.Handled = true;
                    return;
                }
                if ((GetAsyncKeyState(VkLbutton) & 0x8000) == 0) return;
                leftDown = true;
                onVideoClicked?.Invoke(cx, cy);
                try { hitLayer.CapturePointer(e.Pointer); } catch { }
                _ = hub.SendInputEventAsync(peerId, new InputEventPayload("mouse_btn", Code: 1, Down: true, X: nx, Y: ny, CoordSpace: "norm"));
                e.Handled = true;
            }
            catch (Exception ex)
            {
                Phase3MediaUiHelper.LogDiag($"Input PointerPressed EX: {ex.GetType().Name}: {ex.Message}");
            }
        };

        hitLayer.PointerMoved += (_, _) =>
        {
            if (!leftDown) return;
            try
            {
                long now = Environment.TickCount64;
                if (now - lastMoveMs < 16) return;
                lastMoveMs = now;
                if (!TryNormalizeCursor(out float nx, out float ny, out int _, out int _)) return;
                _ = hub.SendInputEventAsync(peerId, new InputEventPayload("mouse_abs", X: nx, Y: ny, CoordSpace: "norm"));
            }
            catch { }
        };

        void CancelLeftDrag(Microsoft.UI.Xaml.Input.Pointer? pointer = null)
        {
            if (!leftDown) return;
            leftDown = false;
            try
            {
                if (pointer is not null)
                {
                    try { hitLayer.ReleasePointerCapture(pointer); } catch { }
                }
                _ = hub.SendInputEventAsync(peerId, new InputEventPayload("release_all"));
            }
            catch { }
        }

        hitLayer.PointerReleased += (_, e) =>
        {
            if (!leftDown) return;
            leftDown = false;
            try
            {
                try { hitLayer.ReleasePointerCapture(e.Pointer); } catch { }
                if (TryNormalizeCursor(out float nx, out float ny, out int _, out int _))
                    _ = hub.SendInputEventAsync(peerId, new InputEventPayload("mouse_btn", Code: 1, Down: false, X: nx, Y: ny, CoordSpace: "norm"));
                else
                    _ = hub.SendInputEventAsync(peerId, new InputEventPayload("mouse_btn", Code: 1, Down: false));
                e.Handled = true;
                onPointerFocusRestore?.Invoke();
            }
            catch { }
        };

        hitLayer.PointerCanceled += (_, e) => CancelLeftDrag(e.Pointer);
        hitLayer.PointerCaptureLost += (_, e) => CancelLeftDrag(e.Pointer);
        window.Closed += (_, _) => CancelLeftDrag();
    }
}
