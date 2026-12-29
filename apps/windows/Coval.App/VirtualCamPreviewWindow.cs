using System.Runtime.InteropServices.WindowsRuntime;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Graphics;

namespace Coval.App;

/// <summary>
/// Live NV12 -> BGRA preview window for incoming Android virtual camera frames on Windows.
/// </summary>
internal sealed class VirtualCamPreviewWindow
{
    private readonly DispatcherQueue _dispatcher;
    private readonly Action _onUserClosed;
    private readonly Action<bool>? _onToggleLens;
    private Window? _window;
    private Image? _image;
    private TextBlock? _statusText;
    private Button? _lensBtn;
    private bool _useFront;
    private WriteableBitmap? _bitmap;
    private byte[]? _bgraBuf;
    private int _bmpW;
    private int _bmpH;
    private int _renderBusy;
    private volatile bool _closed;

    public VirtualCamPreviewWindow(
        DispatcherQueue dispatcher,
        string peerName,
        Action onUserClosed,
        Action<bool>? onToggleLens = null,
        bool initialUseFront = false)
    {
        _dispatcher = dispatcher;
        _onUserClosed = onUserClosed;
        _onToggleLens = onToggleLens;
        _useFront = initialUseFront;
        _dispatcher.TryEnqueue(() => OpenOnUi(peerName));
    }

    public void SetFacing(bool useFront)
    {
        _useFront = useFront;
        _dispatcher.TryEnqueue(() =>
        {
            if (_lensBtn is not null) _lensBtn.Content = _useFront ? "切换后置镜头" : "切换前置镜头";
        });
    }

    private void OpenOnUi(string peerName)
    {
        if (_closed || _window is not null) return;
        var root = new Grid
        {
            RequestedTheme = ElementTheme.Dark,
            Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 14, 17, 23))
        };
        _image = new Image { Stretch = Stretch.Uniform, HorizontalAlignment = HorizontalAlignment.Stretch, VerticalAlignment = VerticalAlignment.Stretch };
        root.Children.Add(_image);
        _statusText = new TextBlock
        {
            Text = $"正在等待「{peerName}」摄像头画面…",
            FontSize = 13,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(220, 226, 232, 240))
        };
        root.Children.Add(_statusText);
        if (_onToggleLens is not null)
        {
            _lensBtn = new Button
            {
                Content = _useFront ? "切换后置镜头" : "切换前置镜头",
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(12),
                CornerRadius = new CornerRadius(8)
            };
            _lensBtn.Click += (_, _) =>
            {
                _useFront = !_useFront;
                if (_lensBtn is not null) _lensBtn.Content = _useFront ? "切换后置镜头" : "切换前置镜头";
                _onToggleLens(_useFront);
            };
            root.Children.Add(_lensBtn);
        }

        var win = new Window { Title = $"虚拟摄像头 · {peerName}", Content = root };
        try { win.AppWindow.Resize(new SizeInt32(720, 560)); } catch { }
        win.Closed += (_, _) =>
        {
            bool wasOpen = !_closed;
            _closed = true;
            _window = null;
            _image = null;
            _bitmap = null;
            if (wasOpen) _onUserClosed();
        };
        _window = win;
        win.Activate();
    }

    public void RenderNv12(ReadOnlySpan<byte> nv12, int width, int height)
    {
        if (_closed || width <= 0 || height <= 0 || (width & 1) != 0 || (height & 1) != 0) return;
        long ySize = (long)width * height;
        long minNv12 = ySize + (ySize >> 1);
        long neededLong = ySize * 4L;
        if (ySize <= 0 || neededLong > int.MaxValue || nv12.Length < minNv12) return;
        if (Interlocked.Exchange(ref _renderBusy, 1) != 0) return;
        bool queued = false;
        try
        {
            int needed = (int)neededLong;
            if (_bgraBuf is null || _bgraBuf.Length != needed) _bgraBuf = new byte[needed];
            ConvertNv12ToBgra(nv12, width, height, _bgraBuf);
            byte[] frameCopy = _bgraBuf;
            queued = _dispatcher.TryEnqueue(() =>
            {
                try
                {
                    if (_closed || _image is null) return;
                    if (_bitmap is null || _bmpW != width || _bmpH != height)
                    {
                        _bitmap = new WriteableBitmap(width, height);
                        _bmpW = width;
                        _bmpH = height;
                        _image.Source = _bitmap;
                    }
                    using Stream s = _bitmap.PixelBuffer.AsStream();
                    s.Seek(0, SeekOrigin.Begin);
                    s.Write(frameCopy, 0, needed);
                    _bitmap.Invalidate();
                    if (_statusText is not null) _statusText.Visibility = Visibility.Collapsed;
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _renderBusy, 0);
                }
            });
        }
        catch
        {
            queued = false;
        }
        finally
        {
            if (!queued) Interlocked.Exchange(ref _renderBusy, 0);
        }
    }

    public void Close()
    {
        _closed = true;
        _dispatcher.TryEnqueue(() => { Window? w = _window; _window = null; try { w?.Close(); } catch { } });
    }

    private static unsafe void ConvertNv12ToBgra(ReadOnlySpan<byte> nv12, int w, int h, byte[] bgra)
    {
        int ySize = w * h;
        fixed (byte* pSrc = nv12)
        fixed (byte* pDst = bgra)
        {
            for (int y = 0; y < h; y++)
            {
                byte* yRow = pSrc + y * w;
                byte* uvRow = pSrc + ySize + (y >> 1) * w;
                byte* dst = pDst + y * w * 4;
                for (int x = 0; x < w; x++)
                {
                    int c = yRow[x] - 16;
                    if (c < 0) c = 0;
                    c *= 298;
                    int uvOff = x & ~1;
                    int u = uvRow[uvOff] - 128;
                    int v = uvRow[uvOff + 1] - 128;
                    int r = (c + 409 * v + 128) >> 8;
                    int g = (c - 100 * u - 208 * v + 128) >> 8;
                    int b = (c + 516 * u + 128) >> 8;
                    dst[0] = (byte)(b < 0 ? 0 : b > 255 ? 255 : b);
                    dst[1] = (byte)(g < 0 ? 0 : g > 255 ? 255 : g);
                    dst[2] = (byte)(r < 0 ? 0 : r > 255 ? 255 : r);
                    dst[3] = 255;
                    dst += 4;
                }
            }
        }
    }
}
