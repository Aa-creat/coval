using System.Collections.Concurrent;
using System.Runtime.InteropServices.WindowsRuntime;
using Coval.Core.Media;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.Graphics;
using Windows.Media.Core;
using Windows.Media.MediaProperties;
using Windows.Media.Playback;

namespace Coval.App;

/// <summary>
/// Dedicated per-device live hardware-accelerated HEVC / H.264 screen cast window on Windows.
/// Opens immediately when a remote phone/tablet starts casting, sized to realistic phone proportions.
/// </summary>
internal sealed class WindowsScreenCastWindow
{
    private readonly string _peerName;
    private readonly ConcurrentQueue<CvmdVideoFrame> _queue = new();
    private readonly SemaphoreSlim _frameSignal = new(0);
    private readonly DispatcherQueue _dispatcher;

    private Window? _window;
    private MediaPlayer? _player;
    private MediaPlayerElement? _playerElement;
    private TextBlock? _statusText;
    private MediaStreamSource? _streamSource;
    private byte[]? _lastCsd;
    private long _baseCaptureUs = -1;
    private bool _pipelineStarted;
    private volatile bool _closed;

    public bool IsClosed => _closed;

    public WindowsScreenCastWindow(string peerName, DispatcherQueue dispatcher)
    {
        _peerName = peerName;
        _dispatcher = dispatcher;
    }

    public void OpenPlaceholderWindow()
    {
        _dispatcher.TryEnqueue(() =>
        {
            if (_window is not null)
            {
                _window.Activate();
                return;
            }

            var root = new Grid
            {
                Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 14, 17, 23))
            };
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _playerElement = new MediaPlayerElement
            {
                AreTransportControlsEnabled = false,
                AutoPlay = true,
                Stretch = Stretch.Uniform
            };
            Grid.SetRow(_playerElement, 0);
            root.Children.Add(_playerElement);

            _statusText = new TextBlock
            {
                Text = $"正在接收「{_peerName}」画面…",
                FontSize = 12,
                TextWrapping = TextWrapping.Wrap,
                Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(220, 226, 232, 240))
            };
            var statusBar = new Border
            {
                Padding = new Thickness(12, 6, 12, 6),
                Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 22, 27, 34)),
                Child = _statusText
            };
            Grid.SetRow(statusBar, 1);
            root.Children.Add(statusBar);

            var win = new Window
            {
                Title = $"屏幕共享 · {_peerName}",
                Content = root
            };
            try { win.AppWindow.Resize(new SizeInt32(410, 840)); } catch { }
            win.Closed += (_, _) => CloseInternal();
            _window = win;
            win.Activate();
        });
    }

    public void StartDecodePipeline(int width, int height, byte codecFlag)
    {
        _dispatcher.TryEnqueue(() =>
        {
            if (_closed || _pipelineStarted) return;
            if (_window is null) OpenPlaceholderWindow();
            if (_playerElement is null) return;
            _pipelineStarted = true;

            uint w = (uint)Math.Clamp(width <= 0 ? 1080 : width, 320, 4096);
            uint h = (uint)Math.Clamp(height <= 0 ? 2400 : height, 320, 4096);
            bool isHevc = codecFlag == CvmdStreamProtocol.CodecHevc;
            string codecLabel = isHevc ? "HEVC" : "H.264";

            VideoEncodingProperties props = isHevc
                ? VideoEncodingProperties.CreateHevc()
                : VideoEncodingProperties.CreateH264();
            props.Width = w;
            props.Height = h;
            props.FrameRate.Numerator = 60;
            props.FrameRate.Denominator = 1;

            var desc = new VideoStreamDescriptor(props);
            var mss = new MediaStreamSource(desc)
            {
                IsLive = true,
                BufferTime = TimeSpan.Zero,
                CanSeek = false
            };
            mss.Starting += (_, args) => args.Request.SetActualStartPosition(TimeSpan.Zero);
            mss.SampleRequested += OnSampleRequested;
            _streamSource = mss;

            var player = new MediaPlayer
            {
                AutoPlay = true,
                RealTimePlayback = true,
                Source = MediaSource.CreateFromMediaStreamSource(mss)
            };
            player.MediaFailed += (_, args) =>
            {
                _dispatcher.TryEnqueue(() =>
                {
                    if (_statusText is null) return;
                    _statusText.Text = isHevc
                        ? "当前电脑缺少系统 HEVC 解码扩展，请在发送端切为 H.264 或在微软商店安装 HEVC 视频扩展"
                        : $"画面解码失败：{args.ErrorMessage}";
                });
            };
            _player = player;
            _playerElement.SetMediaPlayer(player);

            if (_window is not null)
            {
                _window.Title = $"屏幕共享 · {_peerName} ({codecLabel})";
                bool isPortrait = h >= w;
                int winW = isPortrait ? 410 : 880;
                int winH = isPortrait ? 840 : 520;
                try { _window.AppWindow.Resize(new SizeInt32(winW, winH)); } catch { }
            }
            if (_statusText is not null)
            {
                _statusText.Text = $"{_peerName} · {codecLabel} · {w}×{h}";
            }
        });
    }

    public void EnqueueFrame(CvmdVideoFrame frame)
    {
        if (_closed) return;
        if ((frame.Flags & MediaFragmentFlags.CodecCsd) != 0)
        {
            _lastCsd = frame.Payload;
            return;
        }

        while (_queue.Count >= 6)
        {
            if (_queue.TryDequeue(out CvmdVideoFrame dropped) && (dropped.Flags & MediaFragmentFlags.KeyframeIdr) != 0)
            {
                break;
            }
        }
        _queue.Enqueue(frame);
        _frameSignal.Release();
    }

    public void Close()
    {
        _dispatcher.TryEnqueue(() =>
        {
            CloseInternal();
            try { _window?.Close(); } catch { }
        });
    }

    private async void OnSampleRequested(MediaStreamSource sender, MediaStreamSourceSampleRequestedEventArgs args)
    {
        MediaStreamSourceSampleRequest request = args.Request;
        MediaStreamSourceSampleRequestDeferral deferral = request.GetDeferral();
        try
        {
            while (!_closed)
            {
                if (_queue.TryDequeue(out CvmdVideoFrame frame))
                {
                    if (_baseCaptureUs < 0) _baseCaptureUs = frame.CaptureMonoUs;
                    long relUs = Math.Max(0, frame.CaptureMonoUs - _baseCaptureUs);
                    byte[] sampleBytes = BuildSampleBytes(frame);
                    MediaStreamSample sample = MediaStreamSample.CreateFromBuffer(
                        sampleBytes.AsBuffer(),
                        TimeSpan.FromTicks(relUs * 10));
                    sample.KeyFrame = (frame.Flags & MediaFragmentFlags.KeyframeIdr) != 0;
                    request.Sample = sample;
                    return;
                }
                bool signaled = await _frameSignal.WaitAsync(150).ConfigureAwait(false);
                if (!signaled && _closed) break;
            }
            request.Sample = null;
        }
        catch
        {
            request.Sample = null;
        }
        finally
        {
            deferral.Complete();
        }
    }

    private byte[] BuildSampleBytes(CvmdVideoFrame frame)
    {
        if ((frame.Flags & MediaFragmentFlags.KeyframeIdr) != 0 && _lastCsd is { Length: > 0 } csd)
        {
            byte[] combined = new byte[csd.Length + frame.Payload.Length];
            csd.CopyTo(combined, 0);
            frame.Payload.CopyTo(combined, csd.Length);
            return combined;
        }
        return frame.Payload;
    }

    private void CloseInternal()
    {
        if (_closed) return;
        _closed = true;
        try { _frameSignal.Release(); } catch { }
        try { _player?.Pause(); _player?.Dispose(); } catch { }
        _player = null;
        _playerElement = null;
        _statusText = null;
        _streamSource = null;
        _window = null;
    }
}
