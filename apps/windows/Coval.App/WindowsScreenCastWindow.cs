using System.Collections.Concurrent;
using System.Runtime.InteropServices.WindowsRuntime;
using Coval.Core.Media;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Graphics;
using Windows.Media.Core;
using Windows.Media.MediaProperties;
using Windows.Media.Playback;

namespace Coval.App;

/// <summary>
/// Live hardware-accelerated HEVC / H.264 screen cast viewer on Windows using WinUI 3
/// MediaPlayerElement + Windows.Media.Core.MediaStreamSource (zero reflection, PublishTrimmed safe).
/// Automatically sizes to realistic phone proportions and supports both embedded and standalone views.
/// </summary>
internal sealed class WindowsScreenCastWindow
{
    private readonly string _peerName;
    private readonly ConcurrentQueue<CvmdVideoFrame> _queue = new();
    private readonly SemaphoreSlim _frameSignal = new(0);
    private readonly DispatcherQueue _dispatcher;

    private Window? _window;
    private MediaPlayer? _player;
    private MediaStreamSource? _streamSource;
    private byte[]? _lastCsd;
    private long _baseCaptureUs = -1;
    private volatile bool _closed;

    public bool IsClosed => _closed;

    public WindowsScreenCastWindow(string peerName, DispatcherQueue dispatcher)
    {
        _peerName = peerName;
        _dispatcher = dispatcher;
    }

    public void ShowAndInitialize(int width, int height, byte codecFlag)
    {
        _dispatcher.TryEnqueue(() =>
        {
            if (_window is not null)
            {
                _window.Activate();
                return;
            }

            uint w = (uint)Math.Clamp(width <= 0 ? 1080 : width, 320, 4096);
            uint h = (uint)Math.Clamp(height <= 0 ? 2400 : height, 320, 4096);
            VideoEncodingProperties props = codecFlag == CvmdStreamProtocol.CodecHevc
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
            _player = player;

            var element = new MediaPlayerElement
            {
                AreTransportControlsEnabled = false,
                AutoPlay = true,
                Stretch = Microsoft.UI.Xaml.Media.Stretch.Uniform
            };
            element.SetMediaPlayer(player);

            string codecLabel = codecFlag == CvmdStreamProtocol.CodecHevc ? "HEVC" : "H.264";
            var win = new Window
            {
                Title = $"屏幕共享 · {_peerName} ({codecLabel})",
                Content = element
            };
            bool isPortrait = h >= w;
            int winW = isPortrait ? 410 : 880;
            int winH = isPortrait ? 840 : 520;
            try { win.AppWindow.Resize(new SizeInt32(winW, winH)); } catch { }
            win.Closed += (_, _) => CloseInternal();
            _window = win;
            win.Activate();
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
        _streamSource = null;
        _window = null;
    }
}
