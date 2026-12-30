using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using Coval.Core.Media;
using Coval.Core.Protocol;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.Graphics;
using Windows.Media.Core;
using Windows.Media.MediaProperties;
using Windows.Media.Playback;

namespace Coval.App;

/// <summary>
/// Dedicated per-device live hardware-accelerated HEVC / H.264 screen cast window on Windows.
/// Sizes proportionally to projected screen dimensions (landscape stays landscape, capped to receiver screen),
/// with settings tucked behind a left-edge '>' floating overlay drawer.
/// </summary>
internal sealed partial class WindowsScreenCastWindow
{
    [LibraryImport("user32.dll")]
    private static partial int GetSystemMetrics(int nIndex);
    private readonly Phase2SynergyHub _hub;
    private readonly string _peerId;
    private readonly string _peerName;
    private readonly ConcurrentQueue<CvmdVideoFrame> _queue = new();
    private readonly SemaphoreSlim _frameSignal = new(0);
    private CancellationTokenSource? _sampleCts = new();
    private readonly DispatcherQueue _dispatcher;

    private Window? _window;
    private Grid? _rootGrid;
    private MediaPlayer? _player;
    private MediaPlayerElement? _playerElement;
    private TextBlock? _metaText;
    private TextBlock? _errorBanner;
    private TextBlock? _bitrateLabel;
    private Slider? _bitrateSlider;
    private Button? _recBitrateBtn;
    private Button? _edgeHandleBtn;
    private Grid? _scrimOverlay;
    private Border? _floatingDrawer;
    private MediaStreamSource? _streamSource;
    private byte[]? _lastCsd;
    private long _startSwTicks = -1;
    private long _lastPtsUs = -1;
    private int _streamWidth;
    private int _streamHeight;
    private byte _codecFlag;
    private bool _pipelineStarted;
    private bool _gotFirstKeyframe;
    private bool _suppressSliderSend;
    private bool _drawerOpen;
    private WinCastImeSink? _imeSink;
    private long _lastSliderSendMonoMs, _lastSampleErrLogMonoMs;
    private int _suppressedSampleErrs;
    private volatile bool _closed;

    public bool IsClosed => _closed;

    public WindowsScreenCastWindow(Phase2SynergyHub hub, string peerId, string peerName, DispatcherQueue dispatcher)
    {
        _hub = hub;
        _peerId = peerId;
        _peerName = peerName;
        _dispatcher = dispatcher;
    }

    public static double ComputeRecommendedBitrateMbps(int width, int height, byte codecFlag)
    {
        double mp = Math.Max(320, width) * (double)Math.Max(320, height) / 1_000_000.0;
        double mbpsPerMp = codecFlag switch
        {
            CvmdStreamProtocol.CodecAv1 => 2.3,
            CvmdStreamProtocol.CodecHevc => 2.9,
            _ => 3.8
        };
        double raw = Math.Clamp(mp * mbpsPerMp, 1.5, 50.0);
        return Math.Clamp(Math.Round(raw * 2.0) / 2.0, 1.5, 50.0);
    }

    public void FocusWindow() => _dispatcher.TryEnqueue(() => { if (!_closed) _window?.Activate(); });

    public void CacheCsd(byte[] csd) => _lastCsd = csd;

    public void ReopenWindow()
    {
        _dispatcher.TryEnqueue(() =>
        {
            _closed = false; while (_frameSignal.CurrentCount > 0) _frameSignal.Wait(0); _sampleCts?.Dispose(); _sampleCts = new CancellationTokenSource();
            _pipelineStarted = false;
            _gotFirstKeyframe = false;
            _startSwTicks = -1;
            _lastPtsUs = -1;
            OpenPlaceholderWindowOnUi();
            if (_streamWidth > 0 && _streamHeight > 0)
                StartDecodePipelineOnUi(_streamWidth, _streamHeight, _codecFlag);
        });
    }

    public void Close() => _dispatcher.TryEnqueue(() => { Window? win = _window; CloseInternal(); try { win?.Close(); } catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"CastWindow.Close EX: {ex.Message}"); } });

    public void OpenPlaceholderWindow()
    {
        _dispatcher.TryEnqueue(() =>
        {
            try
            {
                OpenPlaceholderWindowOnUi();
            }
            catch (Exception ex)
            {
                Phase3MediaUiHelper.LogDiag($"OpenPlaceholderWindow EX: {ex}");
            }
        });
    }

    private MediaPlayerElement CreatePlayerElement() =>
        new() { AreTransportControlsEnabled = false, AutoPlay = true, Stretch = Stretch.Uniform, HorizontalAlignment = HorizontalAlignment.Stretch, VerticalAlignment = VerticalAlignment.Stretch };

    private void OpenPlaceholderWindowOnUi()
    {
        if (_window is not null) { _window.Activate(); return; }
        var root = new Grid { RequestedTheme = ElementTheme.Dark, Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 14, 17, 23)) };
        _rootGrid = root;
        _playerElement = CreatePlayerElement();
        root.Children.Add(_playerElement);
        var inputHitLayer = new Border { Background = new SolidColorBrush(Windows.UI.Color.FromArgb(0, 0, 0, 0)), HorizontalAlignment = HorizontalAlignment.Stretch, VerticalAlignment = VerticalAlignment.Stretch };
        root.Children.Add(inputHitLayer);
        _errorBanner = new TextBlock { Text = $"正在接收「{_peerName}」画面…", FontSize = 13, TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Center, Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(220, 226, 232, 240)), HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(28) };
        root.Children.Add(_errorBanner);
        _edgeHandleBtn = new Button { Content = new FontIcon { Glyph = "\uE76C", FontSize = 14 }, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(4, 0, 0, 0), Padding = new Thickness(6, 16, 6, 16), CornerRadius = new CornerRadius(6, 14, 14, 6), Background = new SolidColorBrush(Windows.UI.Color.FromArgb(200, 30, 36, 46)), Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(245, 248, 250, 252)) };
        AutomationProperties.SetName(_edgeHandleBtn, "展开投屏设置抽屉"); _edgeHandleBtn.Click += (_, _) => SetDrawerOpen(true);
        root.Children.Add(_edgeHandleBtn);
        _scrimOverlay = new Grid { Background = new SolidColorBrush(Windows.UI.Color.FromArgb(95, 0, 0, 0)), Visibility = Visibility.Collapsed };
        _scrimOverlay.Tapped += (_, _) => SetDrawerOpen(false);
        root.Children.Add(_scrimOverlay);
        _floatingDrawer = BuildFloatingDrawer();
        root.Children.Add(_floatingDrawer);
        var win = new Window { Title = $"屏幕共享 · {_peerName}", Content = root };
        _imeSink?.Dispose();
        _imeSink = new WinCastImeSink(WinRT.Interop.WindowNative.GetWindowHandle(win), t => _ = _hub.SendImeControlAsync(_peerId, WinCastImeBridgeHelper.BuildImeCommitEnvelope(t)), (k, m) => _ = _hub.SendImeControlAsync(_peerId, WinCastImeBridgeHelper.BuildImeKeyEnvelope(k, m)), _dispatcher);
        WinCastInputForwarder.Attach(win, inputHitLayer, _hub, _peerId, () => (_streamWidth, _streamHeight), (cx, cy) => { if (!_drawerOpen) _imeSink?.UpdateAnchorAndFocus(cx, cy, true); }, () => { if (!_drawerOpen) _imeSink?.ScheduleDeferredFocus(); });
        ResizeToMonitorSpace(win, 1080, 2400);
        win.Closed += (_, _) => CloseInternal();
        _window = win;
        win.Activate();
    }

    private Border BuildFloatingDrawer()
    {
        var panel = new StackPanel { Spacing = 12, Width = 280 };

        var topRow = new Grid();
        topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var title = new TextBlock { Text = _peerName, FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
        Grid.SetColumn(title, 0);
        topRow.Children.Add(title);

        var collapseBtn = new Button { Content = new FontIcon { Glyph = "\uE76B", FontSize = 14 }, Padding = new Thickness(8, 6, 8, 6), CornerRadius = new CornerRadius(8) };
        AutomationProperties.SetName(collapseBtn, "收起投屏设置抽屉"); collapseBtn.Click += (_, _) => SetDrawerOpen(false);
        Grid.SetColumn(collapseBtn, 1);
        topRow.Children.Add(collapseBtn);
        panel.Children.Add(topRow);

        _metaText = new TextBlock { Text = "等待实时画面…", FontSize = 12, Opacity = 0.85 };
        panel.Children.Add(_metaText);

        panel.Children.Add(new TextBlock { Text = "分辨率", FontSize = 13 });
        var resRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        foreach (var (edge, label) in new[] { (0, "原生 1:1"), (1920, "1080p"), (1280, "720p") })
        {
            int capEdge = edge;
            var rb = new Button { Content = label, FontSize = 12, Padding = new Thickness(10, 5, 10, 5), CornerRadius = new CornerRadius(8) };
            rb.Click += async (_, _) => { try { await _hub.SendMediaSignalAsync(_peerId, new RtcSignalPayload("win-res", "telemetry", WindowId: $"res:{capEdge}")); } catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"CastWindow res EX: {ex.Message}"); } };
            resRow.Children.Add(rb);
        }
        panel.Children.Add(resRow);

        _bitrateLabel = new TextBlock { Text = "画面清晰度：6.0 Mbps", FontSize = 13 };
        _bitrateSlider = new Slider { Minimum = 1.5, Maximum = 50.0, StepFrequency = 0.5, Value = 6.0 };
        _bitrateSlider.ValueChanged += async (_, e) =>
        {
            try
            {
                if (_bitrateLabel is not null) _bitrateLabel.Text = $"画面清晰度：{e.NewValue:F1} Mbps";
                if (_suppressSliderSend) return;
                long now = Environment.TickCount64;
                if (now - _lastSliderSendMonoMs < 200) return;
                _lastSliderSendMonoMs = now;
                await SendRequestedBitrateAsync(e.NewValue);
            }
            catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"CastWindow bitrate slider EX: {ex.Message}"); }
        };
        panel.Children.Add(_bitrateLabel);
        panel.Children.Add(_bitrateSlider);

        _recBitrateBtn = new Button { Content = "应用自动推荐画质", HorizontalAlignment = HorizontalAlignment.Stretch, CornerRadius = new CornerRadius(8) };
        _recBitrateBtn.Click += async (_, _) =>
        {
            try
            {
                if (_streamWidth <= 0 || _streamHeight <= 0 || _bitrateSlider is null) return;
                double rec = ComputeRecommendedBitrateMbps(_streamWidth, _streamHeight, _codecFlag);
                _suppressSliderSend = true;
                _bitrateSlider.Value = rec;
                _suppressSliderSend = false;
                await SendRequestedBitrateAsync(rec);
            }
            catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"CastWindow rec bitrate EX: {ex.Message}"); }
        };
        panel.Children.Add(_recBitrateBtn);

        var closeBtn = new Button { Content = "关闭投屏窗口", HorizontalAlignment = HorizontalAlignment.Stretch, CornerRadius = new CornerRadius(8) };
        closeBtn.Click += async (_, _) => { try { await _hub.SendMediaSignalAsync(_peerId, new RtcSignalPayload("win-close", "stop")); } catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"CastWindow stop EX: {ex.Message}"); } Close(); };
        panel.Children.Add(closeBtn);

        return new Border
        {
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(12),
            Padding = new Thickness(16),
            CornerRadius = new CornerRadius(16),
            Background = new SolidColorBrush(Windows.UI.Color.FromArgb(242, 24, 29, 38)),
            BorderBrush = new SolidColorBrush(Windows.UI.Color.FromArgb(80, 148, 163, 184)),
            BorderThickness = new Thickness(1),
            Visibility = Visibility.Collapsed,
            Child = panel
        };
    }

    public void OnRemoteImeState(ImeStatePayload state) { if (state.Focused && !state.InputSensitive && !_drawerOpen && !IsClosed) _dispatcher.TryEnqueue(() => _imeSink?.AcquireFocusIfParentActive()); }
    private void SetDrawerOpen(bool open)
    {
        _drawerOpen = open;
        if (_floatingDrawer is not null) _floatingDrawer.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
        if (_scrimOverlay is not null) _scrimOverlay.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
        if (_edgeHandleBtn is not null) _edgeHandleBtn.Visibility = open ? Visibility.Collapsed : Visibility.Visible;
        if (!open) _imeSink?.ScheduleDeferredFocus();
    }

    private Task SendRequestedBitrateAsync(double mbps) =>
        _hub.SendMediaSignalAsync(_peerId, new RtcSignalPayload($"win-{_peerId[..Math.Min(8, _peerId.Length)]}", "telemetry", BitrateBps: (int)(mbps * 1_000_000))).AsTask();

    private static void ResizeToMonitorSpace(Window win, int contentW, int contentH)
    {
        try
        {
            int screenW = Math.Max(1280, GetSystemMetrics(0)); // SM_CXSCREEN
            int screenH = Math.Max(720, GetSystemMetrics(1));  // SM_CYSCREEN
            int maxW = (int)(screenW * 0.90);
            int maxH = (int)(screenH * 0.88);
            int targetW = Math.Max(360, contentW);
            int targetH = Math.Max(360, contentH);
            double scale = Math.Min(1.0, Math.Min((double)maxW / targetW, (double)maxH / targetH));
            int finalW = Math.Max(360, (int)Math.Round(targetW * scale));
            int finalH = Math.Max(360, (int)Math.Round(targetH * scale));
            win.AppWindow.Resize(new SizeInt32(finalW, finalH + 34));
        }
        catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"CastWindow ResizeToMonitorSpace EX: {ex.Message}"); }
    }

    public void StartDecodePipeline(int width, int height, byte codecFlag)
    {
        _dispatcher.TryEnqueue(() =>
        {
            try
            {
                StartDecodePipelineOnUi(width, height, codecFlag);
            }
            catch (Exception ex)
            {
                Phase3MediaUiHelper.LogDiag($"StartDecodePipeline EX: {ex}");
                if (_errorBanner is not null)
                {
                    _errorBanner.Visibility = Visibility.Visible;
                    _errorBanner.Text = $"解码管线初始化失败：{ex.Message}";
                }
            }
        });
    }

    private void StartDecodePipelineOnUi(int width, int height, byte codecFlag)
    {
        if (_closed) return;
        uint w = (uint)Math.Clamp(width <= 0 ? 1080 : width, 320, 8192);
        uint h = (uint)Math.Clamp(height <= 0 ? 2400 : height, 320, 8192);
        if (_pipelineStarted && _streamWidth == (int)w && _streamHeight == (int)h && _codecFlag == codecFlag) return;
        if (_window is null) OpenPlaceholderWindowOnUi();
        if (_playerElement is null) return;
        bool wasStarted = _pipelineStarted;
        bool wasLandscape = _streamWidth > _streamHeight;
        bool isLandscape = w > h;
        if (_pipelineStarted)
        {
            try { if (_streamSource is not null) _streamSource.SampleRequested -= OnSampleRequested; } catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"CastWindow detach mss EX: {ex.Message}"); }
            try { _playerElement.SetMediaPlayer(null); _player?.Pause(); if (_player is not null) _player.Source = null; _player?.Dispose(); } catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"CastWindow reset player EX: {ex.Message}"); }
            _player = null; _streamSource = null; while (_queue.TryDequeue(out _)) { } _gotFirstKeyframe = false; _startSwTicks = -1; _lastPtsUs = -1;
            if (_rootGrid is not null)
            {
                _rootGrid.Children.Remove(_playerElement);
                _playerElement = CreatePlayerElement();
                _rootGrid.Children.Insert(0, _playerElement);
            }
        }
        _pipelineStarted = true;
        _streamWidth = (int)w; _streamHeight = (int)h; _codecFlag = codecFlag;
            bool isHevc = codecFlag == CvmdStreamProtocol.CodecHevc;
            bool isAv1 = codecFlag == CvmdStreamProtocol.CodecAv1;
            string codecLabel = isHevc ? "HEVC" : isAv1 ? "AV1" : "H.264";

            VideoEncodingProperties props = isAv1
                ? new VideoEncodingProperties { Subtype = "AV01" }
                : (isHevc ? VideoEncodingProperties.CreateHevc() : VideoEncodingProperties.CreateH264());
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
                if (!ReferenceEquals(_player, player)) return;
                Phase3MediaUiHelper.LogDiag($"MediaFailed peer={_peerName} codec={codecLabel} err={args.Error} msg={args.ErrorMessage}");
                _dispatcher.TryEnqueue(() => { if (_errorBanner is null || !ReferenceEquals(_player, player)) return; _errorBanner.Visibility = Visibility.Visible; _errorBanner.Text = isAv1 ? "当前电脑缺少系统 AV1 解码扩展，请在微软商店安装 AV1 Video Extension 或切换编码格式" : (isHevc ? "当前电脑缺少系统 HEVC 解码扩展，请在发送端切为 H.264 或在微软商店安装 HEVC 视频扩展" : $"画面解码失败：{args.ErrorMessage}"); });
            };
            player.MediaOpened += (_, _) => { Phase3MediaUiHelper.LogDiag($"MediaOpened peer={_peerName} {codecLabel} {w}x{h}"); _dispatcher.TryEnqueue(() => { if (_errorBanner is not null && ReferenceEquals(_player, player)) _errorBanner.Visibility = Visibility.Collapsed; }); };
            _player = player;
            _playerElement.SetMediaPlayer(player);
            player.Play();
            if (_errorBanner is not null) _errorBanner.Visibility = Visibility.Collapsed;

            double recMbps = ComputeRecommendedBitrateMbps(_streamWidth, _streamHeight, codecFlag);
            if (_bitrateSlider is not null)
            {
                _suppressSliderSend = true;
                _bitrateSlider.Value = recMbps;
                _suppressSliderSend = false;
            }
            if (_recBitrateBtn is not null) _recBitrateBtn.Content = $"应用自动推荐画质（{recMbps:F1} Mbps）";
            if (_metaText is not null) _metaText.Text = $"实时流：{codecLabel} · {w}×{h}";
            if (_window is not null)
            {
                _window.Title = $"屏幕共享 · {_peerName} ({codecLabel} · {w}×{h})";
                if (!wasStarted || wasLandscape != isLandscape) ResizeToMonitorSpace(_window, (int)w, (int)h);
            }
    }

    public void EnqueueFrame(CvmdVideoFrame frame)
    {
        if (_closed) return;
        if ((frame.Flags & MediaFragmentFlags.CodecCsd) != 0)
        {
            _lastCsd = frame.Payload;
            return;
        }
        bool isKey = (frame.Flags & MediaFragmentFlags.KeyframeIdr) != 0;
        if (!_gotFirstKeyframe) { if (!isKey) return; _gotFirstKeyframe = true; }
        // Never drop individual P-frames (breaks HEVC/H.264 reference chain -> grey DecodingError!).
        // Only reset if queue grows beyond 30 frames and immediately request a PLI keyframe.
        if (_queue.Count >= 30)
        {
            while (_queue.TryDequeue(out _)) { }
            if (!isKey) { _gotFirstKeyframe = false; _ = _hub.SendMediaSignalAsync(_peerId, new RtcSignalPayload("win-pli", "pli")); return; }
        }
        _queue.Enqueue(frame);
        _frameSignal.Release();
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
                    long nowTicks = System.Diagnostics.Stopwatch.GetTimestamp();
                    if (_startSwTicks < 0) _startSwTicks = nowTicks;
                    long localUs = (nowTicks - _startSwTicks) * 1_000_000L / System.Diagnostics.Stopwatch.Frequency;
                    long ptsUs = _lastPtsUs < 0 ? 0L : Math.Max(_lastPtsUs + 1_000L, localUs);
                    _lastPtsUs = ptsUs;
                    byte[] sampleBytes = BuildSampleBytes(frame);
                    MediaStreamSample sample = MediaStreamSample.CreateFromBuffer(
                        sampleBytes.AsBuffer(),
                        TimeSpan.FromTicks(ptsUs * 10));
                    sample.Duration = TimeSpan.Zero;
                    sample.KeyFrame = (frame.Flags & MediaFragmentFlags.KeyframeIdr) != 0;
                    request.Sample = sample;
                    return;
                }
                CancellationToken waitToken = CancellationToken.None;
                try { waitToken = _sampleCts?.Token ?? CancellationToken.None; } catch (ObjectDisposedException) { break; }
                try { await _frameSignal.WaitAsync(waitToken).ConfigureAwait(false); } catch (OperationCanceledException) { break; } catch (ObjectDisposedException) { break; }
            }
            request.Sample = null;
        }
        catch (Exception ex) { long now = Environment.TickCount64, last = Interlocked.Read(ref _lastSampleErrLogMonoMs); if (now - last >= 1_000 && Interlocked.CompareExchange(ref _lastSampleErrLogMonoMs, now, last) == last) { int sup = Interlocked.Exchange(ref _suppressedSampleErrs, 0); Phase3MediaUiHelper.LogDiag($"CastWindow OnSampleRequested EX: {ex.Message} (suppressed={sup})"); } else { Interlocked.Increment(ref _suppressedSampleErrs); } request.Sample = null; }
        finally { deferral.Complete(); }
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
        _imeSink?.Dispose(); _imeSink = null; _ = _hub.SendImeControlAsync(_peerId, WinCastImeBridgeHelper.BuildImeResetEnvelope("window_closed"));
        try { _sampleCts?.Cancel(); } catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"CastWindow cancel EX: {ex.Message}"); }
        try { if (_streamSource is not null) _streamSource.SampleRequested -= OnSampleRequested; } catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"CastWindow close mss EX: {ex.Message}"); }
        try { _playerElement?.SetMediaPlayer(null); _player?.Pause(); if (_player is not null) _player.Source = null; _player?.Dispose(); } catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"CastWindow close player EX: {ex.Message}"); }
        _player = null; _playerElement = null; _rootGrid = null; _metaText = null; _errorBanner = null; _streamSource = null; _window = null;
    }
}
