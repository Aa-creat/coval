using System.Collections.Concurrent;
using Coval.Core.Media;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Coval.Platform.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Coval.App;

internal static class Phase3MediaUiHelper
{
    private static readonly ConcurrentDictionary<string, WindowsScreenCastWindow> ActiveViewers = new(StringComparer.Ordinal);
    private static readonly object SenderLock = new();
    private static WindowsScreenCastSender? _activeSender;
    private static string? _senderStatus;
    private static int _selectedMaxEdge = 0; // 0=原生, 1920=1080p, 1280=720p
    private static volatile bool _incomingAudioMuted;
    private static readonly SemaphoreSlim DeadmanWake = new(0, 1);
    private static readonly bool DiagEnabled = PowerAdaptivePolicy.IsDiagLoggingEnabled(Environment.GetEnvironmentVariable("COVAL_DIAG_LOG"));
    private static CancellationTokenSource? _deadmanCts;
    private static int _runtimeAttached;

    public static void LogDiag(string msg)
    {
        if (!DiagEnabled) return;
        try
        {
            string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "coval");
            Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "cvmd-diag.log"), $"[{DateTime.Now:HH:mm:ss.fff}] {msg}{Environment.NewLine}");
        }
        catch { }
    }

    public static bool IsIncomingAudioMuted => _incomingAudioMuted;

    public static bool HasActiveViewer(string peerId) => ActiveViewers.ContainsKey(peerId);
    public static void NotifyRemoteImeState(string peerId, ImeStatePayload state) { if (ActiveViewers.TryGetValue(peerId, out var v)) v.OnRemoteImeState(state); }

    public static (string PeerId, string PeerName)? GetActiveSenderTarget(Phase2SynergyHub hub)
    {
        WindowsScreenCastSender? s;
        lock (SenderLock) { s = _activeSender; }
        if (s is null || !s.IsRunning) return null;
        string name = hub.TrustStore.ListTrusted().FirstOrDefault(p => p.DeviceId == s.PeerId)?.DisplayName ?? s.PeerId[..Math.Min(8, s.PeerId.Length)];
        return (s.PeerId, name);
    }

    public static void StopActiveSender(Phase2SynergyHub hub)
    {
        StopLocalScreenCast();
        hub.TriggerUiRefresh();
    }

    public static void FocusViewer(string peerId)
    {
        if (ActiveViewers.TryGetValue(peerId, out var v))
        {
            if (v.IsClosed) v.ReopenWindow();
            else v.FocusWindow();
        }
    }

    public static async Task HandleIncomingCvmdStreamAsync(
        Phase2SynergyHub hub,
        LanTlsSessionTransport transport,
        string? peerDisplayName,
        CancellationToken ct)
    {
        string peerId = transport.PeerDeviceId;
        string titleName = string.IsNullOrWhiteSpace(peerDisplayName) ? peerId[..Math.Min(8, peerId.Length)] : peerDisplayName;
        LogDiag($"Incoming CVMD stream from {titleName} ({peerId[..Math.Min(8, peerId.Length)]})");
        var dq = hub.UiDispatcher;
        if (dq is null) { LogDiag("Incoming CVMD aborted: UiDispatcher is null"); return; }

        WindowsScreenCastWindow? viewer = null;
        int lastW = 0, lastH = 0;
        byte lastCodec = 0xFF;
        using var audioPlayer = new WindowsAudioPlaybackEngine { IsMuted = _incomingAudioMuted };
        try
        {
            while (!ct.IsCancellationRequested)
            {
                CvmdVideoFrame? frame = await CvmdStreamProtocol.ReadFrameAsync(transport.RawStream, ct).ConfigureAwait(false);
                if (frame is null) break;
                if (CvmdStreamProtocol.IsAudioFrame(frame.Value.Flags))
                {
                    audioPlayer.IsMuted = _incomingAudioMuted;
                    audioPlayer.EnqueuePcm16(frame.Value.Payload, frame.Value.Width, frame.Value.Height);
                    continue;
                }
                if (CvmdStreamProtocol.IsVirtualCamFrame(frame.Value.Flags))
                {
                    VirtualCamSessionController.IngestNv12Frame(
                        peerId, frame.Value.Width, frame.Value.Height, frame.Value.CaptureMonoUs, frame.Value.Payload, hub);
                    continue;
                }
                if (CvmdStreamProtocol.IsVirtualMicFrame(frame.Value.Flags))
                {
                    VirtualCamSessionController.IngestMicPcm(peerId, frame.Value.Width, frame.Value.Height, frame.Value.Payload);
                    continue;
                }
                if (viewer is null)
                {
                    viewer = ActiveViewers.AddOrUpdate(
                        peerId,
                        _ => new WindowsScreenCastWindow(hub, peerId, titleName, dq),
                        (_, old) => old.IsClosed ? new WindowsScreenCastWindow(hub, peerId, titleName, dq) : old);
                    viewer.OpenPlaceholderWindow();
                    hub.TriggerUiRefresh();
                }
                if (frame.Value.Width > 0 && frame.Value.Height > 0)
                {
                    byte codecFlag = CvmdStreamProtocol.GetCodecFlag(frame.Value.Flags);
                    if (frame.Value.Width != lastW || frame.Value.Height != lastH || codecFlag != lastCodec)
                    {
                        lastW = frame.Value.Width;
                        lastH = frame.Value.Height;
                        lastCodec = codecFlag;
                        LogDiag($"CVMD stream format ({titleName}): {lastW}x{lastH} flags=0x{frame.Value.Flags:X2} len={frame.Value.Payload.Length}");
                        viewer.StartDecodePipeline(lastW, lastH, codecFlag);
                    }
                }
                if (!viewer.IsClosed) viewer.EnqueueFrame(frame.Value);
                else if ((frame.Value.Flags & MediaFragmentFlags.CodecCsd) != 0) viewer.CacheCsd(frame.Value.Payload);
            }
        }
        catch (Exception ex)
        {
            LogDiag($"Incoming CVMD stream ended ({titleName}): {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            if (ActiveViewers.TryRemove(peerId, out var w)) w.Close();
            VirtualCamSessionController.OnPeerStreamEnded(peerId, hub);
            hub.TriggerUiRefresh();
        }
    }

    public static void AttachRuntime(Phase2SynergyHub hub)
    {
        if (Interlocked.Exchange(ref _runtimeAttached, 1) != 0) return;

        hub.MediaHub.RemoteInputReceived += (_, evt) =>
        {
            if (evt.Kind is "mouse_move" or "mouse_abs" or "mouse_btn" or "mouse_wheel" or "key_down" or "key_up")
                WindowsInputInjector.ApplyEvent(evt);
            if (hub.MediaHub.HasActiveInputGuards && DeadmanWake.CurrentCount == 0) try { DeadmanWake.Release(); } catch { }
        };
        hub.MediaHub.DeadmanReleased += (_, keys, buttons) => WindowsInputInjector.ReleaseAll(keys, buttons);
        hub.MediaHub.RemoteSignalReceived += (peerId, sig) =>
        {
            if (sig.Kind == "cast_request")
            {
                string pName = peerId[..Math.Min(8, peerId.Length)];
                var peer = hub.TrustStore.ListTrusted().FirstOrDefault(p => p.DeviceId == peerId)
                    ?? new TrustedPeerRecord(peerId, pName, 0);
                StartLocalScreenCast(hub, peer);
                return;
            }
            if (sig.Kind == "stop")
            {
                StopLocalScreenCast();
                hub.TriggerUiRefresh();
                return;
            }
            if (sig.Kind == "telemetry")
            {
                if (sig.WindowId is { } wid && wid.StartsWith("res:", StringComparison.Ordinal) && int.TryParse(wid[4..], out int edge))
                {
                    _selectedMaxEdge = edge;
                    lock (SenderLock) { _activeSender?.ReconfigureResolution(edge); }
                    return;
                }
                if (sig.BitrateBps is > 0)
                {
                    lock (SenderLock) { _activeSender?.UpdateBitrate(sig.BitrateBps.Value); }
                }
            }
            hub.TriggerUiRefresh();
        };

        _deadmanCts = new CancellationTokenSource();
        _ = RunDeadmanLoopAsync(hub, _deadmanCts.Token);
    }

    public static void DetachRuntime()
    {
        StopLocalScreenCast();
        _deadmanCts?.Cancel();
        _deadmanCts?.Dispose();
        _deadmanCts = null;
        Interlocked.Exchange(ref _runtimeAttached, 0);
    }

    private static void StartLocalScreenCast(Phase2SynergyHub hub, TrustedPeerRecord peer)
    {
        var ep = hub.GetPeerEndpoint(peer.DeviceId);
        if (ep is null)
        {
            _senderStatus = $"未找到「{peer.DisplayName}」的局域网地址，请确认设备在线";
            hub.TriggerUiRefresh();
            return;
        }
        StopLocalScreenCast();
        int maxEdge = _selectedMaxEdge;
        int initBitrate = maxEdge switch { 1280 => 3_500_000, 1920 => 7_500_000, _ => 11_000_000 };
        var sender = new WindowsScreenCastSender(
            peer.DeviceId,
            ep.Value.Host,
            ep.Value.Port,
            hub.Identity,
            hub.TrustStore,
            maxLongEdge: maxEdge,
            fps: 60,
            initialBitrateBps: initBitrate,
            onStatus: st => { _senderStatus = st; LogDiag($"WinSender({peer.DisplayName}): {st}"); hub.TriggerUiRefresh(); },
            onStopped: () =>
            {
                lock (SenderLock) { if (_activeSender?.PeerId == peer.DeviceId) _activeSender = null; }
                hub.TriggerUiRefresh();
            });
        lock (SenderLock) { _activeSender = sender; }
        sender.Start();
        hub.TriggerUiRefresh();
    }

    private static void StopLocalScreenCast()
    {
        WindowsScreenCastSender? prev;
        lock (SenderLock) { prev = _activeSender; _activeSender = null; }
        if (prev is not null)
        {
            prev.Dispose();
            _senderStatus = "已停止共享电脑屏幕";
        }
    }

    public static Border BuildGlobalCastCard(
        Phase2SynergyHub hub,
        IReadOnlyList<TrustedPeerRecord> onlinePeers,
        Action onOpenMore)
    {
        var castPanel = new StackPanel { Spacing = 10 };
        var castHeader = new Grid { ColumnSpacing = 8 };
        castHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        castHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var titleRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        titleRow.Children.Add(new FontIcon { Glyph = "\uE7F4", FontSize = 18 });
        titleRow.Children.Add(new TextBlock { Text = "屏幕共享与虚拟外设", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        Grid.SetColumn(titleRow, 0);
        castHeader.Children.Add(titleRow);

        var headerActions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        var muteBtn = new Button
        {
            Content = _incomingAudioMuted ? "声音：静音" : "声音：开启",
            FontSize = 12,
            Padding = new Thickness(10, 4, 10, 4),
            CornerRadius = new CornerRadius(8)
        };
        muteBtn.Click += (_, _) => { _incomingAudioMuted = !_incomingAudioMuted; hub.TriggerUiRefresh(); };
        headerActions.Children.Add(muteBtn);

        var moreBtn = new Button { Content = "更多设置", FontSize = 12, Padding = new Thickness(10, 4, 10, 4), CornerRadius = new CornerRadius(8) };
        moreBtn.Click += (_, _) => onOpenMore();
        headerActions.Children.Add(moreBtn);
        Grid.SetColumn(headerActions, 1);
        castHeader.Children.Add(headerActions);
        castPanel.Children.Add(castHeader);

        if (GetActiveSenderTarget(hub) is { } castingTo)
        {
            var bar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
            bar.Children.Add(new TextBlock { Text = $"● 正在向「{castingTo.PeerName}」提供屏幕画面", FontSize = 12, Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Windows.UI.Color.FromArgb(255, 34, 197, 94)), VerticalAlignment = VerticalAlignment.Center });
            var stopBtn = new Button { Content = "停止共享", FontSize = 12, Padding = new Thickness(10, 4, 10, 4), CornerRadius = new CornerRadius(8) };
            stopBtn.Click += (_, _) => StopActiveSender(hub);
            bar.Children.Add(stopBtn);
            castPanel.Children.Add(bar);
        }

        if (onlinePeers.Count == 0)
        {
            castPanel.Children.Add(new TextBlock { Text = "连接设备后，可在此一键查看屏幕、开启投屏声音同步或使用手机虚拟摄像头。", FontSize = 12, Opacity = 0.68, TextWrapping = TextWrapping.Wrap });
        }
        else
        {
            foreach (TrustedPeerRecord p in onlinePeers)
            {
                TrustedPeerRecord cap = p;
                var peerRow = new Grid { ColumnSpacing = 8 };
                peerRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                peerRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

                bool active = HasActiveViewer(cap.DeviceId);
                Button castBtn = AppLocalState.CreatePrimaryButton(string.Empty);
                castBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
                castBtn.Content = new TextBlock
                {
                    Text = active ? $"打开「{cap.DisplayName}」窗口" : $"查看「{cap.DisplayName}」屏幕",
                    TextTrimming = TextTrimming.CharacterEllipsis
                };
                castBtn.Click += async (_, _) =>
                {
                    try
                    {
                        if (HasActiveViewer(cap.DeviceId)) FocusViewer(cap.DeviceId);
                        else await hub.SendMediaSignalAsync(cap.DeviceId, new RtcSignalPayload($"pull-{Environment.TickCount64:x}", "cast_request"));
                    }
                    catch (Exception ex) { LogDiag($"castBtn EX: {ex.Message}"); }
                };
                Grid.SetColumn(castBtn, 0);
                peerRow.Children.Add(castBtn);

                bool vcamForPeer = VirtualCamSessionController.IsActive && VirtualCamSessionController.ActivePeerId == cap.DeviceId;
                var vcamBtn = new Button
                {
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    CornerRadius = new CornerRadius(8),
                    Content = new TextBlock
                    {
                        Text = vcamForPeer ? $"停止「{cap.DisplayName}」摄像头" : $"使用「{cap.DisplayName}」摄像头",
                        TextTrimming = TextTrimming.CharacterEllipsis
                    }
                };
                vcamBtn.Click += async (_, _) =>
                {
                    try
                    {
                        if (vcamForPeer) await VirtualCamSessionController.StopAsync(hub);
                        else await VirtualCamSessionController.StartFromPeerAsync(hub, cap.DeviceId, cap.DisplayName);
                    }
                    catch (Exception ex) { LogDiag($"vcamBtn EX: {ex.Message}"); }
                };
                Grid.SetColumn(vcamBtn, 1);
                peerRow.Children.Add(vcamBtn);
                castPanel.Children.Add(peerRow);
            }
        }

        if (VirtualCamSessionController.IsActive)
        {
            castPanel.Children.Add(new TextBlock { Text = VirtualCamSessionController.StatusText, FontSize = 12, Opacity = 0.78, TextWrapping = TextWrapping.Wrap });
        }
        return AppLocalState.WrapFluentCard(castPanel);
    }

    public static Border BuildMediaSection(Phase2SynergyHub hub, TrustedPeerRecord? activePeer)
    {
        var panel = new StackPanel { Spacing = 10 };
        var header = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        header.Children.Add(new FontIcon { Glyph = "\uE7F4", FontSize = 18 });
        header.Children.Add(new TextBlock { Text = "屏幕共享", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center });
        panel.Children.Add(header);

        if (activePeer is null)
        {
            panel.Children.Add(new TextBlock { Text = "连接已配对设备后，可将电脑屏幕共享到手机/平板，或接收对端屏幕画面。", Opacity = 0.68, TextWrapping = TextWrapping.Wrap });
            return AppLocalState.WrapFluentCard(panel);
        }

        WindowsScreenCastSender? sender;
        lock (SenderLock) { sender = _activeSender; }
        bool isSendingToPeer = sender is not null && sender.IsRunning && sender.PeerId == activePeer.DeviceId;

        string statusText = isSendingToPeer
            ? (_senderStatus ?? $"正在向「{activePeer.DisplayName}」共享电脑屏幕")
            : (!string.IsNullOrWhiteSpace(_senderStatus) ? _senderStatus : $"已就绪：点击下方按钮可将电脑屏幕实时共享到「{activePeer.DisplayName}」。");

        panel.Children.Add(new TextBlock { Text = statusText, Opacity = 0.82, TextWrapping = TextWrapping.Wrap });

        // Resolution selector for outgoing Windows screen cast
        var resRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        foreach (var (edge, label) in new[] { (0, "原生 1:1"), (1920, "1080p"), (1280, "720p") })
        {
            Button rb = _selectedMaxEdge == edge ? AppLocalState.CreatePrimaryButton(label) : new Button { Content = label, CornerRadius = new CornerRadius(8) };
            int capEdge = edge;
            rb.Click += (_, _) => { _selectedMaxEdge = capEdge; hub.TriggerUiRefresh(); };
            resRow.Children.Add(rb);
        }
        panel.Children.Add(resRow);

        var actions = new List<UIElement>();
        TrustedPeerRecord targetPeer = activePeer;
        if (HasActiveViewer(activePeer.DeviceId))
        {
            Button reopenBtn = AppLocalState.CreatePrimaryButton($"打开「{activePeer.DisplayName}」投屏窗口");
            reopenBtn.Click += (_, _) => FocusViewer(targetPeer.DeviceId);
            actions.Add(reopenBtn);
            var stopRemoteBtn = new Button { Content = "停止查看", CornerRadius = new CornerRadius(8) };
            stopRemoteBtn.Click += async (_, _) =>
            {
                await hub.SendMediaSignalAsync(targetPeer.DeviceId, new RtcSignalPayload("win-pull", "stop"));
                if (ActiveViewers.TryRemove(targetPeer.DeviceId, out var w)) w.Close();
                hub.TriggerUiRefresh();
            };
            actions.Add(stopRemoteBtn);
        }
        else
        {
            Button pullBtn = AppLocalState.CreatePrimaryButton($"查看「{activePeer.DisplayName}」屏幕");
            pullBtn.Click += async (_, _) =>
            {
                _senderStatus = $"已向「{targetPeer.DisplayName}」发送查看屏幕请求，等待对端画面…";
                hub.TriggerUiRefresh();
                await hub.SendMediaSignalAsync(targetPeer.DeviceId, new RtcSignalPayload($"pull-{Environment.TickCount64:x}", "cast_request"));
            };
            actions.Add(pullBtn);
        }
        if (isSendingToPeer)
        {
            var stopBtn = new Button { Content = "停止共享本机屏幕", CornerRadius = new CornerRadius(8) };
            stopBtn.Click += (_, _) => { StopLocalScreenCast(); hub.TriggerUiRefresh(); };
            actions.Add(stopBtn);
        }

        bool vcamForPeer = VirtualCamSessionController.IsActive && VirtualCamSessionController.ActivePeerId == targetPeer.DeviceId;
        var vcamBtn = new Button { Content = vcamForPeer ? "停止虚拟摄像头" : $"使用「{targetPeer.DisplayName}」摄像头", CornerRadius = new CornerRadius(8) };
        vcamBtn.Click += async (_, _) => { if (vcamForPeer) await VirtualCamSessionController.StopAsync(hub); else await VirtualCamSessionController.StartFromPeerAsync(hub, targetPeer.DeviceId, targetPeer.DisplayName); };
        actions.Add(vcamBtn);

        var muteBtn = new Button { Content = _incomingAudioMuted ? "投屏声音：已静音" : "投屏声音：已开启", CornerRadius = new CornerRadius(8) };
        muteBtn.Click += (_, _) => { _incomingAudioMuted = !_incomingAudioMuted; hub.TriggerUiRefresh(); };
        actions.Add(muteBtn);

        panel.Children.Add(UiLayoutHelpers.CreateFlowGroup(actions, maxPerRow: 2));
        if (VirtualCamSessionController.IsActive)
            panel.Children.Add(new TextBlock { Text = VirtualCamSessionController.StatusText, Opacity = 0.78, FontSize = 12, TextWrapping = TextWrapping.Wrap });
        return AppLocalState.WrapFluentCard(panel);
    }

    private static async Task RunDeadmanLoopAsync(Phase2SynergyHub hub, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (!hub.MediaHub.HasActiveInputGuards) { await DeadmanWake.WaitAsync(ct).ConfigureAwait(false); continue; }
                await Task.Delay(250, ct).ConfigureAwait(false);
                hub.MediaHub.TickDeadmanGuards(Environment.TickCount64);
            }
        }
        catch (OperationCanceledException) { }
    }
}
