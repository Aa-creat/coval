using System.Collections.Concurrent;
using Coval.Core.Media;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Transport;
using Coval.Platform.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Coval.App;

internal static class Phase3MediaUiHelper
{
    private static readonly ConcurrentDictionary<string, WindowsScreenCastWindow> ActiveViewers = new(StringComparer.Ordinal);
    private static PeriodicTimer? _deadmanTimer;
    private static CancellationTokenSource? _deadmanCts;
    private static int _runtimeAttached;

    public static async Task HandleIncomingCvmdStreamAsync(
        Phase2SynergyHub hub,
        LanTlsSessionTransport transport,
        string? peerDisplayName,
        CancellationToken ct)
    {
        string peerId = transport.PeerDeviceId;
        string titleName = string.IsNullOrWhiteSpace(peerDisplayName) ? peerId[..Math.Min(8, peerId.Length)] : peerDisplayName;
        var dq = hub.UiDispatcher;
        if (dq is null) return;

        var viewer = ActiveViewers.AddOrUpdate(
            peerId,
            _ => new WindowsScreenCastWindow(titleName, dq),
            (_, old) => old.IsClosed ? new WindowsScreenCastWindow(titleName, dq) : old);
        viewer.OpenPlaceholderWindow();

        bool started = false;
        try
        {
            while (!ct.IsCancellationRequested && !viewer.IsClosed)
            {
                CvmdVideoFrame? frame = await CvmdStreamProtocol.ReadFrameAsync(transport.RawStream, ct).ConfigureAwait(false);
                if (frame is null) break;
                if (!started && frame.Value.Width > 0 && frame.Value.Height > 0)
                {
                    started = true;
                    viewer.StartDecodePipeline(
                        frame.Value.Width,
                        frame.Value.Height,
                        CvmdStreamProtocol.GetCodecFlag(frame.Value.Flags));
                }
                viewer.EnqueueFrame(frame.Value);
            }
        }
        catch
        {
        }
        finally
        {
            if (ActiveViewers.TryRemove(peerId, out var w)) w.Close();
        }
    }

    public static void AttachRuntime(Phase2SynergyHub hub)
    {
        if (Interlocked.Exchange(ref _runtimeAttached, 1) != 0) return;

        hub.MediaHub.RemoteInputReceived += (_, evt) =>
        {
            if (evt.Kind is "mouse_move" or "mouse_abs" or "mouse_btn" or "mouse_wheel" or "key_down" or "key_up")
            {
                WindowsInputInjector.ApplyEvent(evt);
            }
        };

        hub.MediaHub.DeadmanReleased += (_, keys, buttons) =>
        {
            WindowsInputInjector.ReleaseAll(keys, buttons);
        };

        hub.MediaHub.RemoteSignalReceived += (_, _) => hub.TriggerUiRefresh();

        _deadmanCts = new CancellationTokenSource();
        _deadmanTimer = new PeriodicTimer(TimeSpan.FromMilliseconds(250));
        _ = RunDeadmanLoopAsync(hub, _deadmanTimer, _deadmanCts.Token);
    }

    public static void DetachRuntime()
    {
        _deadmanCts?.Cancel();
        _deadmanCts?.Dispose();
        _deadmanCts = null;
        _deadmanTimer?.Dispose();
        _deadmanTimer = null;
        Interlocked.Exchange(ref _runtimeAttached, 0);
    }

    public static Border BuildMediaSection(Phase2SynergyHub hub, TrustedPeerRecord? activePeer)
    {
        var panel = new StackPanel { Spacing = 10 };
        var header = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        header.Children.Add(new FontIcon { Glyph = "\uE7F4", FontSize = 18 });
        header.Children.Add(new TextBlock
        {
            Text = "屏幕协作",
            FontSize = 16,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center
        });
        panel.Children.Add(header);

        if (activePeer is null)
        {
            panel.Children.Add(new TextBlock
            {
                Text = "连接已配对设备后，可在此发起或接收实时屏幕共享与跨屏键鼠协同。",
                Opacity = 0.68,
                TextWrapping = TextWrapping.Wrap
            });
            return AppLocalState.WrapFluentCard(panel);
        }

        MediaSessionSnapshot? snap = hub.MediaHub.GetSnapshot(activePeer.DeviceId);
        string statusText = snap is not null
            ? $"正在与「{activePeer.DisplayName}」协作 · 自适应 {snap.TargetBitrateBps / 1_000_000.0:F1} Mbps"
            : $"准备就绪：可在「{activePeer.DisplayName}」点击开始共享屏幕，或从电脑端发起协作请求。";

        panel.Children.Add(new TextBlock
        {
            Text = statusText,
            Opacity = 0.78,
            TextWrapping = TextWrapping.Wrap
        });

        var actions = new List<UIElement>();
        string peerId = activePeer.DeviceId;
        if (snap is null)
        {
            Button startBtn = AppLocalState.CreatePrimaryButton("请求屏幕协作");
            startBtn.Click += async (_, _) =>
            {
                var sig = new RtcSignalPayload($"win-{Environment.TickCount64:x}", "offer", WindowId: "main");
                await hub.SendMediaSignalAsync(peerId, sig);
                hub.TriggerUiRefresh();
            };
            actions.Add(startBtn);
        }
        else
        {
            var stopBtn = new Button { Content = "停止协作", CornerRadius = new CornerRadius(8) };
            stopBtn.Click += async (_, _) =>
            {
                var sig = new RtcSignalPayload(snap.SessionId, "stop");
                await hub.SendMediaSignalAsync(peerId, sig);
                hub.TriggerUiRefresh();
            };
            actions.Add(stopBtn);
        }

        panel.Children.Add(UiLayoutHelpers.CreateFlowGroup(actions, maxPerRow: 3));
        return AppLocalState.WrapFluentCard(panel);
    }

    private static async Task RunDeadmanLoopAsync(Phase2SynergyHub hub, PeriodicTimer timer, CancellationToken ct)
    {
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                hub.MediaHub.TickDeadmanGuards(Environment.TickCount64);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
