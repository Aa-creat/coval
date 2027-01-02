using System.Runtime.InteropServices;
using Coval.Core.Media;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Microsoft.UI;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.Graphics;
using Windows.UI;

namespace Coval.App;

/// <summary>
/// Enforces explicit foreground user consent before Windows screen + system audio casting
/// and presents a persistent always-on-top sharing indicator bar with a one-click stop button.
/// </summary>
internal static partial class ScreenCastConsentAndIndicator
{
    private const string DefaultTrayTooltip = "Coval 多设备协同（点击打开）";
    private static readonly ScreenCastConsentGate ConsentGate = new(ScreenCastConsentGate.DefaultPromptTimeoutMs);
    private static readonly object UiLock = new();
    private static Window? _indicatorWindow;
    private static Action? _suppressIndicatorStopOnClose;
    private static Action<string>? _trayTooltipUpdater;

    public static void SetTrayTooltipUpdater(Action<string>? updater)
    {
        lock (UiLock) { _trayTooltipUpdater = updater; }
    }

    public static async Task HandleIncomingCastRequestAsync(
        Phase2SynergyHub hub,
        string peerId,
        string? sessionId,
        Func<Phase2SynergyHub, TrustedPeerRecord, bool> onApprovedStart)
    {
        TrustedPeerRecord? trustedPeer = hub.TrustStore.ListTrusted().FirstOrDefault(p => p.DeviceId == peerId);
        CastConsentBeginResult begin = ConsentGate.TryBeginPrompt(
            peerId,
            sessionId,
            isTrustedPeer: trustedPeer is not null,
            nowMonoMs: Environment.TickCount64);

        if (!begin.ShouldPrompt || begin.Pending is not { } pending || trustedPeer is null)
        {
            if (begin.ImmediateRejectResponse is { } reject)
            {
                await SendCastRespSafeAsync(hub, peerId, reject).ConfigureAwait(false);
            }
            return;
        }

        DispatcherQueue? dq = hub.UiDispatcher;
        if (dq is null)
        {
            if (ConsentGate.TryResolve(pending.PeerId, pending.SessionId, accepted: false, error: "ui_unavailable", out var resp))
            {
                await SendCastRespSafeAsync(hub, peerId, resp).ConfigureAwait(false);
            }
            return;
        }

        (bool accepted, string? error) decision = await ShowForegroundConsentPromptAsync(
            dq,
            trustedPeer.DisplayName,
            TimeSpan.FromMilliseconds(ScreenCastConsentGate.DefaultPromptTimeoutMs)).ConfigureAwait(false);

        if (!ConsentGate.TryResolve(pending.PeerId, pending.SessionId, decision.accepted, decision.error, out RtcSignalPayload finalResp))
        {
            return;
        }

        if (!decision.accepted)
        {
            Phase3MediaUiHelper.LogDiag($"Cast consent denied for {trustedPeer.DisplayName} (err={decision.error})");
            await SendCastRespSafeAsync(hub, peerId, finalResp).ConfigureAwait(false);
            return;
        }

        Phase3MediaUiHelper.LogDiag($"Cast consent approved for {trustedPeer.DisplayName} (sid={pending.SessionId})");
        bool started = false;
        try
        {
            started = onApprovedStart(hub, trustedPeer);
        }
        catch (Exception ex)
        {
            Phase3MediaUiHelper.LogDiag($"Cast start EX for {trustedPeer.DisplayName}: {ex.GetType().Name}: {ex.Message}");
        }

        if (!started)
        {
            HideSharingIndicator(hub.UiDispatcher);
            RtcSignalPayload failResp = ScreenCastConsentGate.BuildResponse(pending.SessionId, accepted: false, error: "capture_failed");
            await SendCastRespSafeAsync(hub, peerId, failResp).ConfigureAwait(false);
            return;
        }

        await SendCastRespSafeAsync(hub, peerId, finalResp).ConfigureAwait(false);
    }

    public static void ShowSharingIndicator(Phase2SynergyHub hub, string peerName, Action onStopRequested)
    {
        UpdateTrayTooltip($"Coval — 正在向「{peerName}」共享屏幕与声音");
        DispatcherQueue? dq = hub.UiDispatcher;
        if (dq is null) return;
        dq.TryEnqueue(() =>
        {
            CloseIndicatorOnUiThread();
            var win = new Window { Title = "Coval 正在共享屏幕" };
            var root = new Border
            {
                Background = new SolidColorBrush(Color.FromArgb(245, 24, 24, 27)),
                BorderBrush = new SolidColorBrush(Color.FromArgb(255, 239, 68, 68)),
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(14, 8, 14, 8)
            };

            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, VerticalAlignment = VerticalAlignment.Center };
            row.Children.Add(new TextBlock
            {
                Text = $"● 正在向「{peerName}」共享电脑屏幕与声音",
                Foreground = new SolidColorBrush(Colors.White),
                FontSize = 13,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });

            var stopBtn = new Button
            {
                Content = "停止共享",
                Background = new SolidColorBrush(Color.FromArgb(255, 220, 38, 38)),
                Foreground = new SolidColorBrush(Colors.White),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 4, 12, 4)
            };
            bool stopTriggered = false;
            bool programmaticClose = false;
            stopBtn.Click += (_, _) =>
            {
                if (stopTriggered) return;
                stopTriggered = true;
                onStopRequested();
            };
            row.Children.Add(stopBtn);
            root.Child = row;
            win.Content = root;

            ConfigureAlwaysOnTopWindow(win, widthDip: 440, heightDip: 56, centerTop: true);
            win.Closed += (_, _) =>
            {
                lock (UiLock)
                {
                    if (ReferenceEquals(_indicatorWindow, win))
                    {
                        _indicatorWindow = null;
                        _suppressIndicatorStopOnClose = null;
                    }
                }
                if (!stopTriggered && !programmaticClose)
                {
                    stopTriggered = true;
                    onStopRequested();
                }
            };
            lock (UiLock)
            {
                _indicatorWindow = win;
                _suppressIndicatorStopOnClose = () => programmaticClose = true;
            }
            win.Activate();
        });
    }

    public static void HideSharingIndicator(DispatcherQueue? dq)
    {
        UpdateTrayTooltip(DefaultTrayTooltip);
        if (dq is null)
        {
            lock (UiLock) { _indicatorWindow = null; _suppressIndicatorStopOnClose = null; }
            return;
        }
        dq.TryEnqueue(CloseIndicatorOnUiThread);
    }

    public static string FormatCastRejectionStatus(string? error) => error switch
    {
        "consent_timeout" => "对端未在时限内确认屏幕共享请求",
        "consent_busy" => "对端正在处理其他共享请求，请稍后重试",
        "capture_failed" => "对端启动屏幕采集失败",
        "ui_unavailable" => "对端界面不可用，无法确认屏幕共享请求",
        _ => "对端已拒绝屏幕共享请求"
    };

    public static void ResetAll(DispatcherQueue? dq)
    {
        ConsentGate.Reset();
        HideSharingIndicator(dq);
    }

    private static void CloseIndicatorOnUiThread()
    {
        Window? existing;
        Action? suppress;
        lock (UiLock)
        {
            existing = _indicatorWindow;
            suppress = _suppressIndicatorStopOnClose;
            _indicatorWindow = null;
            _suppressIndicatorStopOnClose = null;
        }
        if (existing is not null)
        {
            suppress?.Invoke();
            try { existing.Close(); } catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"Close indicator EX: {ex.Message}"); }
        }
    }

    private static Task<(bool Accepted, string? Error)> ShowForegroundConsentPromptAsync(
        DispatcherQueue dq,
        string peerName,
        TimeSpan timeout)
    {
        var tcs = new TaskCompletionSource<(bool Accepted, string? Error)>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool enqueued = dq.TryEnqueue(() =>
        {
            Window? win = null;
            DispatcherQueueTimer? timer = null;
            try
            {
                win = new Window { Title = "Coval 屏幕共享请求" };
                string iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "coval.ico");
                if (File.Exists(iconPath)) win.AppWindow.SetIcon(iconPath);

                bool hasBackdrop = false;
                try { win.SystemBackdrop = new MicaBackdrop(); hasBackdrop = true; } catch { }
                win.AppWindow.TitleBar.ExtendsContentIntoTitleBar = true;
                win.AppWindow.TitleBar.ButtonBackgroundColor = Colors.Transparent;
                win.AppWindow.TitleBar.ButtonInactiveBackgroundColor = Colors.Transparent;

                Brush fallbackBg = Application.Current?.Resources.TryGetValue("ApplicationPageBackgroundThemeBrush", out object? resBrush) == true && resBrush is Brush b
                    ? b
                    : new SolidColorBrush(Color.FromArgb(255, 243, 243, 243));
                var root = new Grid
                {
                    Background = hasBackdrop ? new SolidColorBrush(Colors.Transparent) : fallbackBg,
                    Padding = new Thickness(24, 38, 24, 20)
                };
                root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
                root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

                var textPanel = new StackPanel { Spacing = 10 };
                textPanel.Children.Add(new TextBlock
                {
                    Text = "允许共享电脑屏幕与声音？",
                    FontSize = 18,
                    FontWeight = Microsoft.UI.Text.FontWeights.SemiBold
                });
                textPanel.Children.Add(new TextBlock
                {
                    Text = $"「{peerName}」请求查看你的电脑主屏幕画面并收听系统声音。如非本人操作，请立即拒绝。",
                    TextWrapping = TextWrapping.Wrap,
                    Opacity = 0.85
                });
                Grid.SetRow(textPanel, 0);
                root.Children.Add(textPanel);

                var actions = new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    Spacing = 10,
                    Margin = new Thickness(0, 14, 0, 0)
                };
                var denyBtn = new Button { Content = "拒绝", MinWidth = 96, CornerRadius = new CornerRadius(8) };
                var allowBtn = AppLocalState.CreatePrimaryButton("允许共享");
                allowBtn.MinWidth = 108;

                Window capturedWin = win;
                void Complete(bool accepted, string? err)
                {
                    if (tcs.TrySetResult((accepted, err)))
                    {
                        try { capturedWin.Close(); } catch (Exception ex) { Phase3MediaUiHelper.LogDiag($"Close consent window EX: {ex.Message}"); }
                    }
                }

                denyBtn.Click += (_, _) => Complete(false, "user_denied");
                allowBtn.Click += (_, _) => Complete(true, null);
                actions.Children.Add(denyBtn);
                actions.Children.Add(allowBtn);
                Grid.SetRow(actions, 1);
                root.Children.Add(actions);

                win.Content = root;
                ConfigureAlwaysOnTopWindow(win, widthDip: 460, heightDip: 220, centerTop: false);
                win.Closed += (_, _) => tcs.TrySetResult((false, "user_denied"));

                timer = dq.CreateTimer();
                DispatcherQueueTimer capturedTimer = timer;
                timer.Interval = timeout;
                timer.IsRepeating = false;
                timer.Tick += (_, _) =>
                {
                    capturedTimer.Stop();
                    Complete(false, "consent_timeout");
                };
                timer.Start();
                win.Closed += (_, _) => capturedTimer.Stop();

                win.Activate();
            }
            catch (Exception ex)
            {
                Phase3MediaUiHelper.LogDiag($"Show consent window EX: {ex.GetType().Name}: {ex.Message}");
                try { timer?.Stop(); } catch { }
                try { win?.Close(); } catch { }
                tcs.TrySetResult((false, "ui_unavailable"));
            }
        });

        if (!enqueued)
        {
            tcs.TrySetResult((false, "ui_unavailable"));
        }
        return tcs.Task;
    }

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(IntPtr hwnd);

    private static void ConfigureAlwaysOnTopWindow(Window win, int widthDip, int heightDip, bool centerTop)
    {
        double scale = 1.0;
        try
        {
            IntPtr hwnd = WinRT.Interop.WindowNative.GetWindowHandle(win);
            uint dpi = hwnd != IntPtr.Zero ? GetDpiForWindow(hwnd) : 96u;
            if (dpi >= 96u) scale = dpi / 96.0;
        }
        catch { }

        int scaledWidth = (int)Math.Ceiling(widthDip * scale);
        int scaledHeight = (int)Math.Ceiling(heightDip * scale);
        if (win.AppWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.IsAlwaysOnTop = true;
            presenter.IsResizable = false;
            presenter.IsMaximizable = false;
            presenter.IsMinimizable = false;
            if (centerTop) presenter.SetBorderAndTitleBar(hasBorder: true, hasTitleBar: false);
        }
        win.AppWindow.ResizeClient(new SizeInt32(scaledWidth, scaledHeight));
        try
        {
            DisplayArea area = DisplayArea.GetFromWindowId(win.AppWindow.Id, DisplayAreaFallback.Primary);
            RectInt32 work = area.WorkArea;
            SizeInt32 outer = win.AppWindow.Size;
            int w = outer.Width > 0 ? outer.Width : scaledWidth;
            int h = outer.Height > 0 ? outer.Height : scaledHeight;
            int x = work.X + Math.Max(0, (work.Width - w) / 2);
            int y = centerTop ? work.Y + (int)Math.Ceiling(12 * scale) : work.Y + Math.Max(0, (work.Height - h) / 2);
            win.AppWindow.Move(new PointInt32(x, y));
        }
        catch (Exception ex)
        {
            Phase3MediaUiHelper.LogDiag($"Position cast window EX: {ex.Message}");
        }
    }

    private static void UpdateTrayTooltip(string tooltip)
    {
        Action<string>? updater;
        lock (UiLock) { updater = _trayTooltipUpdater; }
        updater?.Invoke(tooltip);
    }

    private static async Task SendCastRespSafeAsync(Phase2SynergyHub hub, string peerId, RtcSignalPayload payload)
    {
        try
        {
            await hub.SendMediaSignalAsync(peerId, payload).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Phase3MediaUiHelper.LogDiag($"Send cast_resp EX: {ex.GetType().Name}: {ex.Message}");
        }
    }
}
