using Coval.Core.Doorbell;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Coval.App;

/// <summary>
/// Fluent WinUI 3 UI helpers for Issue #173:
/// - "同账号设备" group on the Devices page (zero auto-pairing, cancelable outbound quick-pair)
/// - Single-step incoming quick-pair consent ContentDialog with background tray notification wake-up
/// </summary>
internal static class QuickPairUiHelper
{
    public static void AppendSameAccountDevicesSection(
        StackPanel container,
        WindowsQuickPairRuntime runtime,
        Func<XamlRoot?> getXamlRoot)
    {
        EdgeRelaySettings cfg = EdgeSettingsStore.Load();
        if (string.IsNullOrWhiteSpace(cfg.BaseUrl) || !cfg.IsDeviceEnrolled)
            return;

        (QuickPairUiModel? uiModel, SameAccountDirectorySnapshot? directory, string? lastError) = runtime.GetSnapshot();
        var section = new StackPanel { Spacing = 10 };

        var headerGrid = new Grid { ColumnSpacing = 12 };
        headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var headerInfo = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center };
        headerInfo.Children.Add(new TextBlock
        {
            Text = "同账号设备",
            FontSize = 16,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold
        });
        string accountHint = !string.IsNullOrWhiteSpace(cfg.AccountEmail)
            ? $"账号：{cfg.AccountEmail} · 仅经双方同意后配对"
            : "同账号下未配对设备可发起跨网快捷配对";
        headerInfo.Children.Add(new TextBlock
        {
            Text = accountHint,
            FontSize = 12,
            Foreground = AppLocalState.SecondaryTextBrush(),
            TextWrapping = TextWrapping.Wrap
        });
        Grid.SetColumn(headerInfo, 0);
        headerGrid.Children.Add(headerInfo);

        var refreshBtn = new Button { Content = "刷新", CornerRadius = new CornerRadius(6) };
        refreshBtn.Click += async (_, _) =>
        {
            refreshBtn.IsEnabled = false;
            try { await runtime.RefreshAsync(); }
            catch { }
            finally { refreshBtn.IsEnabled = true; }
        };
        Grid.SetColumn(refreshBtn, 1);
        headerGrid.Children.Add(refreshBtn);
        section.Children.Add(headerGrid);

        if (!string.IsNullOrWhiteSpace(lastError))
        {
            section.Children.Add(new TextBlock
            {
                Text = $"目录同步异常：{lastError}",
                FontSize = 12,
                Foreground = AppLocalState.SecondaryTextBrush(),
                TextWrapping = TextWrapping.Wrap
            });
        }

        if (uiModel is null)
        {
            section.Children.Add(new TextBlock
            {
                Text = directory is null ? "正在同步同账号设备目录…" : "暂无可展示的同账号设备",
                FontSize = 13,
                Foreground = AppLocalState.SecondaryTextBrush(),
                TextWrapping = TextWrapping.Wrap
            });
        }
        else if (uiModel.CandidateCards.Count == 0)
        {
            section.Children.Add(new TextBlock
            {
                Text = "同账号下暂无其他未配对设备。",
                FontSize = 13,
                Foreground = AppLocalState.SecondaryTextBrush(),
                TextWrapping = TextWrapping.Wrap
            });
        }
        else
        {
            var inlineNotice = new TextBlock
            {
                FontSize = 12,
                Foreground = AppLocalState.SecondaryTextBrush(),
                TextWrapping = TextWrapping.Wrap,
                Visibility = Visibility.Collapsed
            };
            foreach (QuickPairDeviceCardModel card in uiModel.CandidateCards)
                section.Children.Add(BuildSameAccountCandidateRow(card, runtime, getXamlRoot, inlineNotice));
            section.Children.Add(inlineNotice);
        }

        container.Children.Add(AppLocalState.WrapFluentCard(section));
    }

    private static Border BuildSameAccountCandidateRow(
        QuickPairDeviceCardModel card,
        WindowsQuickPairRuntime runtime,
        Func<XamlRoot?> getXamlRoot,
        TextBlock? inlineNotice = null)
    {
        var row = new Grid { ColumnSpacing = 12 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var info = new StackPanel { Spacing = 3, VerticalAlignment = VerticalAlignment.Center };
        info.Children.Add(new TextBlock
        {
            Text = card.DisplayName,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            TextTrimming = TextTrimming.CharacterEllipsis,
            MaxLines = 2
        });
        info.Children.Add(new TextBlock
        {
            Text = $"{card.StatusBadge} · 指纹 {card.ShortFingerprint}",
            FontSize = 12,
            Foreground = AppLocalState.SecondaryTextBrush(),
            TextWrapping = TextWrapping.Wrap
        });
        Grid.SetColumn(info, 0);
        row.Children.Add(info);

        if (runtime.IsQuickPairInFlight(card.DeviceId))
        {
            var cancelBtn = new Button { Content = "取消等待" };
            cancelBtn.Click += (_, _) => runtime.CancelInFlightQuickPair(card.DeviceId);
            Grid.SetColumn(cancelBtn, 1);
            row.Children.Add(cancelBtn);
        }
        else if (card.PrimaryAction is QuickPairDeviceAction.InitiateQuickPair or QuickPairDeviceAction.RePairAfterUnpair)
        {
            Button pairBtn = AppLocalState.CreatePrimaryButton(card.PrimaryActionLabel ?? "发起配对");
            pairBtn.Click += async (_, _) =>
            {
                try
                {
                    QuickPairOrchestrationResult result = await runtime.InitiateQuickPairAsync(card);
                    if (result.State != QuickPairOrchestrationState.Accepted)
                    {
                        string msg = $"未能与「{card.DisplayName}」完成配对：{result.Error ?? result.State.ToString()}";
                        if (inlineNotice is not null) { inlineNotice.Text = msg; inlineNotice.Visibility = Visibility.Visible; }
                        else if (getXamlRoot() is XamlRoot root) await ShowNoticeDialogAsync(root, "快捷配对未完成", msg);
                    }
                }
                catch (OperationCanceledException) { }
                catch (Exception ex)
                {
                    if (inlineNotice is not null) { inlineNotice.Text = $"快捷配对异常：{ex.Message}"; inlineNotice.Visibility = Visibility.Visible; }
                    else if (getXamlRoot() is XamlRoot root) await ShowNoticeDialogAsync(root, "快捷配对异常", ex.Message);
                }
            };
            Grid.SetColumn(pairBtn, 1);
            row.Children.Add(pairBtn);
        }

        return new Border
        {
            CornerRadius = new CornerRadius(10),
            BorderThickness = new Thickness(1),
            BorderBrush = AppLocalState.CardBorderBrush(),
            Background = AppLocalState.TryThemeBrush("LayerFillColorDefaultBrush") ?? AppLocalState.CardBackgroundBrush(),
            Padding = new Thickness(12, 10, 12, 10),
            Child = row
        };
    }

    private static readonly SemaphoreSlim ConsentDialogGate = new(1, 1);
    private static QuickPairIncomingPrompt? _pendingBackgroundPrompt;
    private static long _pendingBackgroundExpiresAtMonoMs;
    private static string? _lastNotifiedRequestId;

    public static async Task TryShowIncomingConsentDialogAsync(
        Func<bool> isWindowVisible,
        Func<XamlRoot?> getXamlRoot,
        WindowsQuickPairRuntime runtime,
        QuickPairIncomingPrompt prompt,
        Action<string, string>? notifyBackground = null)
    {
        await ConsentDialogGate.WaitAsync();
        try
        {
            bool visible = isWindowVisible();
            if (!visible || getXamlRoot() is not XamlRoot root)
            {
                if (_pendingBackgroundPrompt is { } prev &&
                    !string.Equals(prev.RequestId, prompt.RequestId, StringComparison.Ordinal))
                {
                    runtime.ReleasePromptedRequest(prev.RequestId);
                }
                _pendingBackgroundPrompt = prompt;
                _pendingBackgroundExpiresAtMonoMs = Environment.TickCount64 + Math.Max(0L, prompt.RemainingMs);
                if (QuickPairNotificationPolicy.ShouldNotifyInBackground(false, prompt, _lastNotifiedRequestId))
                {
                    _lastNotifiedRequestId = prompt.RequestId.Trim();
                    QuickPairNotificationContent notice = QuickPairNotificationPolicy.BuildNotification(prompt);
                    notifyBackground?.Invoke(notice.Title, notice.Body);
                }
                return;
            }
            if (_pendingBackgroundPrompt is { } stale &&
                string.Equals(stale.RequestId, prompt.RequestId, StringComparison.Ordinal))
            {
                _pendingBackgroundPrompt = null;
                _pendingBackgroundExpiresAtMonoMs = 0;
            }
            _lastNotifiedRequestId = null;
            await ShowIncomingConsentDialogAsync(root, runtime, prompt);
        }
        catch
        {
            runtime.ReleasePromptedRequest(prompt.RequestId);
        }
        finally
        {
            ConsentDialogGate.Release();
        }
    }

    public static async Task TryFlushPendingBackgroundPromptAsync(
        Func<bool> isWindowVisible,
        Func<XamlRoot?> getXamlRoot,
        WindowsQuickPairRuntime runtime)
    {
        QuickPairIncomingPrompt? pending;
        long expiresAtMonoMs;
        await ConsentDialogGate.WaitAsync();
        try
        {
            pending = _pendingBackgroundPrompt;
            expiresAtMonoMs = _pendingBackgroundExpiresAtMonoMs;
            _pendingBackgroundPrompt = null;
            _pendingBackgroundExpiresAtMonoMs = 0;
            _lastNotifiedRequestId = null;
        }
        finally
        {
            ConsentDialogGate.Release();
        }
        if (pending is null)
            return;
        if (Environment.TickCount64 >= expiresAtMonoMs)
        {
            runtime.ReleasePromptedRequest(pending.RequestId);
            return;
        }
        await TryShowIncomingConsentDialogAsync(isWindowVisible, getXamlRoot, runtime, pending);
    }

    public static async Task ShowIncomingConsentDialogAsync(
        XamlRoot xamlRoot,
        WindowsQuickPairRuntime runtime,
        QuickPairIncomingPrompt prompt)
    {
        QuickPairConsentDialogModel model = QuickPairUiPresenter.ToDialogModel(prompt);
        var panel = new StackPanel { Spacing = 8, MinWidth = 360 };
        panel.Children.Add(new TextBlock { Text = model.Subtitle, TextWrapping = TextWrapping.Wrap });
        panel.Children.Add(new TextBlock
        {
            Text = $"{model.SecurityBadge} · 剩余有效期约 {model.RemainingSeconds} 秒",
            FontSize = 12,
            Foreground = AppLocalState.SecondaryTextBrush(),
            TextWrapping = TextWrapping.Wrap
        });

        var dialog = new ContentDialog
        {
            Title = model.Title,
            Content = panel,
            PrimaryButtonText = model.ConfirmLabel,
            CloseButtonText = model.RejectLabel,
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = xamlRoot
        };

        ContentDialogResult res;
        try
        {
            res = await dialog.ShowAsync();
        }
        catch
        {
            runtime.ReleasePromptedRequest(prompt.RequestId);
            return;
        }
        try
        {
            if (res == ContentDialogResult.Primary)
            {
                QuickPairOrchestrationResult outcome = await runtime.ApproveIncomingAsync(prompt);
                if (outcome.State != QuickPairOrchestrationState.Accepted)
                {
                    await ShowNoticeDialogAsync(xamlRoot, "配对确认失败", $"未能完成端到端密钥协商：{outcome.Error ?? outcome.State.ToString()}");
                }
            }
            else
            {
                await runtime.RejectIncomingAsync(prompt.RequestId);
            }
        }
        catch (Exception ex)
        {
            await ShowNoticeDialogAsync(xamlRoot, "配对处理失败", ex.Message);
        }
    }

    public static string BuildSummaryLabel(EdgeRelaySettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.BaseUrl))
            return "未配置（纯局域网与近场蓝牙模式）";
        if (settings.IsDeviceEnrolled)
            return string.IsNullOrWhiteSpace(settings.AccountEmail)
                ? "已绑定本机设备（按设备公钥 PoP 鉴权）"
                : $"已登录账号：{settings.AccountEmail}";
        return "已配置自托管服务（尚未绑定账号）";
    }

    private static async Task ShowNoticeDialogAsync(XamlRoot root, string title, string message)
    {
        try
        {
            var notice = new ContentDialog
            {
                Title = title,
                Content = new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap },
                CloseButtonText = "知道了",
                XamlRoot = root
            };
            await notice.ShowAsync();
        }
        catch { }
    }
}
