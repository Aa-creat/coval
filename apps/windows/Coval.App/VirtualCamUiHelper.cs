using Coval.Core.Security;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Coval.App;

/// <summary>
/// Dedicated Virtual Camera card decoupled from Screen Sharing on Windows.
/// Video-only (no virtual microphone). Provides requester-side front/back lens switching.
/// </summary>
internal static class VirtualCamUiHelper
{
    public static Border BuildGlobalVirtualCamCard(
        Phase2SynergyHub hub,
        IReadOnlyList<TrustedPeerRecord> onlinePeers)
    {
        var panel = new StackPanel { Spacing = 10 };
        var header = new Grid { ColumnSpacing = 8 };
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var titleRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        titleRow.Children.Add(new FontIcon { Glyph = "\uE714", FontSize = 18 });
        titleRow.Children.Add(new TextBlock { Text = "虚拟摄像头", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        Grid.SetColumn(titleRow, 0);
        header.Children.Add(titleRow);

        bool useFront = VirtualCamSessionController.UseFront;
        var lensBtn = new Button
        {
            Content = useFront ? "镜头：前置（切换后置）" : "镜头：后置（切换前置）",
            FontSize = 12,
            Padding = new Thickness(10, 4, 10, 4),
            CornerRadius = new CornerRadius(8)
        };
        lensBtn.Click += async (_, _) =>
        {
            try
            {
                await VirtualCamSessionController.SwitchFacingAsync(hub, !VirtualCamSessionController.UseFront);
            }
            catch (Exception ex)
            {
                Phase3MediaUiHelper.LogDiag($"vcam lensBtn EX: {ex.Message}");
            }
        };
        Grid.SetColumn(lensBtn, 1);
        header.Children.Add(lensBtn);
        panel.Children.Add(header);

        if (onlinePeers.Count == 0)
        {
            panel.Children.Add(new TextBlock
            {
                Text = "连接设备后，可请求使用手机前置或后置摄像头作为电脑虚拟摄像头（与屏幕共享独立运行）。",
                FontSize = 12,
                Opacity = 0.68,
                TextWrapping = TextWrapping.Wrap
            });
        }
        else
        {
            var buttons = new List<UIElement>();
            foreach (TrustedPeerRecord p in onlinePeers)
            {
                TrustedPeerRecord cap = p;
                bool activeForPeer = VirtualCamSessionController.IsActive && VirtualCamSessionController.ActivePeerId == cap.DeviceId;
                var btn = new Button
                {
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    CornerRadius = new CornerRadius(8),
                    Content = new TextBlock
                    {
                        Text = activeForPeer ? $"停止「{cap.DisplayName}」摄像头" : $"使用「{cap.DisplayName}」摄像头",
                        TextTrimming = TextTrimming.CharacterEllipsis
                    }
                };
                btn.Click += async (_, _) =>
                {
                    try
                    {
                        if (activeForPeer) await VirtualCamSessionController.StopAsync(hub);
                        else await VirtualCamSessionController.StartFromPeerAsync(hub, cap.DeviceId, cap.DisplayName);
                    }
                    catch (Exception ex)
                    {
                        Phase3MediaUiHelper.LogDiag($"vcamBtn EX: {ex.Message}");
                    }
                };
                buttons.Add(btn);
            }
            panel.Children.Add(UiLayoutHelpers.CreateFlowGroup(buttons, maxPerRow: 2));
        }

        string status = VirtualCamSessionController.StatusText;
        if (VirtualCamSessionController.IsActive || (!string.IsNullOrWhiteSpace(status) && status != "虚拟摄像头未启用"))
        {
            panel.Children.Add(new TextBlock
            {
                Text = status,
                FontSize = 12,
                Opacity = 0.78,
                TextWrapping = TextWrapping.Wrap
            });
        }

        return AppLocalState.WrapFluentCard(panel);
    }
}
