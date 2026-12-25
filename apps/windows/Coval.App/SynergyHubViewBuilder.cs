using System.Diagnostics;
using Coval.Core.Security;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;

namespace Coval.App;

/// <summary>
/// Builds the Windows Synergy Hub:
/// - Top: single-row horizontal Clipboard strip (large image previews + click to expand overlay)
/// - Below: 3-column compact hub tiles (Screen Cast, Gallery, Files, Notifications, Recent)
///   with bounded MaxWidth so cards never stretch into long bars on wide screens.
/// </summary>
internal static class SynergyHubViewBuilder
{
    private enum WinSecondaryPage { None, Gallery, ScreenCast, Files }

    private static string? _selectedPeerId;
    private static WinSecondaryPage _activePage = WinSecondaryPage.None;
    private static int _allPhotosLimit = 60;
    private static readonly string[] ImageExts = [".jpg", ".jpeg", ".png", ".webp", ".bmp", ".gif", ".heic", ".heif"];
    private static readonly HashSet<string> IgnoredRecentExts = new(StringComparer.OrdinalIgnoreCase)
        { ".lnk", ".url", ".ini", ".tmp", ".db", ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".msi", ".scr" };

    public static ScrollViewer Build(
        Phase2SynergyHub hub,
        IReadOnlyList<TrustedPeerRecord> trustedPeers,
        Func<string, bool> isOnline,
        IReadOnlyList<DeviceClipboardState> clipItems,
        IReadOnlyList<RemoteNotificationItem> notifications)
    {
        List<TrustedPeerRecord> onlinePeers = trustedPeers.Where(p => isOnline(p.DeviceId)).ToList();
        if (_selectedPeerId is null || !onlinePeers.Any(p => p.DeviceId == _selectedPeerId))
            _selectedPeerId = onlinePeers.FirstOrDefault()?.DeviceId;

        TrustedPeerRecord? activePeer = onlinePeers.FirstOrDefault(p => p.DeviceId == _selectedPeerId);
        string? activeDrive = activePeer is not null ? hub.GetMountPoint(activePeer.DeviceId) : null;

        if (_activePage == WinSecondaryPage.Gallery && activePeer is not null && activeDrive is not null)
            return BuildAllPhotosPage(hub, activePeer, activeDrive);
        if (_activePage == WinSecondaryPage.ScreenCast)
            return BuildScreenCastPage(hub, activePeer);
        if (_activePage == WinSecondaryPage.Files && activePeer is not null && activeDrive is not null)
            return BuildFilesPage(hub, activePeer, activeDrive);
        _activePage = WinSecondaryPage.None;

        StackPanel root = AppLocalState.CreatePageContainer("协同功能");
        root.MaxWidth = 1040;
        root.HorizontalAlignment = HorizontalAlignment.Center;

        root.Children.Add(BuildClipboardStrip(clipItems));

        if (onlinePeers.Count > 1)
        {
            var switchButtons = new List<UIElement>();
            foreach (TrustedPeerRecord p in onlinePeers)
            {
                bool sel = p.DeviceId == _selectedPeerId;
                Button b = sel ? AppLocalState.CreatePrimaryButton(p.DisplayName) : new Button { Content = p.DisplayName };
                string pid = p.DeviceId;
                b.Click += (_, _) => { _selectedPeerId = pid; hub.TriggerUiRefresh(); };
                switchButtons.Add(b);
            }
            root.Children.Add(UiLayoutHelpers.CreateFlowGroup(switchButtons, maxPerRow: 4));
        }

        // 3-column compact hub tiles
        var tileGrid = new Grid { ColumnSpacing = 14, RowSpacing = 14 };
        for (int c = 0; c < 3; c++) tileGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        tileGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        tileGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var snap = activePeer is not null ? hub.MediaHub.GetSnapshot(activePeer.DeviceId) : null;
        string castDesc = activePeer is null ? "连接设备后可用" : snap is not null ? "正在实时协作中" : "发起或接收屏幕共享";
        string galleryDesc = activePeer is null ? "未连接设备" : activeDrive is null ? "正在挂载相册..." : $"浏览「{activePeer.DisplayName}」时间轴照片";
        string filesDesc = activePeer is null ? "未连接设备" : activeDrive is null ? "正在挂载虚拟盘..." : $"已挂载为 {activeDrive}\\";
        string notifDesc = notifications.Count == 0 ? "暂无未读通知" : $"共 {notifications.Count} 条通知";
        string recentDesc = activePeer is null ? "未连接设备" : "快速打开或拖出最近文件";

        var tiles = new (string Glyph, string Title, string Desc, string Action, Action<FrameworkElement> OnClick)[]
        {
            ("\uE7F4", "屏幕协作", castDesc, "进入", _ => { _activePage = WinSecondaryPage.ScreenCast; hub.TriggerUiRefresh(); }),
            ("\uEB9F", "相册", galleryDesc, "进入", _ => { if (activePeer is not null && activeDrive is not null) { _activePage = WinSecondaryPage.Gallery; hub.TriggerUiRefresh(); } }),
            ("\uE8B7", "文件", filesDesc, "进入", _ => { if (activePeer is not null && activeDrive is not null) { _activePage = WinSecondaryPage.Files; hub.TriggerUiRefresh(); } }),
            ("\uEA8F", "通知", notifDesc, "悬浮展开", el => { if (el.XamlRoot is not null) _ = SynergyOverlaysHelper.ShowNotificationsOverlayAsync(el.XamlRoot, hub, notifications); }),
            ("\uE81C", "最近", recentDesc, "悬浮展开", el =>
            {
                if (el.XamlRoot is null || activePeer is null || activeDrive is null) return;
                string drv = activeDrive; string pname = activePeer.DisplayName; XamlRoot xr = el.XamlRoot;
                DispatcherQueue dq = DispatcherQueue.GetForCurrentThread();
                _ = Task.Run(() =>
                {
                    List<FileInfo> files = FindRecentFiles(drv, 24);
                    dq.TryEnqueue(() => _ = SynergyOverlaysHelper.ShowRecentFilesOverlayAsync(xr, pname, files));
                });
            })
        };

        for (int i = 0; i < tiles.Length; i++)
        {
            var t = tiles[i];
            Button tileBtn = CreateCompactHubTile(t.Glyph, t.Title, t.Desc, t.Action, t.OnClick);
            Grid.SetRow(tileBtn, i / 3);
            Grid.SetColumn(tileBtn, i % 3);
            tileGrid.Children.Add(tileBtn);
        }
        root.Children.Add(tileGrid);
        return new ScrollViewer { Content = root };
    }

    private static Button CreateCompactHubTile(string glyph, string title, string desc, string hint, Action<FrameworkElement> onClick)
    {
        var content = new StackPanel { Spacing = 10 };
        var top = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        top.Children.Add(new FontIcon { Glyph = glyph, FontSize = 20 });
        top.Children.Add(new TextBlock { Text = title, FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center });
        content.Children.Add(top);
        content.Children.Add(new TextBlock { Text = desc, FontSize = 12, Opacity = 0.72, TextWrapping = TextWrapping.Wrap, MaxLines = 2 });
        content.Children.Add(new TextBlock { Text = hint, FontSize = 11, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 59, 130, 246)) });

        var btn = new Button
        {
            Content = content,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            VerticalContentAlignment = VerticalAlignment.Top,
            MinHeight = 124,
            Padding = new Thickness(16, 14, 16, 14),
            CornerRadius = new CornerRadius(14)
        };
        btn.Click += (_, _) => onClick(btn);
        return btn;
    }

    private static Border BuildClipboardStrip(IReadOnlyList<DeviceClipboardState> items)
    {
        var panel = new StackPanel { Spacing = 10 };
        var header = new Grid { ColumnSpacing = 8 };
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var titleRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        titleRow.Children.Add(new FontIcon { Glyph = "\uE77F", FontSize = 18 });
        titleRow.Children.Add(new TextBlock { Text = "剪贴板", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        titleRow.Children.Add(new TextBlock { Text = $"共 {items.Count} 条", FontSize = 12, Opacity = 0.68, VerticalAlignment = VerticalAlignment.Bottom });
        Grid.SetColumn(titleRow, 0);
        header.Children.Add(titleRow);

        var expandBtn = new Button { Content = "展开全部", CornerRadius = new CornerRadius(8) };
        expandBtn.Click += (_, _) => { if (expandBtn.XamlRoot is not null) _ = SynergyOverlaysHelper.ShowClipboardOverlayAsync(expandBtn.XamlRoot, items); };
        Grid.SetColumn(expandBtn, 1);
        header.Children.Add(expandBtn);
        panel.Children.Add(header);

        if (items.Count == 0)
        {
            panel.Children.Add(new TextBlock { Text = "暂无剪贴板内容，复制文本或截图即可自动同步。", Opacity = 0.68 });
            return AppLocalState.WrapFluentCard(panel);
        }

        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
        foreach (DeviceClipboardState item in items.Take(12))
        {
            if (item.ImageBytes is not { Length: > 0 } && string.IsNullOrWhiteSpace(item.Preview)) continue;
            FrameworkElement inner;
            if (item.ImageBytes is { Length: > 0 } imgBytes)
            {
                var img = new Image { Width = 228, Height = 124, Stretch = Stretch.UniformToFill };
                _ = SynergyOverlaysHelper.LoadImageAsync(img, imgBytes);
                inner = img;
            }
            else
            {
                var txtPanel = new StackPanel { Spacing = 6, Width = 210, Height = 104 };
                txtPanel.Children.Add(new TextBlock { Text = item.Preview, FontSize = 13, TextWrapping = TextWrapping.Wrap, MaxLines = 3, TextTrimming = TextTrimming.CharacterEllipsis });
                txtPanel.Children.Add(new TextBlock { Text = $"{item.DeviceName} · {item.TimeText}", FontSize = 11, Opacity = 0.64 });
                inner = txtPanel;
            }
            var cardBtn = new Button
            {
                Content = inner,
                Padding = item.ImageBytes is { Length: > 0 } ? new Thickness(0) : new Thickness(12, 10, 12, 10),
                CornerRadius = new CornerRadius(12)
            };
            DeviceClipboardState cap = item;
            cardBtn.Click += (_, _) => SynergyOverlaysHelper.CopyItemToClipboard(cap);
            row.Children.Add(cardBtn);
        }

        panel.Children.Add(new ScrollViewer
        {
            Content = row,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalScrollBarVisibility = ScrollBarVisibility.Disabled
        });
        return AppLocalState.WrapFluentCard(panel);
    }

    private static ScrollViewer BuildScreenCastPage(Phase2SynergyHub hub, TrustedPeerRecord? activePeer)
    {
        var split = new Grid
        {
            ColumnSpacing = 24,
            MaxWidth = 1040,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Stretch,
            Padding = new Thickness(24, 16, 24, 16),
            MinHeight = 640
        };
        split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(340) });
        split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        // Left: control panel (back, start/stop, codec, resolution, bitrate slider)
        var left = new StackPanel { Spacing = 14 };
        var backBtn = new Button { Content = "← 返回协同功能", CornerRadius = new CornerRadius(8) };
        backBtn.Click += (_, _) => { _activePage = WinSecondaryPage.None; hub.TriggerUiRefresh(); };
        left.Children.Add(backBtn);
        left.Children.Add(Phase3MediaUiHelper.BuildMediaSection(hub, activePeer));

        var tuningPanel = new StackPanel { Spacing = 10 };
        tuningPanel.Children.Add(new TextBlock { Text = "画质与传输设置", FontSize = 15, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        var codecCombo = new ComboBox
        {
            Header = "优先编码格式",
            HorizontalAlignment = HorizontalAlignment.Stretch
        };
        codecCombo.Items.Add("HEVC / H.265（推荐）");
        codecCombo.Items.Add("AV1（硬件支持时）");
        codecCombo.Items.Add("H.264（兼容）");
        codecCombo.SelectedIndex = 0;

        var resCombo = new ComboBox
        {
            Header = "目标分辨率",
            HorizontalAlignment = HorizontalAlignment.Stretch
        };
        resCombo.Items.Add("原生 1:1 像素");
        resCombo.Items.Add("1080p");
        resCombo.Items.Add("720p");
        resCombo.SelectedIndex = 0;
        var bitrateLabel = new TextBlock { Text = "目标码率：10.0 Mbps", FontSize = 13 };
        var bitrateSlider = new Slider { Minimum = 1.5, Maximum = 16.0, StepFrequency = 0.5, Value = 10.0 };
        resCombo.SelectionChanged += (_, _) =>
        {
            double rec = resCombo.SelectedIndex switch { 1 => 6.0, 2 => 3.0, _ => 10.0 };
            bitrateSlider.Value = rec;
        };
        bitrateSlider.ValueChanged += async (_, e) =>
        {
            bitrateLabel.Text = $"目标码率：{e.NewValue:F1} Mbps";
            if (activePeer is not null)
            {
                var sig = new Coval.Core.Protocol.RtcSignalPayload(
                    $"win-{activePeer.DeviceId[..Math.Min(8, activePeer.DeviceId.Length)]}",
                    "telemetry",
                    BitrateBps: (int)(e.NewValue * 1_000_000));
                await hub.SendMediaSignalAsync(activePeer.DeviceId, sig);
            }
        };
        tuningPanel.Children.Add(codecCombo);
        tuningPanel.Children.Add(resCombo);
        tuningPanel.Children.Add(bitrateLabel);
        tuningPanel.Children.Add(bitrateSlider);
        left.Children.Add(AppLocalState.WrapFluentCard(tuningPanel));

        Grid.SetColumn(left, 0);
        split.Children.Add(left);

        // Right: realistic phone-sized frame (right-aligned, fits in single screen without vertical scrolling)
        var phoneFrame = new Border
        {
            Width = 340,
            Height = 680,
            HorizontalAlignment = HorizontalAlignment.Right,
            VerticalAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(28),
            BorderThickness = new Thickness(2),
            BorderBrush = new SolidColorBrush(Windows.UI.Color.FromArgb(90, 148, 163, 184)),
            Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 14, 17, 23)),
            Child = new TextBlock
            {
                Text = activePeer is null
                    ? "请先连接手机或平板"
                    : $"等待「{activePeer.DisplayName}」画面…\n收到推流后将以真实手机比例显示",
                TextAlignment = TextAlignment.Center,
                TextWrapping = TextWrapping.Wrap,
                Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(200, 255, 255, 255)),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(20)
            }
        };
        Grid.SetColumn(phoneFrame, 1);
        split.Children.Add(phoneFrame);

        return new ScrollViewer
        {
            Content = split,
            VerticalScrollMode = ScrollMode.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Disabled
        };
    }

    private static ScrollViewer BuildFilesPage(Phase2SynergyHub hub, TrustedPeerRecord peer, string drive)
    {
        StackPanel root = AppLocalState.CreatePageContainer($"文件 · {peer.DisplayName}");
        root.MaxWidth = 1040;
        root.HorizontalAlignment = HorizontalAlignment.Center;
        var navRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        var backBtn = new Button { Content = "← 返回协同功能", CornerRadius = new CornerRadius(8) };
        backBtn.Click += (_, _) => { _activePage = WinSecondaryPage.None; hub.TriggerUiRefresh(); };
        Button openExplorerBtn = AppLocalState.CreatePrimaryButton($"在资源管理器打开 {drive}\\");
        openExplorerBtn.Click += (_, _) => { try { Process.Start(new ProcessStartInfo($"{drive}\\") { UseShellExecute = true }); } catch { } };
        navRow.Children.Add(backBtn);
        navRow.Children.Add(openExplorerBtn);
        root.Children.Add(navRow);

        var grid = new Grid { ColumnSpacing = 12, RowSpacing = 12 };
        for (int c = 0; c < 3; c++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        try
        {
            List<DirectoryInfo> dirs = new DirectoryInfo($"{drive}\\").EnumerateDirectories()
                .Where(d => !d.Name.StartsWith('.') && !d.Name.StartsWith('$')).Take(36).ToList();
            for (int i = 0; i < dirs.Count; i++)
            {
                if (i % 3 == 0) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                string path = dirs[i].FullName;
                var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
                row.Children.Add(new FontIcon { Glyph = "\uE8B7", FontSize = 18 });
                row.Children.Add(new TextBlock { Text = dirs[i].Name, FontSize = 13, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis });
                var btn = new Button { Content = row, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left, Padding = new Thickness(12, 10, 12, 10), CornerRadius = new CornerRadius(10) };
                btn.Click += (_, _) => { try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); } catch { } };
                Grid.SetRow(btn, i / 3); Grid.SetColumn(btn, i % 3); grid.Children.Add(btn);
            }
        }
        catch { }
        root.Children.Add(grid);
        return new ScrollViewer { Content = root };
    }

    private static ScrollViewer BuildAllPhotosPage(Phase2SynergyHub hub, TrustedPeerRecord peer, string drive)
    {
        StackPanel root = AppLocalState.CreatePageContainer($"相册 · {peer.DisplayName}");
        root.MaxWidth = 1040;
        root.HorizontalAlignment = HorizontalAlignment.Center;
        var backBtn = new Button { Content = "← 返回协同功能", CornerRadius = new CornerRadius(8) };
        backBtn.Click += (_, _) => { _activePage = WinSecondaryPage.None; _allPhotosLimit = 60; hub.TriggerUiRefresh(); };
        root.Children.Add(backBtn);
        var host = new StackPanel { Spacing = 12 };
        host.Children.Add(new TextBlock { Text = "正在加载全部照片（按住照片可直接拖出到桌面或其他应用）...", Opacity = 0.68 });
        root.Children.Add(host);
        int limit = _allPhotosLimit;
        DispatcherQueue dq = DispatcherQueue.GetForCurrentThread();
        _ = Task.Run(() =>
        {
            List<FileInfo> all = FindRecentPhotos(drive, int.MaxValue);
            List<FileInfo> slice = all.Take(limit).ToList();
            dq.TryEnqueue(() =>
            {
                host.Children.Clear();
                if (all.Count == 0) { host.Children.Add(new TextBlock { Text = "未找到照片。", Opacity = 0.68 }); return; }
                host.Children.Add(new TextBlock { Text = $"时间轴 · 共 {all.Count} 张（已显示 {slice.Count} 张 · 按住可拖出）", FontSize = 13, Opacity = 0.72 });
                foreach (IGrouping<DateTime, FileInfo> dayGroup in slice.GroupBy(f => f.LastWriteTime.Date).OrderByDescending(g => g.Key))
                {
                    DateTime d = dayGroup.Key;
                    string dayLabel = d == DateTime.Today ? $"今天 · {d:yyyy年MM月dd日}" : d == DateTime.Today.AddDays(-1) ? $"昨天 · {d:yyyy年MM月dd日}" : $"{d:yyyy年MM月dd日}";
                    host.Children.Add(new TextBlock { Text = $"{dayLabel}（{dayGroup.Count()} 张）", FontSize = 15, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, Margin = new Thickness(0, 6, 0, 2) });

                    List<FileInfo> dayPhotos = dayGroup.ToList();
                    var grid = new Grid { ColumnSpacing = 12, RowSpacing = 12 };
                    for (int c = 0; c < 4; c++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    for (int i = 0; i < dayPhotos.Count; i++)
                    {
                        if (i % 4 == 0) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                        Border tile = CreatePhotoTile(dayPhotos[i], 148);
                        Grid.SetRow(tile, i / 4); Grid.SetColumn(tile, i % 4); grid.Children.Add(tile);
                    }
                    host.Children.Add(grid);
                }
                if (slice.Count < all.Count)
                {
                    Button moreBtn = AppLocalState.CreatePrimaryButton($"加载更多（剩余 {all.Count - slice.Count} 张）");
                    moreBtn.Click += (_, _) => { _allPhotosLimit += 60; hub.TriggerUiRefresh(); };
                    host.Children.Add(moreBtn);
                }
            });
        });
        return new ScrollViewer { Content = root };
    }

    private static Border CreatePhotoTile(FileInfo f, double imgHeight)
    {
        string path = f.FullName;
        var card = new StackPanel { Spacing = 4 };
        var img = new Image { Height = imgHeight, Stretch = Stretch.Uniform };
        try { img.Source = new BitmapImage(new Uri(path)) { DecodePixelHeight = 320 }; } catch { }
        card.Children.Add(img);
        card.Children.Add(new TextBlock { Text = $"{f.LastWriteTime:yy-MM-dd HH:mm}", FontSize = 11, Opacity = 0.68 });
        var tile = new Border
        {
            Child = card,
            Padding = new Thickness(6),
            CornerRadius = new CornerRadius(10),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Background = new SolidColorBrush(Windows.UI.Color.FromArgb(24, 128, 128, 128)),
            BorderBrush = new SolidColorBrush(Windows.UI.Color.FromArgb(36, 128, 128, 128)),
            BorderThickness = new Thickness(1)
        };
        tile.Tapped += (_, _) => { try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); } catch { } };
        SynergyOverlaysHelper.AttachFileDragOut(tile, path);
        return tile;
    }

    private static List<FileInfo> FindRecentPhotos(string drive, int maxCount)
    {
        string[] candidates = [$"{drive}\\DCIM\\Camera", $"{drive}\\DCIM\\Screenshots", $"{drive}\\Pictures\\Screenshots", $"{drive}\\Pictures"];
        var result = new List<FileInfo>();
        foreach (string dir in candidates)
        {
            if (!Directory.Exists(dir)) continue;
            try { foreach (FileInfo f in new DirectoryInfo(dir).EnumerateFiles()) if (ImageExts.Contains(f.Extension, StringComparer.OrdinalIgnoreCase)) result.Add(f); }
            catch { }
        }
        return result.OrderByDescending(f => f.LastWriteTimeUtc).Take(maxCount).ToList();
    }

    private static List<FileInfo> FindRecentFiles(string drive, int maxCount)
    {
        string[] candidates = [$"{drive}\\Download", $"{drive}\\Documents", $"{drive}\\Desktop", $"{drive}\\DCIM\\Camera", $"{drive}\\Pictures"];
        var result = new List<FileInfo>();
        foreach (string dir in candidates)
        {
            if (!Directory.Exists(dir)) continue;
            try { foreach (FileInfo f in new DirectoryInfo(dir).EnumerateFiles()) if (!f.Name.StartsWith('.') && !IgnoredRecentExts.Contains(f.Extension)) result.Add(f); }
            catch { }
        }
        return result.OrderByDescending(f => f.LastWriteTimeUtc).Take(maxCount).ToList();
    }
}
