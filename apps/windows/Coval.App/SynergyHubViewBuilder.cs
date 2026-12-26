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
    private enum WinSecondaryPage { None, Gallery, ScreenCast }

    private static string? _selectedPeerId;
    private static WinSecondaryPage _activePage = WinSecondaryPage.None;
    private static int _allPhotosLimit = 60;
    private static readonly string[] ImageExts = [".jpg", ".jpeg", ".png", ".webp", ".bmp", ".gif", ".heic", ".heif"];
    private static readonly HashSet<string> IgnoredRecentExts = new(StringComparer.OrdinalIgnoreCase)
        { ".lnk", ".url", ".ini", ".tmp", ".db", ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".msi", ".scr" };

    public static string ComputeSignature(Phase2SynergyHub hub, IReadOnlyList<TrustedPeerRecord> trustedPeers, Func<string, bool> isOnline)
    {
        string peers = string.Join(",", trustedPeers.Where(p => isOnline(p.DeviceId)).Select(p => $"{p.DeviceId}:{hub.GetMountPoint(p.DeviceId)}:{Phase3MediaUiHelper.HasActiveViewer(p.DeviceId)}"));
        string senderId = Phase3MediaUiHelper.GetActiveSenderTarget(hub)?.PeerId ?? "";
        return $"{_activePage}|{_selectedPeerId}|{_allPhotosLimit}|{senderId}|{peers}";
    }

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
        _activePage = WinSecondaryPage.None;

        StackPanel root = AppLocalState.CreatePageContainer("协同功能");
        root.MaxWidth = 1040;
        root.HorizontalAlignment = HorizontalAlignment.Center;

        // 1. 公共功能（所有设备）：剪贴板 + 屏幕共享（列出全部在线设备）+ 通知（全部设备）
        root.Children.Add(BuildClipboardStrip(clipItems));
        root.Children.Add(BuildGlobalCastAndNotifRow(hub, onlinePeers, notifications));

        // 2. 单设备功能（相册 / 文件 / 最近）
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

        // Per-device 3-column compact hub tiles: 相册 / 文件 / 最近
        var tileGrid = new Grid { ColumnSpacing = 14, RowSpacing = 14 };
        for (int c = 0; c < 3; c++) tileGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        tileGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        string galleryDesc = activePeer is null ? "未连接设备" : activeDrive is null ? "正在挂载相册..." : $"浏览「{activePeer.DisplayName}」时间轴照片";
        string filesDesc = activePeer is null ? "未连接设备" : activeDrive is null ? "正在挂载虚拟盘..." : $"已挂载为 {activeDrive}\\";
        string recentDesc = activePeer is null ? "未连接设备" : "快速打开或拖出最近文件";

        var tiles = new (string Glyph, string Title, string Desc, string Action, Action<FrameworkElement> OnClick)[]
        {
            ("\uEB9F", "相册", galleryDesc, "进入", _ => { if (activePeer is not null && activeDrive is not null) { _activePage = WinSecondaryPage.Gallery; hub.TriggerUiRefresh(); } }),
            ("\uE8B7", "文件", filesDesc, "悬浮展开", el => { if (el.XamlRoot is not null && activePeer is not null && activeDrive is not null) SynergyOverlaysHelper.ShowFilesOverlay(el.XamlRoot, activePeer.DisplayName, activeDrive); }),
            ("\uE81C", "最近", recentDesc, "悬浮展开", el =>
            {
                if (el.XamlRoot is null || activePeer is null || activeDrive is null) return;
                string drv = activeDrive; string pname = activePeer.DisplayName; XamlRoot xr = el.XamlRoot;
                DispatcherQueue dq = DispatcherQueue.GetForCurrentThread();
                _ = Task.Run(() =>
                {
                    List<FileInfo> files = FindRecentFiles(drv, 24);
                    dq.TryEnqueue(() => SynergyOverlaysHelper.ShowRecentFilesOverlay(xr, pname, files));
                });
            })
        };

        for (int i = 0; i < tiles.Length; i++)
        {
            var t = tiles[i];
            Button tileBtn = CreateCompactHubTile(t.Glyph, t.Title, t.Desc, t.Action, t.OnClick);
            Grid.SetRow(tileBtn, 0);
            Grid.SetColumn(tileBtn, i);
            tileGrid.Children.Add(tileBtn);
        }
        root.Children.Add(tileGrid);
        return new ScrollViewer { Content = root };
    }

    private static Grid BuildGlobalCastAndNotifRow(
        Phase2SynergyHub hub,
        IReadOnlyList<TrustedPeerRecord> onlinePeers,
        IReadOnlyList<RemoteNotificationItem> notifications)
    {
        var row = new Grid { ColumnSpacing = 14 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var castPanel = new StackPanel { Spacing = 10 };
        var castHeader = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        castHeader.Children.Add(new FontIcon { Glyph = "\uE7F4", FontSize = 18 });
        castHeader.Children.Add(new TextBlock { Text = "屏幕共享（所有设备）", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        castPanel.Children.Add(castHeader);
        if (Phase3MediaUiHelper.GetActiveSenderTarget(hub) is { } castingTo)
        {
            var bar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
            bar.Children.Add(new TextBlock { Text = $"● 正在向「{castingTo.PeerName}」提供屏幕画面", FontSize = 12, Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 34, 197, 94)), VerticalAlignment = VerticalAlignment.Center });
            var stopBtn = new Button { Content = "停止共享", FontSize = 12, Padding = new Thickness(10, 4, 10, 4), CornerRadius = new CornerRadius(8) };
            stopBtn.Click += (_, _) => Phase3MediaUiHelper.StopActiveSender(hub);
            bar.Children.Add(stopBtn); castPanel.Children.Add(bar);
        }
        if (onlinePeers.Count == 0)
        {
            castPanel.Children.Add(new TextBlock { Text = "连接设备后，可在此一键查看任意在线设备的屏幕。", FontSize = 12, Opacity = 0.68 });
        }
        else
        {
            var btns = new List<UIElement>();
            foreach (TrustedPeerRecord p in onlinePeers)
            {
                TrustedPeerRecord cap = p;
                bool active = Phase3MediaUiHelper.HasActiveViewer(cap.DeviceId);
                Button b = AppLocalState.CreatePrimaryButton(active ? $"打开「{cap.DisplayName}」窗口" : $"查看「{cap.DisplayName}」屏幕");
                b.Click += async (_, _) =>
                {
                    if (Phase3MediaUiHelper.HasActiveViewer(cap.DeviceId)) Phase3MediaUiHelper.FocusViewer(cap.DeviceId);
                    else await hub.SendMediaSignalAsync(cap.DeviceId, new Coval.Core.Protocol.RtcSignalPayload($"pull-{Environment.TickCount64:x}", "cast_request"));
                };
                btns.Add(b);
            }
            castPanel.Children.Add(UiLayoutHelpers.CreateFlowGroup(btns, maxPerRow: 3));
        }
        Border castCard = AppLocalState.WrapFluentCard(castPanel);
        Grid.SetColumn(castCard, 0);
        row.Children.Add(castCard);

        string notifDesc = notifications.Count == 0 ? "暂无来自其他设备的通知" : $"共 {notifications.Count} 条通知（全部设备）";
        Button notifTile = CreateCompactHubTile("\uEA8F", "通知", notifDesc, "悬浮展开", el =>
        {
            if (el.XamlRoot is not null) SynergyOverlaysHelper.ShowNotificationsOverlay(el.XamlRoot, hub, notifications);
        });
        Grid.SetColumn(notifTile, 1);
        row.Children.Add(notifTile);
        return row;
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
        expandBtn.Click += (_, _) => { if (expandBtn.XamlRoot is not null) SynergyOverlaysHelper.ShowClipboardOverlay(expandBtn.XamlRoot, items); };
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
        // Windows always opens incoming streams in a dedicated resizable WindowsScreenCastWindow;
        // do NOT render a redundant in-app video preview box here.
        StackPanel root = AppLocalState.CreatePageContainer("屏幕协作");
        root.MaxWidth = 680;
        root.HorizontalAlignment = HorizontalAlignment.Center;

        var navRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        var backBtn = new Button { Content = "← 返回协同功能", CornerRadius = new CornerRadius(8) };
        backBtn.Click += (_, _) => { _activePage = WinSecondaryPage.None; hub.TriggerUiRefresh(); };
        navRow.Children.Add(backBtn);

        if (activePeer is not null && Phase3MediaUiHelper.HasActiveViewer(activePeer.DeviceId))
        {
            string pid = activePeer.DeviceId;
            Button focusBtn = AppLocalState.CreatePrimaryButton("聚焦独立投屏窗口");
            focusBtn.Click += (_, _) => Phase3MediaUiHelper.FocusViewer(pid);
            navRow.Children.Add(focusBtn);
        }
        root.Children.Add(navRow);

        root.Children.Add(Phase3MediaUiHelper.BuildMediaSection(hub, activePeer));

        var infoPanel = new StackPanel { Spacing = 8 };
        infoPanel.Children.Add(new TextBlock { Text = "独立窗口与画质说明", FontSize = 15, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        infoPanel.Children.Add(new TextBlock
        {
            Text = "收到手机或平板投屏时，将自动按当前显示器可用空间新开独立窗口最大化显示，应用内不重复占位；点击投屏窗口左侧「>」按钮可展开浮窗实时调节码率（按实际画面像素动态计算推荐码率）。",
            FontSize = 13,
            Opacity = 0.78,
            TextWrapping = TextWrapping.Wrap
        });
        root.Children.Add(AppLocalState.WrapFluentCard(infoPanel));

        return new ScrollViewer { Content = root };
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
                        var countLabel = new TextBlock { Text = $"时间轴 · 共 {all.Count} 张（已显示 {slice.Count} 张 · 按住可拖出）", FontSize = 13, Opacity = 0.72 };
                        host.Children.Add(countLabel);
                        var groupsHost = new StackPanel { Spacing = 12 };
                        host.Children.Add(groupsHost);

                        int renderedCount = 0;
                        void AppendRange(int startIdx, int count)
                        {
                            List<FileInfo> batch = all.Skip(startIdx).Take(count).ToList();
                            if (batch.Count == 0) return;
                            foreach (IGrouping<DateTime, FileInfo> dayGroup in batch.GroupBy(f => f.LastWriteTime.Date).OrderByDescending(g => g.Key))
                            {
                                DateTime d = dayGroup.Key;
                                string dayLabel = d == DateTime.Today ? $"今天 · {d:yyyy年MM月dd日}" : d == DateTime.Today.AddDays(-1) ? $"昨天 · {d:yyyy年MM月dd日}" : $"{d:yyyy年MM月dd日}";
                                groupsHost.Children.Add(new TextBlock { Text = $"{dayLabel}（{dayGroup.Count()} 张）", FontSize = 15, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, Margin = new Thickness(0, 6, 0, 2) });

                                List<UIElement> dayTiles = dayGroup.Select(f => (UIElement)CreatePhotoTile(f, 148)).ToList();
                                groupsHost.Children.Add(UiLayoutHelpers.CreateFlowGroup(dayTiles, maxPerRow: 3, spacing: 12));
                            }
                            renderedCount += batch.Count;
                            countLabel.Text = $"时间轴 · 共 {all.Count} 张（已显示 {renderedCount} 张 · 按住可拖出）";
                        }

                        AppendRange(0, slice.Count);

                        if (renderedCount < all.Count)
                        {
                            Button moreBtn = AppLocalState.CreatePrimaryButton($"加载更多（剩余 {all.Count - renderedCount} 张）");
                            moreBtn.Click += (_, _) => { _allPhotosLimit += 60; AppendRange(renderedCount, 60); if (renderedCount >= all.Count) host.Children.Remove(moreBtn); else moreBtn.Content = $"加载更多（剩余 {all.Count - renderedCount} 张）"; };
                            host.Children.Add(moreBtn);
                        }
                    });
        });
        return new ScrollViewer { Content = root };
    }

    private static Border CreatePhotoTile(FileInfo f, double imgHeight)
    {
        string path = f.FullName;
        string ext = f.Extension.TrimStart('.').ToUpperInvariant();
        if (string.IsNullOrEmpty(ext)) ext = "IMG";
        var card = new StackPanel { Spacing = 4, HorizontalAlignment = HorizontalAlignment.Center };
        var img = new Image { Height = imgHeight, Width = imgHeight, Stretch = Stretch.Uniform };
        var meta1 = new TextBlock { Text = $"{SynergyOverlaysHelper.FormatSize(f.Length)} · {ext}", FontSize = 11, Opacity = 0.78, HorizontalAlignment = HorizontalAlignment.Center };
        var meta2 = new TextBlock { Text = $"{f.LastWriteTime:yyyy-MM-dd HH:mm:ss}", FontSize = 10, Opacity = 0.62, HorizontalAlignment = HorizontalAlignment.Center };
        try
        {
            var bmp = new BitmapImage(new Uri(path)) { DecodePixelHeight = 360 };
            bmp.ImageOpened += (_, _) => { if (bmp.PixelWidth > 0 && bmp.PixelHeight > 0) img.Width = Math.Clamp(imgHeight * bmp.PixelWidth / bmp.PixelHeight, 96, 224); };
            img.Source = bmp;
        }
        catch { }
        card.Children.Add(new Border { CornerRadius = new CornerRadius(10), Child = img });
        card.Children.Add(meta1);
        card.Children.Add(meta2);
        var tile = new Border { Child = card, Padding = new Thickness(8), CornerRadius = new CornerRadius(12), HorizontalAlignment = HorizontalAlignment.Left, Background = new SolidColorBrush(Windows.UI.Color.FromArgb(24, 128, 128, 128)), BorderBrush = new SolidColorBrush(Windows.UI.Color.FromArgb(36, 128, 128, 128)), BorderThickness = new Thickness(1) };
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
