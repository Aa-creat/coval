using System.Diagnostics;
using System.Runtime.InteropServices.WindowsRuntime;
using Coval.Core.Security;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Streams;

namespace Coval.App;

/// <summary>
/// Builds the Windows 4-section Synergy Hub in exact order:
/// 1. 剪贴板 (Clipboard: text + image cards)
/// 2. 相册 (Gallery: remote device photo thumbnails)
/// 3. 最近 (Recent: recently modified remote files)
/// 4. 文件 (Files: remote root folder grid)
/// </summary>
internal static class SynergyHubViewBuilder
{
    private static string? _selectedPeerId;
    private static bool _showAllPhotosView;
    private static int _allPhotosLimit = 60;
    private static readonly string[] ImageExts = [".jpg", ".jpeg", ".png", ".webp", ".bmp", ".gif", ".heic", ".heif"];
    private static readonly HashSet<string> IgnoredRecentExts = new(StringComparer.OrdinalIgnoreCase) { ".lnk", ".url", ".ini", ".tmp", ".db", ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".msi", ".scr" };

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
        if (_showAllPhotosView && activePeer is not null && activeDrive is not null)
        {
            return BuildAllPhotosPage(hub, activePeer, activeDrive);
        }
        _showAllPhotosView = false;

        StackPanel root = AppLocalState.CreatePageContainer("协同功能");
        root.Children.Add(BuildClipboardSection(clipItems));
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
        root.Children.Add(Phase3MediaUiHelper.BuildMediaSection(hub, activePeer));
        root.Children.Add(BuildGallerySection(hub, activePeer, activeDrive));
        if (notifications.Count > 0) root.Children.Add(ClipboardBlobHelper.BuildNotificationSection(hub, notifications));
        root.Children.Add(BuildRecentSection(activePeer, activeDrive));
        root.Children.Add(BuildFilesSection(activePeer, activeDrive));
        return new ScrollViewer { Content = root };
    }

    private static ScrollViewer BuildAllPhotosPage(Phase2SynergyHub hub, TrustedPeerRecord peer, string drive)
    {
        StackPanel root = AppLocalState.CreatePageContainer($"相册 · {peer.DisplayName}");
        var backBtn = new Button { Content = "← 返回协同功能", CornerRadius = new CornerRadius(8) };
        backBtn.Click += (_, _) => { _showAllPhotosView = false; _allPhotosLimit = 60; hub.TriggerUiRefresh(); };
        root.Children.Add(backBtn);
        var host = new StackPanel { Spacing = 12 };
        host.Children.Add(new TextBlock { Text = "正在加载全部照片...", Opacity = 0.68 });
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
                host.Children.Add(new TextBlock { Text = $"时间轴 · 共 {all.Count} 张（已显示 {slice.Count} 张）", FontSize = 13, Opacity = 0.72 });
                foreach (IGrouping<DateTime, FileInfo> dayGroup in slice.GroupBy(f => f.LastWriteTime.Date).OrderByDescending(g => g.Key))
                {
                    DateTime d = dayGroup.Key;
                    string dayLabel = d == DateTime.Today ? $"今天 · {d:yyyy年MM月dd日}"
                        : d == DateTime.Today.AddDays(-1) ? $"昨天 · {d:yyyy年MM月dd日}"
                        : $"{d:yyyy年MM月dd日}";
                    var dayHeader = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 6, 0, 2) };
                    dayHeader.Children.Add(new Border
                    {
                        Width = 8, Height = 8, CornerRadius = new CornerRadius(4),
                        VerticalAlignment = VerticalAlignment.Center,
                        Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 59, 130, 246))
                    });
                    dayHeader.Children.Add(new TextBlock { Text = dayLabel, FontSize = 15, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
                    dayHeader.Children.Add(new TextBlock { Text = $"{dayGroup.Count()} 张", FontSize = 12, Opacity = 0.65, VerticalAlignment = VerticalAlignment.Bottom });
                    host.Children.Add(dayHeader);

                    List<FileInfo> dayPhotos = dayGroup.ToList();
                    var grid = new Grid { ColumnSpacing = 12, RowSpacing = 12 };
                    for (int c = 0; c < 4; c++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    for (int i = 0; i < dayPhotos.Count; i++)
                    {
                        if (i % 4 == 0) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                        Button tile = CreatePhotoTile(dayPhotos[i], 148, stretchHorizontal: true);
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

    private static Border BuildClipboardSection(IReadOnlyList<DeviceClipboardState> items)
    {
        var panel = new StackPanel { Spacing = 12 };
        panel.Children.Add(CreateSectionHeader("\uE77F", "剪贴板", $"共 {items.Count} 条不重复记录（含本机历史与图片，点击复制）"));
        if (items.Count == 0)
        {
            panel.Children.Add(new TextBlock { Text = "暂无剪贴板内容，复制文本或截图即可自动同步。", Opacity = 0.68, TextWrapping = TextWrapping.Wrap });
            return AppLocalState.WrapFluentCard(panel);
        }

        var weightedCards = items.Take(20)
            .Where(x => x.ImageBytes is { Length: > 0 } || !string.IsNullOrWhiteSpace(x.Preview))
            .Select(x => ((UIElement)BuildClipboardCard(x), EstimateClipWeight(x)))
            .ToList();
        panel.Children.Add(ClipboardBlobHelper.BuildMasonryGrid(weightedCards, columns: Math.Min(4, Math.Max(1, weightedCards.Count)), spacing: 10));
        return AppLocalState.WrapFluentCard(panel);
    }

    private static int EstimateClipWeight(DeviceClipboardState item) =>
        item.ImageBytes is { Length: > 0 } ? 175 : Math.Clamp(55 + item.Preview.Length, 55, 165);

    private static Button BuildClipboardCard(DeviceClipboardState item)
    {
        var body = new StackPanel { Spacing = 8, HorizontalAlignment = HorizontalAlignment.Stretch };
        if (item.ImageBytes is { Length: > 0 } imgBytes)
        {
            var img = new Image { MaxHeight = 160, Stretch = Stretch.Uniform, HorizontalAlignment = HorizontalAlignment.Center };
            _ = LoadImageBytesAsync(img, imgBytes);
            body.Children.Add(new Border { CornerRadius = new CornerRadius(8), Child = img });
        }
        else
        {
            body.Children.Add(new TextBlock
            {
                Text = item.Preview,
                FontSize = 13,
                TextWrapping = TextWrapping.Wrap,
                MaxLines = 5,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
        }
        body.Children.Add(new TextBlock
        {
            Text = $"{item.DeviceName} · {item.TimeText}",
            FontSize = 11,
            Opacity = 0.65,
            MaxLines = 1,
            TextTrimming = TextTrimming.CharacterEllipsis
        });

        var btn = new Button
        {
            Content = body,
            Padding = new Thickness(12, 10, 12, 10),
            CornerRadius = new CornerRadius(12),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch
        };
        btn.Click += (_, _) =>
        {
            if (item.ImageBytes is { Length: > 0 } bytes) _ = ClipboardBlobHelper.SetWindowsClipboardImageAsync(bytes);
            else { try { var pkg = new DataPackage(); pkg.SetText(item.FullText); Clipboard.SetContent(pkg); } catch { } }
        };
        return btn;
    }

    private static Border BuildGallerySection(Phase2SynergyHub hub, TrustedPeerRecord? peer, string? drive)
    {
        var panel = new StackPanel { Spacing = 12 };
        Button? viewAllBtn = null;
        if (peer is not null && drive is not null)
        {
            viewAllBtn = new Button { Content = "查看所有照片", CornerRadius = new CornerRadius(8) };
            viewAllBtn.Click += (_, _) => { _showAllPhotosView = true; hub.TriggerUiRefresh(); };
        }
        panel.Children.Add(CreateSectionHeader("\uEB9F", "相册", peer is not null ? peer.DisplayName : "暂无在线设备", viewAllBtn));
        var contentHost = new StackPanel { Spacing = 8 };
        if (peer is null || drive is null) contentHost.Children.Add(new TextBlock { Text = "设备连接后自动展示远程相册最新照片。", Opacity = 0.68 });
        else
        {
            contentHost.Children.Add(new TextBlock { Text = "正在加载最新照片...", Opacity = 0.65 });
            DispatcherQueue dq = DispatcherQueue.GetForCurrentThread();
            _ = Task.Run(() =>
            {
                List<FileInfo> photos = FindRecentPhotos(drive, 12);
                dq.TryEnqueue(() =>
                {
                    contentHost.Children.Clear();
                    if (photos.Count == 0) { contentHost.Children.Add(new TextBlock { Text = "未在 DCIM / Pictures 目录找到照片。", Opacity = 0.68 }); return; }
                    var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
                    foreach (FileInfo fi in photos) row.Children.Add(CreatePhotoTile(fi, 128, stretchHorizontal: false));
                    contentHost.Children.Add(new ScrollViewer { HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, Content = row });
                });
            });
        }
        panel.Children.Add(contentHost);
        return AppLocalState.WrapFluentCard(panel);
    }

    private static Button CreatePhotoTile(FileInfo fi, double height, bool stretchHorizontal)
    {
        string path = fi.FullName;
        string ext = fi.Extension.TrimStart('.').ToUpperInvariant();
        string timeText = fi.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss");
        var bmp = new BitmapImage { DecodePixelHeight = (int)height + 20, UriSource = new Uri(path) };
        var img = new Image { Source = bmp, Height = height, MaxWidth = 240, Stretch = Stretch.Uniform };
        var cardBody = new StackPanel { Spacing = 4, MinWidth = 126 };
        cardBody.Children.Add(new Border { CornerRadius = new CornerRadius(8), Height = height, HorizontalAlignment = HorizontalAlignment.Center, Child = img });
        cardBody.Children.Add(new TextBlock { Text = $"{FormatSize(fi.Length)} · {(string.IsNullOrEmpty(ext) ? "IMG" : ext)}", FontSize = 11, Opacity = 0.82, TextWrapping = TextWrapping.NoWrap, HorizontalAlignment = HorizontalAlignment.Center });
        cardBody.Children.Add(new TextBlock { Text = timeText, FontSize = 10, Opacity = 0.6, TextWrapping = TextWrapping.NoWrap, HorizontalAlignment = HorizontalAlignment.Center });
        var tileBtn = new Button
        {
            Padding = new Thickness(8), CornerRadius = new CornerRadius(12),
            HorizontalAlignment = stretchHorizontal ? HorizontalAlignment.Stretch : HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Stretch, Content = cardBody
        };
        tileBtn.Click += (_, _) => OpenInShell(path);
        return tileBtn;
    }

    private static Border BuildRecentSection(TrustedPeerRecord? peer, string? drive)
    {
        var panel = new StackPanel { Spacing = 12 };
        panel.Children.Add(CreateSectionHeader("\uE823", "最近", peer is not null ? peer.DisplayName : "暂无在线设备"));
        var contentHost = new StackPanel { Spacing = 8 };
        if (peer is null || drive is null)
        {
            contentHost.Children.Add(new TextBlock { Text = "设备连接后自动展示近期修改的文件。", Opacity = 0.68 });
        }
        else
        {
            contentHost.Children.Add(new TextBlock { Text = "正在扫描最近文件...", Opacity = 0.65 });
            DispatcherQueue dq = DispatcherQueue.GetForCurrentThread();
            _ = Task.Run(() =>
            {
                List<FileInfo> files = FindRecentFiles(drive, 12);
                dq.TryEnqueue(() =>
                {
                    contentHost.Children.Clear();
                    if (files.Count == 0) { contentHost.Children.Add(new TextBlock { Text = "暂无最近文件。", Opacity = 0.68 }); return; }
                    var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
                    foreach (FileInfo fi in files)
                    {
                        var info = new StackPanel { Spacing = 6, Width = 200, MinHeight = 76 };
                        info.Children.Add(new TextBlock
                        {
                            Text = fi.Name,
                            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                            TextWrapping = TextWrapping.Wrap,
                            MaxLines = 3,
                            MinHeight = 52,
                            TextTrimming = TextTrimming.CharacterEllipsis
                        });
                        info.Children.Add(new TextBlock { Text = $"{FormatSize(fi.Length)} · {fi.Extension.TrimStart('.').ToUpperInvariant()}", FontSize = 12, Opacity = 0.72, TextWrapping = TextWrapping.NoWrap });
                        var btn = new Button { Content = info, Padding = new Thickness(12, 12, 12, 12), CornerRadius = new CornerRadius(12), VerticalAlignment = VerticalAlignment.Stretch };
                        string fullPath = fi.FullName;
                        btn.Click += (_, _) => OpenInShell(fullPath);
                        row.Children.Add(btn);
                    }
                    contentHost.Children.Add(new ScrollViewer { HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, Content = row });
                });
            });
        }
        panel.Children.Add(contentHost);
        return AppLocalState.WrapFluentCard(panel);
    }

    private static Border BuildFilesSection(TrustedPeerRecord? peer, string? drive)
    {
        var panel = new StackPanel { Spacing = 12 };
        panel.Children.Add(CreateSectionHeader("\uE8B7", "文件", peer is not null && drive is not null ? $"{peer.DisplayName} ({drive}\\)" : "暂无在线设备"));
        var contentHost = new StackPanel { Spacing = 8 };
        if (peer is null || drive is null)
        {
            contentHost.Children.Add(new TextBlock { Text = "设备连接后自动挂载本地盘符并展示根目录文件夹。", Opacity = 0.68 });
        }
        else
        {
            Button openRootBtn = AppLocalState.CreatePrimaryButton($"在资源管理器中打开 {drive}\\");
            openRootBtn.Click += (_, _) => OpenInShell($"{drive}\\");
            contentHost.Children.Add(openRootBtn);

            var folderGridHost = new StackPanel();
            contentHost.Children.Add(folderGridHost);
            DispatcherQueue dq = DispatcherQueue.GetForCurrentThread();
            _ = Task.Run(() =>
            {
                List<DirectoryInfo> dirs = [];
                try
                {
                    dirs = new DirectoryInfo($"{drive}\\").EnumerateDirectories()
                        .Where(d => !d.Name.StartsWith('.') && !d.Name.StartsWith('$'))
                        .OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase)
                        .Take(12).ToList();
                }
                catch { }
                dq.TryEnqueue(() =>
                {
                    if (dirs.Count == 0) return;
                    var grid = new Grid { ColumnSpacing = 10, RowSpacing = 10 };
                    for (int c = 0; c < 4; c++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    for (int i = 0; i < dirs.Count; i++)
                    {
                        if (i % 4 == 0) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                        DirectoryInfo d = dirs[i];
                        var cell = new StackPanel { Spacing = 6, HorizontalAlignment = HorizontalAlignment.Center };
                        cell.Children.Add(new FontIcon { Glyph = "\uE8B7", FontSize = 26, Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 244, 180, 42)) });
                        cell.Children.Add(new TextBlock { Text = d.Name, FontSize = 12, MaxLines = 1, TextTrimming = TextTrimming.CharacterEllipsis, HorizontalAlignment = HorizontalAlignment.Center });
                        var btn = new Button { Content = cell, HorizontalAlignment = HorizontalAlignment.Stretch, Padding = new Thickness(8, 12, 8, 10), CornerRadius = new CornerRadius(10) };
                        string fullPath = d.FullName;
                        btn.Click += (_, _) => OpenInShell(fullPath);
                        Grid.SetRow(btn, i / 4);
                        Grid.SetColumn(btn, i % 4);
                        grid.Children.Add(btn);
                    }
                    folderGridHost.Children.Add(grid);
                });
            });
        }
        panel.Children.Add(contentHost);
        return AppLocalState.WrapFluentCard(panel);
    }

    private static Grid CreateSectionHeader(string glyph, string title, string subtitle, UIElement? trailing = null)
    {
        var grid = new Grid { ColumnSpacing = 8 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var left = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        left.Children.Add(new FontIcon { Glyph = glyph, FontSize = 18 });
        left.Children.Add(new TextBlock { Text = title, FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        left.Children.Add(new TextBlock { Text = subtitle, FontSize = 12, Opacity = 0.68, VerticalAlignment = VerticalAlignment.Bottom, TextTrimming = TextTrimming.CharacterEllipsis });
        Grid.SetColumn(left, 0);
        grid.Children.Add(left);
        if (trailing is not null) { Grid.SetColumn((FrameworkElement)trailing, 1); grid.Children.Add(trailing); }
        return grid;
    }

    private static List<FileInfo> FindRecentPhotos(string drive, int maxCount)
    {
        var list = new List<FileInfo>();
        foreach (string rel in new[] { @"DCIM\Camera", @"DCIM\Screenshots", @"Pictures\Screenshots", @"Pictures" })
        {
            string dir = Path.Combine($"{drive}\\", rel);
            if (!Directory.Exists(dir)) continue;
            try
            {
                foreach (FileInfo fi in new DirectoryInfo(dir).EnumerateFiles())
                {
                    if (ImageExts.Contains(fi.Extension, StringComparer.OrdinalIgnoreCase)) list.Add(fi);
                }
            }
            catch { }
        }
        return list.OrderByDescending(f => f.LastWriteTimeUtc).Take(maxCount).ToList();
    }

    private static List<FileInfo> FindRecentFiles(string drive, int maxCount)
    {
        var list = new List<FileInfo>();
        foreach (string rel in new[] { "Download", "Documents", @"DCIM\Camera", "Pictures", "Music" })
        {
            string dir = Path.Combine($"{drive}\\", rel);
            if (!Directory.Exists(dir)) continue;
            try
            {
                foreach (FileInfo fi in new DirectoryInfo(dir).EnumerateFiles())
                {
                    if (!fi.Name.StartsWith('.') && !IgnoredRecentExts.Contains(fi.Extension)) list.Add(fi);
                }
            }
            catch { }
        }
        return list.OrderByDescending(f => f.LastWriteTimeUtc).Take(maxCount).ToList();
    }

    private static async Task LoadImageBytesAsync(Image target, byte[] bytes)
    {
        try
        {
            using var ras = new InMemoryRandomAccessStream();
            await ras.WriteAsync(bytes.AsBuffer());
            ras.Seek(0);
            var bmp = new BitmapImage { DecodePixelWidth = 220 };
            await bmp.SetSourceAsync(ras);
            target.Source = bmp;
        }
        catch { }
    }

    private static string FormatSize(long bytes) => bytes switch
    {
        >= 1024L * 1024 * 1024 => $"{bytes / (1024.0 * 1024 * 1024):F1} GB",
        >= 1024L * 1024 => $"{bytes / (1024.0 * 1024):F1} MB",
        >= 1024L => $"{bytes / 1024.0:F0} KB",
        _ => $"{bytes} B"
    };

    private static void OpenInShell(string path)
    {
        try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); } catch { }
    }
}
