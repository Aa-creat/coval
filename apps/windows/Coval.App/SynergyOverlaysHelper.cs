using System.Diagnostics;
using System.Runtime.InteropServices.WindowsRuntime;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Streams;

namespace Coval.App;

internal static class SynergyOverlaysHelper
{
    private static Popup? _activePopup;
    public static Action? OnBeforeLocalClipboardWrite;
    public static bool IsOverlayOpen => _activePopup?.IsOpen == true;

    public static void CloseActiveOverlay()
    {
        if (_activePopup is not null)
        {
            _activePopup.IsOpen = false;
            _activePopup = null;
        }
    }

    public static void ShowLightDismissOverlay(XamlRoot xamlRoot, string title, UIElement body, double preferredMaxWidth = 960, FrameworkElement? headerAction = null)
    {
        CloseActiveOverlay();
        double rootW = Math.Max(640, xamlRoot.Size.Width);
        double rootH = Math.Max(480, xamlRoot.Size.Height);
        double cardW = Math.Min(preferredMaxWidth, rootW * 0.90);
        double cardMaxH = rootH * 0.84;

        var overlayRoot = new Grid { Width = rootW, Height = rootH };
        var scrim = new Grid { Background = new SolidColorBrush(Windows.UI.Color.FromArgb(115, 0, 0, 0)) };
        scrim.Tapped += (_, _) => CloseActiveOverlay();
        overlayRoot.Children.Add(scrim);

        var header = new Grid { ColumnSpacing = 8 };
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        if (headerAction is not null) header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var titleTb = new TextBlock { Text = title, FontSize = 18, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        Grid.SetColumn(titleTb, 0);
        header.Children.Add(titleTb);
        int closeCol = 1;
        if (headerAction is not null)
        {
            Grid.SetColumn(headerAction, 1);
            header.Children.Add(headerAction);
            closeCol = 2;
        }
        var closeBtn = new Button { Content = new FontIcon { Glyph = "\uE711", FontSize = 13 }, Padding = new Thickness(8, 6, 8, 6), CornerRadius = new CornerRadius(8) };
        AutomationProperties.SetName(closeBtn, "关闭浮层");
        closeBtn.Click += (_, _) => CloseActiveOverlay();
        Grid.SetColumn(closeBtn, closeCol);
        header.Children.Add(closeBtn);

        var container = new Grid { RowSpacing = 12 };
        container.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        container.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        Grid.SetRow(header, 0);
        container.Children.Add(header);

        var scroller = new ScrollViewer { Content = body, MaxHeight = Math.Max(260, cardMaxH - 92) };
        Grid.SetRow(scroller, 1);
        container.Children.Add(scroller);

        Brush? cardBg = AppLocalState.TryThemeBrush("SolidBackgroundFillColorBaseBrush") ?? AppLocalState.CardBackgroundBrush();
        Brush? cardBorder = AppLocalState.CardBorderBrush();

        var card = new Border
        {
            Width = cardW,
            MaxHeight = cardMaxH,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Padding = new Thickness(20),
            CornerRadius = new CornerRadius(18),
            Background = cardBg,
            BorderBrush = cardBorder,
            BorderThickness = new Thickness(1),
            Child = container
        };
        card.Tapped += (_, e) => e.Handled = true;
        overlayRoot.Children.Add(card);

        var popup = new Popup
        {
            XamlRoot = xamlRoot,
            IsLightDismissEnabled = true,
            Child = overlayRoot
        };
        popup.Closed += (_, _) => { if (ReferenceEquals(_activePopup, popup)) _activePopup = null; };
        _activePopup = popup;
        popup.IsOpen = true;
    }

    public static void AttachFileDragOut(UIElement element, string filePath)
    {
        element.CanDrag = true;
        element.DragStarting += async (_, args) =>
        {
            args.Data.RequestedOperation = DataPackageOperation.Copy;
            var deferral = args.GetDeferral();
            try
            {
                if (File.Exists(filePath))
                {
                    StorageFile sf = await StorageFile.GetFileFromPathAsync(filePath);
                    args.Data.SetStorageItems([sf]);
                }
            }
            catch (Exception ex)
            {
                Trace.TraceWarning($"[Overlay] AttachFileDragOut failed for {filePath}: {ex.GetType().Name}: {ex.Message}");
            }
            finally { deferral.Complete(); }
        };
    }

    public static void ShowClipboardOverlay(XamlRoot xamlRoot, IReadOnlyList<DeviceClipboardState> items)
    {
        double availW = Math.Min(960, Math.Max(600, xamlRoot.Size.Width * 0.86));
        int cols = Math.Max(2, (int)(availW / 240));
        var weighted = new List<(UIElement Element, int Weight)>();
        foreach (DeviceClipboardState item in items.Take(36))
        {
            if (item.ImageBytes is not { Length: > 0 } && string.IsNullOrWhiteSpace(item.Preview)) continue;
            var content = new StackPanel { Spacing = 6 };
            if (item.ImageBytes is { Length: > 0 } imgBytes)
            {
                var img = new Image { MaxHeight = 190, Stretch = Stretch.Uniform, HorizontalAlignment = HorizontalAlignment.Stretch };
                _ = LoadImageAsync(img, imgBytes);
                content.Children.Add(img);
            }
            else
            {
                content.Children.Add(new TextBlock { Text = item.Preview, FontSize = 13, TextWrapping = TextWrapping.Wrap, MaxLines = 6, TextTrimming = TextTrimming.CharacterEllipsis });
            }
            content.Children.Add(new TextBlock { Text = $"{item.DeviceName} · {item.TimeText}", FontSize = 11, Opacity = 0.66 });
            var btn = new Button { Content = content, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch, Padding = new Thickness(12, 10, 12, 10), CornerRadius = new CornerRadius(12) };
            DeviceClipboardState cap = item;
            btn.Click += (_, _) => _ = CopyItemToClipboardAsync(cap);
            weighted.Add((btn, item.ImageBytes is { Length: > 0 } ? 180 : 64 + Math.Min(120, item.Preview.Length)));
        }
        UIElement body = weighted.Count == 0
            ? new TextBlock { Text = "暂无剪贴板记录。", Opacity = 0.68 }
            : ClipboardBlobHelper.BuildMasonryGrid(weighted, columns: cols);
        ShowLightDismissOverlay(xamlRoot, $"剪贴板（{items.Count} 条）", body, preferredMaxWidth: 1020);
    }

    public static void ShowNotificationsOverlay(XamlRoot xamlRoot, Phase2SynergyHub hub, IReadOnlyList<RemoteNotificationItem> items)
    {
        double availW = Math.Min(1020, Math.Max(520, xamlRoot.Size.Width * 0.86));
        int cols = Math.Max(1, (int)(availW / 320));
        UIElement body;
        if (items.Count == 0)
        {
            body = new TextBlock { Text = "暂无来自其他设备的通知。", Opacity = 0.68 };
        }
        else
        {
            var grid = new Grid { ColumnSpacing = 12, RowSpacing = 12 };
            for (int c = 0; c < cols; c++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            List<RemoteNotificationItem> list = items.Take(30).ToList();
            for (int i = 0; i < list.Count; i++)
            {
                if (i % cols == 0) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                Border card = BuildNotificationCard(hub, list[i]);
                Grid.SetRow(card, i / cols);
                Grid.SetColumn(card, i % cols);
                grid.Children.Add(card);
            }
            body = grid;
        }
        ShowLightDismissOverlay(xamlRoot, $"通知（{items.Count} 条）", body, preferredMaxWidth: 1060);
    }

    private static Border BuildNotificationCard(Phase2SynergyHub hub, RemoteNotificationItem n)
    {
        var card = new StackPanel { Spacing = 6 };
        var top = new Grid { ColumnSpacing = 8 };
        top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var meta = new StackPanel { Spacing = 1 };
        meta.Children.Add(new TextBlock { Text = $"{n.AppName} · {n.PeerName}", FontSize = 12, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, Opacity = 0.85 });
        string time = ClipboardBlobHelper.FormatSafeUnixMs(n.PostTimeMs);
        meta.Children.Add(new TextBlock { Text = time, FontSize = 11, Opacity = 0.56 });
        Grid.SetColumn(meta, 0);
        top.Children.Add(meta);

        var dismissBtn = new Button { Content = "清除", FontSize = 11, Padding = new Thickness(8, 3, 8, 3), CornerRadius = new CornerRadius(6) };
        RemoteNotificationItem cap = n;
        dismissBtn.Click += (_, _) => _ = hub.SendNotificationActionAsync(cap.PeerId, cap.Key, "dismiss");
        Grid.SetColumn(dismissBtn, 1);
        top.Children.Add(dismissBtn);
        card.Children.Add(top);

        if (!string.IsNullOrWhiteSpace(n.Title))
            card.Children.Add(new TextBlock { Text = n.Title, FontSize = 14, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap });
        if (!string.IsNullOrWhiteSpace(n.Text))
            card.Children.Add(new TextBlock { Text = n.Text, FontSize = 13, Opacity = 0.92, TextWrapping = TextWrapping.Wrap });

        if (n.CanReply)
        {
            var replyGrid = new Grid { ColumnSpacing = 6, Margin = new Thickness(0, 4, 0, 0) };
            replyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            replyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var box = new TextBox { PlaceholderText = "输入回复内容..." };
            Button sendBtn = AppLocalState.CreatePrimaryButton("回复");
            sendBtn.Padding = new Thickness(10, 5, 10, 5);
            sendBtn.Click += (_, _) => { string txt = box.Text.Trim(); if (txt.Length > 0) { box.Text = ""; _ = hub.SendNotificationActionAsync(cap.PeerId, cap.Key, "reply", txt); } };
            Grid.SetColumn(box, 0); Grid.SetColumn(sendBtn, 1);
            replyGrid.Children.Add(box); replyGrid.Children.Add(sendBtn);
            card.Children.Add(replyGrid);
        }

        return new Border
        {
            MinHeight = 136,
            Padding = new Thickness(14, 12, 14, 12),
            CornerRadius = new CornerRadius(14),
            Background = AppLocalState.CardBackgroundBrush(),
            BorderBrush = AppLocalState.CardBorderBrush(),
            BorderThickness = new Thickness(1),
            Child = card
        };
    }

    public static void ShowRecentFilesOverlay(XamlRoot xamlRoot, string peerName, List<FileInfo> files)
    {
        double availW = Math.Min(960, Math.Max(520, xamlRoot.Size.Width * 0.86));
        int cols = Math.Max(2, (int)(availW / 180));
        var outer = new StackPanel { Spacing = 10 };
        outer.Children.Add(new TextBlock { Text = "点击直接打开，按住可拖动文件到桌面或其他应用", FontSize = 12, Opacity = 0.68 });
        if (files.Count == 0)
        {
            outer.Children.Add(new TextBlock { Text = "暂无最近文件。", Opacity = 0.68 });
        }
        else
        {
            var grid = new Grid { ColumnSpacing = 10, RowSpacing = 10 };
            for (int c = 0; c < cols; c++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            for (int i = 0; i < files.Count; i++)
            {
                if (i % cols == 0) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                FileInfo f = files[i];
                string path = f.FullName;
                string ext = f.Extension.TrimStart('.').ToUpperInvariant();
                if (string.IsNullOrEmpty(ext)) ext = "FILE";
                var col = new StackPanel { Spacing = 6 };
                col.Children.Add(new FontIcon { Glyph = "\uE8A5", FontSize = 22, HorizontalAlignment = HorizontalAlignment.Left });
                col.Children.Add(new TextBlock { Text = f.Name, FontSize = 12, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, MaxLines = 2, TextTrimming = TextTrimming.CharacterEllipsis });
                col.Children.Add(new TextBlock { Text = $"{FormatSize(f.Length)} · {ext}", FontSize = 11, Opacity = 0.72 });
                col.Children.Add(new TextBlock { Text = $"{f.LastWriteTime:yyyy-MM-dd HH:mm:ss}", FontSize = 10, Opacity = 0.58 });
                var card = new Button
                {
                    Content = col,
                    MinHeight = 132,
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch,
                    VerticalContentAlignment = VerticalAlignment.Top,
                    Padding = new Thickness(12, 10, 12, 10),
                    CornerRadius = new CornerRadius(12),
                    Background = AppLocalState.CardBackgroundBrush(),
                    BorderBrush = AppLocalState.CardBorderBrush(),
                    BorderThickness = new Thickness(1)
                };
                AutomationProperties.SetName(card, $"打开最近文件 {f.Name}");
                card.Click += (_, _) =>
                {
                    try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); }
                    catch (Exception ex) { Trace.TraceWarning($"[Overlay] Open recent file failed: {ex.GetType().Name}: {ex.Message}"); }
                };
                AttachFileDragOut(card, path);
                Grid.SetRow(card, i / cols);
                Grid.SetColumn(card, i % cols);
                grid.Children.Add(card);
            }
            outer.Children.Add(grid);
        }
        ShowLightDismissOverlay(xamlRoot, $"最近文件 · {peerName}", outer, preferredMaxWidth: 980);
    }

    public static void ShowFilesOverlay(XamlRoot xamlRoot, string peerName, string drive)
    {
        double availW = Math.Min(960, Math.Max(520, xamlRoot.Size.Width * 0.86));
        int cols = Math.Max(2, (int)(availW / 184));
        var container = new StackPanel { Spacing = 10 };
        container.Children.Add(new TextBlock { Text = "正在加载远端目录...", FontSize = 13, Opacity = 0.72 });
        Button openExplorerBtn = AppLocalState.CreatePrimaryButton($"资源管理器打开 {drive}\\");
        openExplorerBtn.Click += (_, _) =>
        {
            try { Process.Start(new ProcessStartInfo($"{drive}\\") { UseShellExecute = true }); }
            catch (Exception ex) { Trace.TraceWarning($"[Overlay] Open explorer failed for {drive}: {ex.GetType().Name}: {ex.Message}"); }
        };
        ShowLightDismissOverlay(xamlRoot, $"文件 · {peerName}", container, preferredMaxWidth: 980, headerAction: openExplorerBtn);

        var dq = container.DispatcherQueue;
        _ = Task.Run(() =>
        {
            List<(string Name, string FullName)> dirs = [];
            try
            {
                dirs = new DirectoryInfo($"{drive}\\").EnumerateDirectories()
                    .Where(d => !d.Name.StartsWith('.') && !d.Name.StartsWith('$')).Take(48)
                    .Select(d => (d.Name, d.FullName)).ToList();
            }
            catch (Exception ex)
            {
                Trace.TraceWarning($"[Overlay] EnumerateDirectories failed for {drive}: {ex.GetType().Name}: {ex.Message}");
            }
            dq?.TryEnqueue(() =>
            {
                container.Children.Clear();
                if (dirs.Count == 0) { container.Children.Add(new TextBlock { Text = "暂无可显示目录。", Opacity = 0.68 }); return; }
                var grid = new Grid { ColumnSpacing = 10, RowSpacing = 10 };
                for (int c = 0; c < cols; c++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                for (int i = 0; i < dirs.Count; i++)
                {
                    if (i % cols == 0) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                    string path = dirs[i].FullName;
                    var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
                    row.Children.Add(new FontIcon { Glyph = "\uE8B7", FontSize = 18 });
                    row.Children.Add(new TextBlock { Text = dirs[i].Name, FontSize = 13, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis });
                    var btn = new Button { Content = row, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left, Padding = new Thickness(12, 10, 12, 10), CornerRadius = new CornerRadius(10) };
                    btn.Click += (_, _) =>
                    {
                        try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); }
                        catch (Exception ex) { Trace.TraceWarning($"[Overlay] Open directory failed: {ex.GetType().Name}: {ex.Message}"); }
                    };
                    Grid.SetRow(btn, i / cols); Grid.SetColumn(btn, i % cols); grid.Children.Add(btn);
                }
                container.Children.Add(grid);
            });
        });
    }

    public static async Task LoadImageAsync(Image target, byte[] bytes)
    {
        try
        {
            using var ras = new InMemoryRandomAccessStream();
            await ras.WriteAsync(bytes.AsBuffer());
            ras.Seek(0);
            var bmp = new BitmapImage { DecodePixelWidth = 320 };
            await bmp.SetSourceAsync(ras);
            target.Source = bmp;
        }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[Overlay] LoadImageAsync failed: {ex.GetType().Name}: {ex.Message}");
        }
    }

    public static void CopyItemToClipboard(DeviceClipboardState item) => _ = CopyItemToClipboardAsync(item);

    public static async Task CopyItemToClipboardAsync(DeviceClipboardState item)
    {
        try
        {
            OnBeforeLocalClipboardWrite?.Invoke();
            var pkg = new DataPackage();
            if (item.ImageBytes is { Length: > 0 } imgBytes)
            {
                var ras = new InMemoryRandomAccessStream();
                await ras.WriteAsync(imgBytes.AsBuffer());
                ras.Seek(0);
                pkg.SetBitmap(RandomAccessStreamReference.CreateFromStream(ras));
            }
            else if (!string.IsNullOrEmpty(item.FullText))
            {
                pkg.SetText(item.FullText);
            }
            Clipboard.SetContent(pkg);
        }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[Overlay] CopyItemToClipboardAsync failed: {ex.GetType().Name}: {ex.Message}");
        }
    }

    public static string FormatSize(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{bytes / 1024.0:F1} KB",
        < 1024L * 1024 * 1024 => $"{bytes / (1024.0 * 1024):F1} MB",
        _ => $"{bytes / (1024.0 * 1024 * 1024):F2} GB"
    };
}
