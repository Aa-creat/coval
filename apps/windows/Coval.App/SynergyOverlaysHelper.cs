using System.Diagnostics;
using System.Runtime.InteropServices.WindowsRuntime;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Streams;

namespace Coval.App;

internal static class SynergyOverlaysHelper
{
    /// <summary>
    /// Enables native Windows drag-and-drop from Coval gallery photos or recent files
    /// directly onto Desktop, Explorer, browsers, or chat apps.
    /// </summary>
    public static void AttachFileDragOut(UIElement element, string filePath)
    {
        element.CanDrag = true;
        element.DragStarting += async (_, args) =>
        {
            DataPackageOperation requested = DataPackageOperation.Copy;
            args.Data.RequestedOperation = requested;
            var deferral = args.GetDeferral();
            try
            {
                if (File.Exists(filePath))
                {
                    StorageFile sf = await StorageFile.GetFileFromPathAsync(filePath);
                    args.Data.SetStorageItems([sf]);
                }
            }
            catch
            {
            }
            finally
            {
                deferral.Complete();
            }
        };
    }

    public static async Task ShowClipboardOverlayAsync(XamlRoot xamlRoot, IReadOnlyList<DeviceClipboardState> items)
    {
        var weighted = new List<(UIElement Element, int Weight)>();
        foreach (DeviceClipboardState item in items.Take(30))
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
                content.Children.Add(new TextBlock
                {
                    Text = item.Preview,
                    FontSize = 13,
                    TextWrapping = TextWrapping.Wrap,
                    MaxLines = 6,
                    TextTrimming = TextTrimming.CharacterEllipsis
                });
            }
            content.Children.Add(new TextBlock { Text = $"{item.DeviceName} · {item.TimeText}", FontSize = 11, Opacity = 0.66 });

            var btn = new Button
            {
                Content = content,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                Padding = new Thickness(12, 10, 12, 10),
                CornerRadius = new CornerRadius(12)
            };
            DeviceClipboardState captured = item;
            btn.Click += (_, _) => CopyItemToClipboard(captured);
            int w = item.ImageBytes is { Length: > 0 } ? 180 : (64 + Math.Min(120, item.Preview.Length));
            weighted.Add((btn, w));
        }

        UIElement body = weighted.Count == 0
            ? new TextBlock { Text = "暂无剪贴板记录。", Opacity = 0.68 }
            : ClipboardBlobHelper.BuildMasonryGrid(weighted, columns: 3);

        var dialog = new ContentDialog
        {
            Title = $"剪贴板（{items.Count} 条）",
            Content = new ScrollViewer { Content = body, MaxHeight = 560, MinWidth = 760 },
            CloseButtonText = "关闭",
            XamlRoot = xamlRoot
        };
        await dialog.ShowAsync();
    }

    /// <summary>
    /// Floating secondary notification overlay: strictly 1 column, full untruncated content,
    /// styled after native Windows 11 notification cards.
    /// </summary>
    public static async Task ShowNotificationsOverlayAsync(
        XamlRoot xamlRoot,
        Phase2SynergyHub hub,
        IReadOnlyList<RemoteNotificationItem> items)
    {
        var list = new StackPanel { Spacing = 10, MinWidth = 460, MaxWidth = 540 };
        if (items.Count == 0)
        {
            list.Children.Add(new TextBlock { Text = "暂无来自其他设备的通知。", Opacity = 0.68 });
        }
        else
        {
            foreach (RemoteNotificationItem n in items.Take(20))
            {
                var card = new StackPanel { Spacing = 6 };
                var top = new Grid { ColumnSpacing = 8 };
                top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var meta = new StackPanel { Spacing = 1 };
                meta.Children.Add(new TextBlock { Text = $"{n.AppName} · {n.PeerName}", FontSize = 12, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, Opacity = 0.8 });
                string time = DateTimeOffset.FromUnixTimeMilliseconds(n.PostTimeMs).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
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
                    card.Children.Add(new TextBlock { Text = n.Text, FontSize = 13, Opacity = 0.9, TextWrapping = TextWrapping.Wrap });

                if (n.CanReply)
                {
                    var replyGrid = new Grid { ColumnSpacing = 6, Margin = new Thickness(0, 4, 0, 0) };
                    replyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    replyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    var box = new TextBox { PlaceholderText = "输入回复内容..." };
                    Button sendBtn = AppLocalState.CreatePrimaryButton("回复");
                    sendBtn.Padding = new Thickness(10, 5, 10, 5);
                    sendBtn.Click += (_, _) =>
                    {
                        string txt = box.Text.Trim();
                        if (txt.Length > 0) { box.Text = ""; _ = hub.SendNotificationActionAsync(cap.PeerId, cap.Key, "reply", txt); }
                    };
                    Grid.SetColumn(box, 0); Grid.SetColumn(sendBtn, 1);
                    replyGrid.Children.Add(box); replyGrid.Children.Add(sendBtn);
                    card.Children.Add(replyGrid);
                }

                list.Children.Add(new Border
                {
                    Padding = new Thickness(14, 12, 14, 12),
                    CornerRadius = new CornerRadius(12),
                    Background = new SolidColorBrush(Windows.UI.Color.FromArgb(24, 128, 128, 128)),
                    BorderBrush = new SolidColorBrush(Windows.UI.Color.FromArgb(40, 128, 128, 128)),
                    BorderThickness = new Thickness(1),
                    Child = card
                });
            }
        }

        var dialog = new ContentDialog
        {
            Title = $"通知（{items.Count} 条）",
            Content = new ScrollViewer { Content = list, MaxHeight = 560 },
            CloseButtonText = "关闭",
            XamlRoot = xamlRoot
        };
        await dialog.ShowAsync();
    }

    public static async Task ShowRecentFilesOverlayAsync(XamlRoot xamlRoot, string peerName, List<FileInfo> files)
    {
        var list = new StackPanel { Spacing = 8, MinWidth = 480, MaxWidth = 580 };
        list.Children.Add(new TextBlock { Text = "点击直接打开，按住可拖动文件到桌面或其他应用", FontSize = 12, Opacity = 0.68 });
        if (files.Count == 0)
        {
            list.Children.Add(new TextBlock { Text = "暂无最近文件。", Opacity = 0.68 });
        }
        else
        {
            foreach (FileInfo f in files)
            {
                var row = new StackPanel { Spacing = 2 };
                row.Children.Add(new TextBlock { Text = f.Name, FontSize = 13, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, MaxLines = 2 });
                row.Children.Add(new TextBlock { Text = $"{f.LastWriteTime:yyyy-MM-dd HH:mm} · {FormatSize(f.Length)}", FontSize = 11, Opacity = 0.65 });
                var card = new Border
                {
                    Child = row,
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    Padding = new Thickness(12, 9, 12, 9),
                    CornerRadius = new CornerRadius(10),
                    Background = new SolidColorBrush(Windows.UI.Color.FromArgb(24, 128, 128, 128)),
                    BorderBrush = new SolidColorBrush(Windows.UI.Color.FromArgb(36, 128, 128, 128)),
                    BorderThickness = new Thickness(1)
                };
                string path = f.FullName;
                card.Tapped += (_, _) => { try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); } catch { } };
                AttachFileDragOut(card, path);
                list.Children.Add(card);
            }
        }

        var dialog = new ContentDialog
        {
            Title = $"最近文件 · {peerName}",
            Content = new ScrollViewer { Content = list, MaxHeight = 540 },
            CloseButtonText = "关闭",
            XamlRoot = xamlRoot
        };
        await dialog.ShowAsync();
    }

    public static async Task LoadImageAsync(Image target, byte[] bytes)
    {
        try
        {
            using var ras = new InMemoryRandomAccessStream();
            await ras.WriteAsync(bytes.AsBuffer());
            ras.Seek(0);
            var bmp = new BitmapImage();
            await bmp.SetSourceAsync(ras);
            target.Source = bmp;
        }
        catch { }
    }

    public static void CopyItemToClipboard(DeviceClipboardState item)
    {
        try
        {
            var pkg = new DataPackage();
            if (item.ImageBytes is { Length: > 0 } imgBytes)
            {
                var ras = new InMemoryRandomAccessStream();
                ras.WriteAsync(imgBytes.AsBuffer()).AsTask().GetAwaiter().GetResult();
                ras.Seek(0);
                pkg.SetBitmap(RandomAccessStreamReference.CreateFromStream(ras));
            }
            else if (!string.IsNullOrEmpty(item.FullText))
            {
                pkg.SetText(item.FullText);
            }
            Clipboard.SetContent(pkg);
        }
        catch { }
    }

    private static string FormatSize(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{bytes / 1024.0:F1} KB",
        < 1024L * 1024 * 1024 => $"{bytes / (1024.0 * 1024):F1} MB",
        _ => $"{bytes / (1024.0 * 1024 * 1024):F2} GB"
    };
}
