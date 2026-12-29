using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Security.Cryptography;
using Coval.Core.Protocol;
using Coval.Core.Transport;
using Coval.Core.Vfs;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics.Imaging;
using Windows.Storage.Streams;

namespace Coval.App;

internal sealed record RemoteNotificationItem(
    string PeerId,
    string PeerName,
    string Key,
    string AppName,
    string Title,
    string Text,
    long PostTimeMs,
    bool CanReply,
    int PriorityRank = 1,
    bool IsPinned = false,
    bool IsSilent = false);

/// <summary>
/// Offloads large clipboard images (> 256 KiB, up to 20 MiB) to local cache files
/// served over the binary CVDT channel instead of Base64 JSON control frames.
/// </summary>
internal static partial class ClipboardBlobHelper
{
    public const int InlineImageThresholdBytes = 256 * 1024;
    public const int MaxOffloadImageBytes = 20 * 1024 * 1024;

    public static string WriteLocalBlobPosixPath(byte[] bytes, string hash, string mime)
    {
        string dir = Path.Combine(AppLocalState.GetDataDir(), "clip-cache");
        Directory.CreateDirectory(dir);
        PruneOldCache(dir);
        string ext = mime.Contains("jpeg", StringComparison.OrdinalIgnoreCase) || mime.Contains("jpg", StringComparison.OrdinalIgnoreCase)
            ? ".jpg" : mime.Contains("webp", StringComparison.OrdinalIgnoreCase) ? ".webp" : ".png";
        string full = Path.Combine(dir, $"{hash[..Math.Min(16, hash.Length)]}{ext}");
        if (!File.Exists(full)) File.WriteAllBytes(full, bytes);
        string abs = Path.GetFullPath(full);
        return abs.Length >= 2 && char.IsAsciiLetter(abs[0]) && abs[1] == ':'
            ? $"/{char.ToUpperInvariant(abs[0])}{abs[2..].Replace('\\', '/')}"
            : "/" + abs.Replace('\\', '/').Trim('/');
    }

    public static async Task<byte[]?> ReadRemoteBlobAsync(Phase2SynergyHub hub, string peerId, string posixPath, long expectedSize)
    {
        int limit = (int)Math.Clamp(expectedSize > 0 ? expectedSize : MaxOffloadImageBytes, 1, MaxOffloadImageBytes);
        using var ms = new MemoryStream(Math.Min(limit, 512 * 1024));
        long offset = 0;
        bool useVfsFallback = false;
        while (offset < limit)
        {
            int want = (int)Math.Min(512 * 1024, limit - offset);
            if (!useVfsFallback)
            {
                CvdtReadResult res = await hub.ReadAsync(peerId, posixPath, offset, want, expectedSize, 0, priority: 20).ConfigureAwait(false);
                if (res.Ok && res.Data.Length > 0)
                {
                    ms.Write(res.Data, 0, res.Data.Length);
                    offset += res.Data.Length;
                    if (res.Eof) break;
                    continue;
                }
                useVfsFallback = true;
            }
            VfsReadResultPayload? vfs = await hub.RequestRemoteVfsReadAsync(peerId, posixPath, offset, want, skipCvdt: true).ConfigureAwait(false);
            if (vfs is null || !vfs.Ok || string.IsNullOrEmpty(vfs.DataB64)) break;
            byte[] chunk = Convert.FromBase64String(vfs.DataB64);
            if (chunk.Length == 0) break;
            ms.Write(chunk, 0, chunk.Length);
            offset += chunk.Length;
            if (vfs.Eof) break;
        }
        return ms.Length > 0 ? ms.ToArray() : null;
    }

    public static string FormatSafeUnixMs(long unixMs)
    {
        if (unixMs <= 0 || unixMs > 253402300799999L) return DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss");
        try { return DateTimeOffset.FromUnixTimeMilliseconds(unixMs).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"); }
        catch { return DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss"); }
    }

    private static bool _notificationsCollapsed;

    public static Border BuildNotificationSection(Phase2SynergyHub hub, IReadOnlyList<RemoteNotificationItem> items)
    {
        var panel = new StackPanel { Spacing = 10 };
        var header = new Grid { ColumnSpacing = 8 };
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var titleRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        titleRow.Children.Add(new FontIcon { Glyph = "\uEA8F", FontSize = 18 });
        titleRow.Children.Add(new TextBlock { Text = "通知", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        titleRow.Children.Add(new TextBlock { Text = $"共 {items.Count} 条", FontSize = 12, Opacity = 0.68, VerticalAlignment = VerticalAlignment.Bottom });
        Grid.SetColumn(titleRow, 0);
        header.Children.Add(titleRow);

        var toggleBtn = new Button { Content = _notificationsCollapsed ? "展开" : "收起", CornerRadius = new CornerRadius(8) };
        Grid.SetColumn(toggleBtn, 1);
        header.Children.Add(toggleBtn);
        panel.Children.Add(header);

        var weightedCards = new List<(UIElement Element, int Weight)>();
        foreach (RemoteNotificationItem n in items.Take(12))
        {
            var card = new StackPanel { Spacing = 6 };
            var topRow = new Grid { ColumnSpacing = 6 };
            topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var sourceText = new TextBlock
            {
                Text = $"{n.AppName} · {n.PeerName}",
                FontSize = 11,
                Opacity = 0.72,
                TextWrapping = TextWrapping.Wrap,
                MaxLines = 2,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(sourceText, 0);
            topRow.Children.Add(sourceText);

            var dismissBtn = new Button
            {
                Content = "清除",
                FontSize = 11,
                Padding = new Thickness(8, 3, 8, 3),
                CornerRadius = new CornerRadius(6)
            };
            dismissBtn.Click += (_, _) => _ = hub.SendNotificationActionAsync(n.PeerId, n.Key, "dismiss");
            Grid.SetColumn(dismissBtn, 1);
            topRow.Children.Add(dismissBtn);
            card.Children.Add(topRow);

            string time = FormatSafeUnixMs(n.PostTimeMs);
            card.Children.Add(new TextBlock { Text = time, FontSize = 10, Opacity = 0.56 });

            if (!string.IsNullOrWhiteSpace(n.Title))
                card.Children.Add(new TextBlock { Text = n.Title, FontSize = 14, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, MaxLines = 2, TextTrimming = TextTrimming.CharacterEllipsis });
            if (!string.IsNullOrWhiteSpace(n.Text))
                card.Children.Add(new TextBlock { Text = n.Text, FontSize = 13, Opacity = 0.85, TextWrapping = TextWrapping.Wrap, MaxLines = 4, TextTrimming = TextTrimming.CharacterEllipsis });

            if (n.CanReply)
            {
                var replyGrid = new Grid { ColumnSpacing = 6, Margin = new Thickness(0, 4, 0, 0) };
                replyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                replyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var box = new TextBox { PlaceholderText = "回复...", HorizontalAlignment = HorizontalAlignment.Stretch };
                Button sendBtn = AppLocalState.CreatePrimaryButton("回复");
                sendBtn.Padding = new Thickness(10, 5, 10, 5);
                sendBtn.Click += (_, _) => { string txt = box.Text.Trim(); if (txt.Length > 0) { box.Text = ""; _ = hub.SendNotificationActionAsync(n.PeerId, n.Key, "reply", txt); } };
                Grid.SetColumn(box, 0);
                Grid.SetColumn(sendBtn, 1);
                replyGrid.Children.Add(box);
                replyGrid.Children.Add(sendBtn);
                card.Children.Add(replyGrid);
            }

            int estWeight = 64 + (string.IsNullOrWhiteSpace(n.Title) ? 0 : 28) + Math.Min(90, (n.Text?.Length ?? 0) / 2) + (n.CanReply ? 48 : 0);
            weightedCards.Add((new Border
            {
                CornerRadius = new CornerRadius(12), Padding = new Thickness(12, 10, 12, 10),
                BorderThickness = new Thickness(1),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(Windows.UI.Color.FromArgb(16, 128, 128, 128)),
                BorderBrush = new Microsoft.UI.Xaml.Media.SolidColorBrush(Windows.UI.Color.FromArgb(28, 128, 128, 128)),
                Child = card
            }, estWeight));
        }
        Grid cardsContainer = BuildMasonryGrid(weightedCards, columns: Math.Min(3, Math.Max(1, weightedCards.Count)));
        cardsContainer.Visibility = _notificationsCollapsed ? Visibility.Collapsed : Visibility.Visible;
        toggleBtn.Click += (_, _) =>
        {
            _notificationsCollapsed = !_notificationsCollapsed;
            cardsContainer.Visibility = _notificationsCollapsed ? Visibility.Collapsed : Visibility.Visible;
            toggleBtn.Content = _notificationsCollapsed ? "展开" : "收起";
        };
        panel.Children.Add(cardsContainer);
        return AppLocalState.WrapFluentCard(panel);
    }

    internal static Grid BuildMasonryGrid(IReadOnlyList<(UIElement Element, int Weight)> items, int columns, double spacing = 10)
    {
        int colCount = Math.Max(1, columns);
        var grid = new Grid { ColumnSpacing = spacing };
        var cols = new StackPanel[colCount];
        int[] heights = new int[colCount];
        for (int c = 0; c < colCount; c++)
        {
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            cols[c] = new StackPanel { Spacing = spacing };
            Grid.SetColumn(cols[c], c);
            grid.Children.Add(cols[c]);
        }
        foreach ((UIElement element, int weight) in items)
        {
            int minIdx = 0;
            for (int c = 1; c < colCount; c++)
            {
                if (heights[c] < heights[minIdx]) minIdx = c;
            }
            cols[minIdx].Children.Add(element);
            heights[minIdx] += Math.Max(40, weight);
        }
        return grid;
    }

    internal static async Task<(byte[]?, string)> ReadClipboardBitmapAsync(DataPackageView view)
    {
        try
        {
            using IRandomAccessStreamWithContentType stream = await (await view.GetBitmapAsync()).OpenReadAsync();
            if (stream.Size == 0 || stream.Size > 64UL * 1024 * 1024) return (null, "");
            string mime = string.IsNullOrWhiteSpace(stream.ContentType) ? "image/png" : stream.ContentType;
            stream.Seek(0);
            using var rawMs = new MemoryStream((int)Math.Min(stream.Size, MaxOffloadImageBytes));
            using (Stream netStream = stream.AsStreamForRead())
            {
                await netStream.CopyToAsync(rawMs).ConfigureAwait(false);
            }
            byte[] raw = rawMs.ToArray();
            if (raw.Length == 0) return (null, "");
            bool isBmp = mime.Contains("bmp", StringComparison.OrdinalIgnoreCase)
                || (raw.Length >= 2 && raw[0] == 0x42 && raw[1] == 0x4D);
            if (isBmp)
            {
                using var bmpRas = new InMemoryRandomAccessStream();
                await bmpRas.WriteAsync(raw.AsBuffer());
                bmpRas.Seek(0);
                BitmapDecoder decoder = await BitmapDecoder.CreateAsync(bmpRas);
                using SoftwareBitmap softBmp = await decoder.GetSoftwareBitmapAsync();
                using var pngStream = new InMemoryRandomAccessStream();
                BitmapEncoder encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, pngStream);
                encoder.SetSoftwareBitmap(softBmp);
                await encoder.FlushAsync();
                if (pngStream.Size == 0 || pngStream.Size > MaxOffloadImageBytes) return (null, "");
                pngStream.Seek(0);
                using var pngMs = new MemoryStream((int)pngStream.Size);
                using (Stream pngNet = pngStream.AsStreamForRead())
                {
                    await pngNet.CopyToAsync(pngMs).ConfigureAwait(false);
                }
                return (pngMs.ToArray(), "image/png");
            }
            if (raw.Length > MaxOffloadImageBytes) return (null, "");
            return (raw, mime);
        }
        catch { return (null, ""); }
    }

    internal static string ComputeImageContentHash(byte[] bytes)
    {
        if (bytes.Length >= 8 && bytes[0] == 0x89 && bytes[1] == 0x50 && bytes[2] == 0x4E && bytes[3] == 0x47
            && bytes[4] == 0x0D && bytes[5] == 0x0A && bytes[6] == 0x1A && bytes[7] == 0x0A)
        {
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            int pos = 8;
            bool hashedChunk = false;
            while (pos + 12 <= bytes.Length)
            {
                int len = (bytes[pos] << 24) | (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3];
                if (len < 0 || pos + 12L + len > bytes.Length) { hashedChunk = false; break; }
                if ((bytes[pos + 4] & 0x20) == 0) { hasher.AppendData(bytes, pos + 4, 4 + len); hashedChunk = true; }
                pos += 12 + len;
            }
            if (hashedChunk) return Convert.ToHexStringLower(hasher.GetHashAndReset());
        }
        return Convert.ToHexStringLower(SHA256.HashData(bytes));
    }

    private const uint CfDib = 8;
    private const uint GmemMoveable = 0x0002;
    private static readonly uint CfPng = RegisterClipboardFormat("PNG");
    private static nint _clipOwnerHwnd;

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial nint CreateWindowExW(uint exStyle, string className, string windowName, uint style, int x, int y, int w, int h, nint parent, nint menu, nint instance, nint param);
    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(nint hWndNewOwner);
    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();
    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EmptyClipboard();
    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial nint SetClipboardData(uint uFormat, nint hMem);
    [LibraryImport("user32.dll", EntryPoint = "RegisterClipboardFormatW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial uint RegisterClipboardFormat(string lpszFormat);
    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint GlobalAlloc(uint uFlags, nuint dwBytes);
    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint GlobalLock(nint hMem);
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(nint hMem);
    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint GlobalFree(nint hMem);

    private static bool TrySetClipboardBytes(uint format, byte[] data)
    {
        if (format == 0 || data.Length == 0) return false;
        nint hMem = GlobalAlloc(GmemMoveable, (nuint)data.Length);
        if (hMem == 0) return false;
        nint ptr = GlobalLock(hMem);
        if (ptr == 0) { GlobalFree(hMem); return false; }
        Marshal.Copy(data, 0, ptr, data.Length);
        GlobalUnlock(hMem);
        if (SetClipboardData(format, hMem) == 0) { GlobalFree(hMem); return false; }
        return true;
    }

    internal static async Task SetWindowsClipboardImageAsync(byte[] imgBytes)
    {
        try
        {
            using var srcRas = new InMemoryRandomAccessStream();
            await srcRas.WriteAsync(imgBytes.AsBuffer());
            srcRas.Seek(0);
            BitmapDecoder decoder = await BitmapDecoder.CreateAsync(srcRas);
            using SoftwareBitmap softBmp = await decoder.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied);
            int w = softBmp.PixelWidth, h = softBmp.PixelHeight, stride = w * 4;
            byte[] pixels = new byte[stride * h];
            softBmp.CopyToBuffer(pixels.AsBuffer());
            byte[] dib = new byte[40 + pixels.Length];
            BitConverter.GetBytes(40).CopyTo(dib, 0);
            BitConverter.GetBytes(w).CopyTo(dib, 4);
            BitConverter.GetBytes(h).CopyTo(dib, 8);
            BitConverter.GetBytes((short)1).CopyTo(dib, 12);
            BitConverter.GetBytes((short)32).CopyTo(dib, 14);
            BitConverter.GetBytes(pixels.Length).CopyTo(dib, 20);
            for (int y = 0; y < h; y++)
                System.Buffer.BlockCopy(pixels, (h - 1 - y) * stride, dib, 40 + y * stride, stride);

            using var pngRas = new InMemoryRandomAccessStream();
            BitmapEncoder encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, pngRas);
            encoder.SetSoftwareBitmap(softBmp);
            await encoder.FlushAsync();
            pngRas.Seek(0);
            using var pngMs = new MemoryStream((int)pngRas.Size);
            using (Stream net = pngRas.AsStreamForRead()) await net.CopyToAsync(pngMs);
            byte[] pngBytes = pngMs.ToArray();

            if (_clipOwnerHwnd == 0)
                _clipOwnerHwnd = CreateWindowExW(0, "STATIC", "CovalClipOwner", 0, 0, 0, 0, 0, (nint)(-3), 0, 0, 0);
            if (_clipOwnerHwnd == 0) return;

            bool opened = false;
            for (int i = 0; i < 6 && !(opened = OpenClipboard(_clipOwnerHwnd)); i++)
                await Task.Delay(20);
            if (!opened) return;
            try
            {
                EmptyClipboard();
                TrySetClipboardBytes(CfPng, pngBytes);
                TrySetClipboardBytes(CfDib, dib);
            }
            finally { CloseClipboard(); }
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"[ClipboardBlob] SetWin32Image failed: {ex.Message}"); }
    }

    internal static async Task SyncHistoryToPeerAsync(LanTlsSessionTransport transport, IReadOnlyList<DeviceClipboardState> snapshot, Func<LanTlsSessionTransport, ClipboardPushPayload, Task> sendAsync)
    {
        foreach (DeviceClipboardState item in snapshot)
        {
            if (!transport.IsConnected) break;
            try
            {
                ClipboardPushPayload payload = item.ImageBytes is { Length: > 0 } img
                    ? (img.Length > InlineImageThresholdBytes
                        ? new ClipboardPushPayload("", item.DeviceKey, item.DeviceName, false, null, "image/png", HistorySync: true, WriteLocalBlobPosixPath(img, item.DeviceKey, "image/png"), img.Length)
                        : new ClipboardPushPayload("", item.DeviceKey, item.DeviceName, false, Convert.ToBase64String(img), "image/png", HistorySync: true))
                    : new ClipboardPushPayload(item.FullText, item.DeviceKey, item.DeviceName, false, HistorySync: true);
                await sendAsync(transport, payload).ConfigureAwait(false);
            }
            catch { }
        }
    }

    private static void PruneOldCache(string dir)
    {
        try
        {
            DateTime cutoff = DateTime.UtcNow.AddHours(-24);
            foreach (FileInfo fi in new DirectoryInfo(dir).EnumerateFiles())
            {
                if (fi.LastWriteTimeUtc < cutoff) try { fi.Delete(); } catch { }
            }
        }
        catch { }
    }
}
