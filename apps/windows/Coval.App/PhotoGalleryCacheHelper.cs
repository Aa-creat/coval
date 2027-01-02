using System.Diagnostics;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Vfs;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Graphics.Imaging;
using Windows.Storage.Streams;

namespace Coval.App;

/// <summary>
/// Accelerates Windows Gallery loading with:
/// 1) Short-TTL directory listing cache (avoids re-enumerating thousands of VFS entries on every open),
/// 2) Bounded concurrency (max 4 concurrent thumbnail fetches so CVDT pool is never saturated),
/// 3) Session cancellation when leaving/switching gallery pages,
/// 4) Local SSD JPEG thumbnail disk cache (<=320px) so revisited photos load instantaneously.
/// </summary>
internal static class PhotoGalleryCacheHelper
{
    private const int MaxConcurrentFetches = 4;
    private const int ThumbMaxHeightPx = 320;
    private const int MaxCachedThumbFiles = 500;
    private static readonly TimeSpan ListingCacheTtl = TimeSpan.FromSeconds(30);

    private static readonly object ListCacheLock = new();
    private static readonly Dictionary<string, (DateTime FetchedUtc, List<FileInfo> Items)> ListCache = new(StringComparer.OrdinalIgnoreCase);

    private static readonly SemaphoreSlim ThumbGate = new(MaxConcurrentFetches, MaxConcurrentFetches);
    private static readonly object SessionLock = new();
    private static CancellationTokenSource? _sessionCts;
    private static int _pruneScheduled;

    public static CancellationToken BeginNewSession()
    {
        lock (SessionLock)
        {
            try { _sessionCts?.Cancel(); } catch { }
            try { _sessionCts?.Dispose(); } catch { }
            _sessionCts = new CancellationTokenSource();
            return _sessionCts.Token;
        }
    }

    public static void CancelActiveSession()
    {
        lock (SessionLock)
        {
            try { _sessionCts?.Cancel(); } catch { }
            try { _sessionCts?.Dispose(); } catch { }
            _sessionCts = null;
        }
    }

    public static void InvalidateDrive(string drive)
    {
        lock (ListCacheLock) ListCache.Remove(drive);
    }

    public static List<FileInfo> GetOrScanPhotos(string drive, Func<string, List<FileInfo>> scanner, bool forceRefresh = false)
    {
        if (!forceRefresh)
        {
            lock (ListCacheLock)
            {
                if (ListCache.TryGetValue(drive, out var entry) && DateTime.UtcNow - entry.FetchedUtc < ListingCacheTtl)
                    return entry.Items;
            }
        }
        List<FileInfo> fresh = scanner(drive);
        lock (ListCacheLock) ListCache[drive] = (DateTime.UtcNow, fresh);
        return fresh;
    }

    public static async Task LoadThumbnailAsync(Image img, FileInfo file, CancellationToken ct)
    {
        if (ct.IsCancellationRequested) return;
        string path = file.FullName;
        string cachePath = GetCachePath(path, file.Length, file.LastWriteTimeUtc.Ticks);

        // Fast path 1: Local SSD thumbnail cache hit (zero VFS / network I/O)
        if (TryUseLocalCacheFile(img, cachePath)) return;

        bool acquired = false;
        try
        {
            await ThumbGate.WaitAsync(ct);
            acquired = true;
            if (ct.IsCancellationRequested) return;

            if (TryUseLocalCacheFile(img, cachePath)) return;

            // Fast path 2: 64 KiB EXIF embedded JPEG thumbnail (for camera JPEGs)
            if (path.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".jpeg", StringComparison.OrdinalIgnoreCase))
            {
                byte[]? exifThumb = await Task.Run(() => TryReadEmbeddedExifThumbnail(path), ct);
                if (ct.IsCancellationRequested) return;
                if (exifThumb is { Length: > 0 })
                {
                    await Task.Run(() => TryWriteCacheBytes(cachePath, exifThumb), ct);
                    if (ct.IsCancellationRequested) return;
                    if (TryUseLocalCacheFile(img, cachePath)) return;
                    using var ras = new InMemoryRandomAccessStream();
                    await ras.WriteAsync(exifThumb.AsBuffer());
                    ras.Seek(0);
                    var thumbBmp = new BitmapImage { DecodePixelHeight = ThumbMaxHeightPx };
                    await thumbBmp.SetSourceAsync(ras);
                    img.Source = thumbBmp;
                    return;
                }
            }

            // Fallback: Decode and persist a <=320px JPEG thumbnail to local SSD cache
            bool generated = await Task.Run(() => TryGenerateScaledThumbnailAsync(path, cachePath, ct), ct);
            if (ct.IsCancellationRequested) return;
            if (generated && TryUseLocalCacheFile(img, cachePath)) return;

            // Final fallback: direct WinUI BitmapImage decode
            img.Source = new BitmapImage(new Uri(path)) { DecodePixelHeight = ThumbMaxHeightPx };
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[PhotoGalleryCacheHelper] Thumbnail load failed for '{path}': {ex.Message}");
        }
        finally
        {
            if (acquired) ThumbGate.Release();
        }
    }

    private static bool TryUseLocalCacheFile(Image img, string cachePath)
    {
        try
        {
            var info = new FileInfo(cachePath);
            if (!info.Exists || info.Length <= 0) return false;
            img.Source = new BitmapImage(new Uri(cachePath)) { DecodePixelHeight = ThumbMaxHeightPx };
            return true;
        }
        catch { return false; }
    }

    private static async Task<bool> TryGenerateScaledThumbnailAsync(string sourcePath, string cachePath, CancellationToken ct)
    {
        try
        {
            byte[] srcBytes = await File.ReadAllBytesAsync(sourcePath, ct);
            if (ct.IsCancellationRequested || srcBytes.Length == 0) return false;

            using var srcStream = new InMemoryRandomAccessStream();
            await srcStream.WriteAsync(srcBytes.AsBuffer());
            srcStream.Seek(0);

            BitmapDecoder decoder = await BitmapDecoder.CreateAsync(srcStream);
            uint srcW = decoder.OrientedPixelWidth;
            uint srcH = decoder.OrientedPixelHeight;
            if (srcW == 0 || srcH == 0) return false;

            uint dstH = Math.Min(srcH, (uint)ThumbMaxHeightPx);
            uint dstW = Math.Max(1u, (uint)Math.Round(srcW * (dstH / (double)srcH)));

            var transform = new BitmapTransform
            {
                ScaledWidth = dstW,
                ScaledHeight = dstH,
                InterpolationMode = BitmapInterpolationMode.Fant
            };
            using SoftwareBitmap softBmp = await decoder.GetSoftwareBitmapAsync(
                BitmapPixelFormat.Bgra8, BitmapAlphaMode.Ignore, transform,
                ExifOrientationMode.RespectExifOrientation, ColorManagementMode.DoNotColorManage);

            using var outStream = new InMemoryRandomAccessStream();
            BitmapEncoder encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.JpegEncoderId, outStream);
            encoder.SetSoftwareBitmap(softBmp);
            await encoder.FlushAsync();

            outStream.Seek(0);
            byte[] jpgBytes = new byte[outStream.Size];
            await outStream.ReadAsync(jpgBytes.AsBuffer(), (uint)jpgBytes.Length, InputStreamOptions.None);
            TryWriteCacheBytes(cachePath, jpgBytes);
            return File.Exists(cachePath);
        }
        catch (OperationCanceledException) { return false; }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[PhotoGalleryCacheHelper] Scaled thumbnail encode failed for '{sourcePath}': {ex.Message}");
            return false;
        }
    }

    private static byte[]? TryReadEmbeddedExifThumbnail(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096);
            byte[] head = new byte[CvdtProtocol.LightHeadReadThresholdBytes];
            int total = 0;
            while (total < head.Length)
            {
                int n = fs.Read(head, total, head.Length - total);
                if (n <= 0) break;
                total += n;
            }
            return VfsEmbeddedThumbnailExtractor.TryExtractEmbeddedJpegThumbnail(head.AsSpan(0, total), out byte[] thumb) ? thumb : null;
        }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[PhotoGalleryCacheHelper] EXIF head read failed for '{path}': {ex.Message}");
            return null;
        }
    }

    private static string GetCacheDir()
    {
        string dir = Path.Combine(AppLocalState.GetDataDir(), "thumb-cache");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static string GetCachePath(string path, long length, long mtimeTicks)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{path}|{length}|{mtimeTicks}"));
        string key = Convert.ToHexString(hash.AsSpan(0, 12)).ToLowerInvariant();
        return Path.Combine(GetCacheDir(), $"{key}.jpg");
    }

    private static void TryWriteCacheBytes(string cachePath, byte[] bytes)
    {
        try
        {
            string tmp = $"{cachePath}.{Environment.CurrentManagedThreadId}.tmp";
            File.WriteAllBytes(tmp, bytes);
            File.Move(tmp, cachePath, overwrite: true);
            SchedulePrune();
        }
        catch { }
    }

    private static void SchedulePrune()
    {
        if (Interlocked.CompareExchange(ref _pruneScheduled, 1, 0) != 0) return;
        _ = Task.Run(() =>
        {
            try
            {
                var dir = new DirectoryInfo(GetCacheDir());
                List<FileInfo> files = dir.EnumerateFiles("*.jpg").ToList();
                if (files.Count <= MaxCachedThumbFiles + 50) return;
                foreach (FileInfo stale in files.OrderBy(f => f.LastWriteTimeUtc).Take(files.Count - MaxCachedThumbFiles))
                {
                    try { stale.Delete(); } catch { }
                }
            }
            catch { }
            finally { Interlocked.Exchange(ref _pruneScheduled, 0); }
        });
    }
}
