using System.Runtime.InteropServices;
using Coval.Core.Protocol;

namespace Coval.Capabilities;

public static partial class SingleSyncRootManager
{
    public const int MaxReadChunkBytes = 1024 * 1024;
    public const int DefaultListPageSize = 1024;
    public const int MaxListPageSize = 4096;

    public static string EnsureRootDirectory()
    {
        string root = SingleSyncRootLayout.GetRootPath();
        Directory.CreateDirectory(root);
        return root;
    }

    public static string EnsureDeviceVirtualFolder(string rawDeviceDisplayName)
    {
        EnsureRootDirectory();
        string path = SingleSyncRootLayout.GetDeviceVirtualFolderPath(rawDeviceDisplayName);
        Directory.CreateDirectory(path);
        return path;
    }

    /// <summary>
    /// Exposes the full Windows machine root (all ready drives like /C, /D, ...) so remote
    /// Android/Windows devices can mount the PC root natively in their file manager.
    /// </summary>
    public static VfsListResultPayload ListLocalRoot(string normalizedPosixPath, int cursor = 0, int limit = DefaultListPageSize)
    {
        int safeCursor = Math.Max(0, cursor);
        int safeLimit = Math.Clamp(limit <= 0 ? DefaultListPageSize : limit, 1, MaxListPageSize);

        if (normalizedPosixPath == "/")
        {
            var drives = new List<VfsEntryDto>();
            uint mask = WinFspNative.GetLogicalDrives();
            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            for (int i = 0; i < 26; i++)
            {
                if ((mask & (1u << i)) == 0) continue;
                char letter = (char)('A' + i);
                if (WinFspDriveHost.IsCovalMountedDrive(letter)) continue;
                if (IsNetworkDriveRoot($"{letter}:\\")) continue;
                if (!Directory.Exists($"{letter}:\\")) continue;
                drives.Add(new VfsEntryDto($"{letter}:", "/" + letter, true, 0, nowMs));
            }
            var page = drives.Skip(safeCursor).Take(safeLimit).ToList();
            bool hasMoreDrives = safeCursor + page.Count < drives.Count;
            return new VfsListResultPayload("/", true, null, page, safeCursor + page.Count, hasMoreDrives);
        }

        string? physical = ResolveWindowsPhysicalPath(normalizedPosixPath);
        if (physical is null || !Directory.Exists(physical))
        {
            return new VfsListResultPayload(normalizedPosixPath, false, "目录不存在或无权限访问", []);
        }

        var allEntries = new List<VfsEntryDto>();
        try
        {
            var dirInfo = new DirectoryInfo(physical);
            string canonicalPrefix = ToWindowsPosixPath(dirInfo.FullName).TrimEnd('/');
            foreach (DirectoryInfo sub in dirInfo.EnumerateDirectories().OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase))
            {
                if ((sub.Attributes & FileAttributes.System) != 0) continue;
                allEntries.Add(new VfsEntryDto(
                    sub.Name,
                    $"{canonicalPrefix}/{sub.Name}",
                    true,
                    0,
                    new DateTimeOffset(sub.LastWriteTimeUtc).ToUnixTimeMilliseconds()));
            }
            foreach (FileInfo file in dirInfo.EnumerateFiles().OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase))
            {
                if ((file.Attributes & FileAttributes.System) != 0) continue;
                allEntries.Add(new VfsEntryDto(
                    file.Name,
                    $"{canonicalPrefix}/{file.Name}",
                    false,
                    file.Length,
                    new DateTimeOffset(file.LastWriteTimeUtc).ToUnixTimeMilliseconds()));
            }
        }
        catch (Exception ex)
        {
            return new VfsListResultPayload(normalizedPosixPath, false, ex.Message, []);
        }

        var pageEntries = allEntries.Skip(safeCursor).Take(safeLimit).ToList();
        int nextCursor = safeCursor + pageEntries.Count;
        bool hasMore = nextCursor < allEntries.Count;
        return new VfsListResultPayload(normalizedPosixPath, true, null, pageEntries, nextCursor, hasMore);
    }

    public static VfsStatResultPayload StatLocalPath(string normalizedPosixPath)
    {
        if (normalizedPosixPath == "/")
        {
            (long totalBytes, long freeBytes) = QueryLocalFixedDrivesSpace();
            return new VfsStatResultPayload("/", true, true, true, 0, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), null, totalBytes, freeBytes);
        }
        string? physical = ResolveWindowsPhysicalPath(normalizedPosixPath);
        if (physical is null)
        {
            return new VfsStatResultPayload(normalizedPosixPath, false, false, false, 0, 0, "无效路径");
        }
        try
        {
            if (Directory.Exists(physical))
            {
                var di = new DirectoryInfo(physical);
                return new VfsStatResultPayload(normalizedPosixPath, true, true, true, 0, new DateTimeOffset(di.LastWriteTimeUtc).ToUnixTimeMilliseconds());
            }
            if (File.Exists(physical))
            {
                var fi = new FileInfo(physical);
                return new VfsStatResultPayload(normalizedPosixPath, true, true, false, fi.Length, new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeMilliseconds());
            }
            return new VfsStatResultPayload(normalizedPosixPath, true, false, false, 0, 0);
        }
        catch (Exception ex)
        {
            return new VfsStatResultPayload(normalizedPosixPath, false, false, false, 0, 0, ex.Message);
        }
    }

    public static VfsReadResultPayload ReadLocalFileChunk(string normalizedPosixPath, long offset, int length)
    {
        string? physical = ResolveWindowsPhysicalPath(normalizedPosixPath);
        if (physical is null || !File.Exists(physical))
        {
            return new VfsReadResultPayload(normalizedPosixPath, offset, false, true, 0, null, "文件不存在");
        }
        try
        {
            int clampedLen = Math.Clamp(length, 1, MaxReadChunkBytes);
            using var fs = new FileStream(physical, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            long total = fs.Length;
            if (offset < 0 || offset >= total)
            {
                return new VfsReadResultPayload(normalizedPosixPath, offset, true, true, total, string.Empty, null);
            }
            fs.Seek(offset, SeekOrigin.Begin);
            byte[] buf = new byte[Math.Min(clampedLen, (int)Math.Min(int.MaxValue, total - offset))];
            int read = fs.Read(buf, 0, buf.Length);
            bool eof = offset + read >= total;
            return new VfsReadResultPayload(
                normalizedPosixPath,
                offset,
                true,
                eof,
                total,
                Convert.ToBase64String(buf, 0, read),
                null);
        }
        catch (Exception ex)
        {
            return new VfsReadResultPayload(normalizedPosixPath, offset, false, true, 0, null, ex.Message);
        }
    }

    public static VfsMutateResultPayload MutateLocalPath(VfsMutateRequestPayload req)
    {
        string safePath = ClipboardGuard.NormalizeSafePosixPath(req.Path);
        string? physical = ResolveWindowsPhysicalPath(safePath);
        if (physical is null) return new VfsMutateResultPayload(false, "无效路径");
        try
        {
            switch (req.Op)
            {
                case "mkdir":
                    Directory.CreateDirectory(physical);
                    return new VfsMutateResultPayload(true, null, Coval.Core.Vfs.VfsChangeTracker.GetParentPosix(safePath));
                case "delete":
                    if (IsProtectedRootPath(safePath)) return new VfsMutateResultPayload(false, "禁止删除根目录或盘符根路径");
                    if (!WindowsRecycleBinHelper.TryMoveToRecycleBin(physical, out string? trashError))
                    {
                        return new VfsMutateResultPayload(false, trashError ?? "移入回收站失败");
                    }
                    return new VfsMutateResultPayload(true, null, Coval.Core.Vfs.VfsChangeTracker.GetParentPosix(safePath));
                case "rename":
                    string dstSafe = ClipboardGuard.NormalizeSafePosixPath(req.TargetPath);
                    if (IsProtectedRootPath(safePath) || IsProtectedRootPath(dstSafe)) return new VfsMutateResultPayload(false, "禁止重命名根目录或盘符根路径");
                    string? dst = ResolveWindowsPhysicalPath(dstSafe);
                    if (dst is null) return new VfsMutateResultPayload(false, "目标路径无效");
                    if (Directory.Exists(physical)) Directory.Move(physical, dst);
                    else if (File.Exists(physical)) File.Move(physical, dst, overwrite: true);
                    return new VfsMutateResultPayload(true, null, Coval.Core.Vfs.VfsChangeTracker.GetParentPosix(dstSafe));
                case "write_chunk":
                    if (req.Offset < 0) return new VfsMutateResultPayload(false, "无效写入偏移");
                    // Pre-check Base64 length before allocating decoded buffer (4 MiB -> 5,592,408 chars + whitespace margin)
                    if (!string.IsNullOrEmpty(req.DataB64) && req.DataB64.Length > 5_800_000) return new VfsMutateResultPayload(false, "单次写入块超出上限");
                    byte[] bytes = string.IsNullOrEmpty(req.DataB64) ? [] : Convert.FromBase64String(req.DataB64);
                    if (bytes.Length > 4 * 1024 * 1024) return new VfsMutateResultPayload(false, "单次写入块超出上限");
                    string? parent = Path.GetDirectoryName(physical);
                    if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                    using (var fs = new FileStream(physical, req.Offset == 0 && req.Truncate ? FileMode.Create : FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read))
                    {
                        fs.Seek(req.Offset, SeekOrigin.Begin);
                        fs.Write(bytes, 0, bytes.Length);
                    }
                    return new VfsMutateResultPayload(true, null, Coval.Core.Vfs.VfsChangeTracker.GetParentPosix(safePath));
                default:
                    return new VfsMutateResultPayload(false, "不支持的操作");
            }
        }
        catch (Exception ex)
        {
            return new VfsMutateResultPayload(false, ex.Message);
        }
    }

    private static bool IsProtectedRootPath(string normalizedPosixPath)
    {
        if (string.IsNullOrWhiteSpace(normalizedPosixPath) || normalizedPosixPath == "/") return true;
        if (TryResolveWellKnownAlias(normalizedPosixPath) is not null) return true;
        string[] segs = normalizedPosixPath.TrimStart('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        return segs.Length <= 1 && segs.Length > 0 && segs[0].TrimEnd(':').Length == 1;
    }

    public static string? ResolveWindowsPhysicalPath(string normalizedPosixPath)
    {
        if (TryResolveWellKnownAlias(normalizedPosixPath) is { } aliasPath) return IsBlockedPhysicalPath(aliasPath) ? null : aliasPath;
        string[] segments = normalizedPosixPath.TrimStart('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0) return null;
        string driveSeg = segments[0].TrimEnd(':');
        if (driveSeg.Length != 1 || !char.IsAsciiLetter(driveSeg[0])) return null;
        char letter = char.ToUpperInvariant(driveSeg[0]);
        if (WinFspDriveHost.IsCovalMountedDrive(letter)) return null;
        string root = $"{letter}:\\";
        if (IsNetworkDriveRoot(root)) return null;
        if (segments.Length == 1) return root;
        string combined = Path.Combine([root, .. segments[1..]]);
        string full = Path.GetFullPath(combined);
        return full.StartsWith(root, StringComparison.OrdinalIgnoreCase) ? full : null;
    }

    private static bool IsBlockedPhysicalPath(string path)
    {
        if (path.StartsWith(@"\\", StringComparison.Ordinal)) return true;
        if (path.Length < 2 || !char.IsAsciiLetter(path[0]) || path[1] != ':') return false;
        char letter = char.ToUpperInvariant(path[0]);
        return WinFspDriveHost.IsCovalMountedDrive(letter) || IsNetworkDriveRoot($"{letter}:\\");
    }

    private static bool IsNetworkDriveRoot(string root)
    {
        try { return new DriveInfo(root).DriveType == DriveType.Network; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            System.Diagnostics.Trace.TraceWarning($"[VFS] DriveInfo check failed for '{root}', blocking defensively: {ex.Message}");
            return true;
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.TraceWarning($"[VFS] DriveInfo check failed for '{root}': {ex.Message}");
            return false;
        }
    }

    private static readonly Guid FolderIdPictures = new("33E28130-4E1E-4676-835A-98395C3BC3BB");
    private static readonly Guid FolderIdScreenshots = new("B7BEDE81-DF94-4682-A7D8-57A52620B86F");
    private static readonly Guid FolderIdCameraRoll = new("AB5FB87B-7CE2-4F83-915D-550846C9537B");
    private static readonly Guid FolderIdDownloads = new("374DE290-123F-4565-9164-39C4925E467B");
    private static readonly Guid FolderIdDocuments = new("FDD39AD0-238F-46AF-ADB4-6C85480369C7");
    private static readonly Guid FolderIdDesktop = new("B4BFCC3A-DB2C-424C-B029-7FE99A87C641");

    [LibraryImport("shell32.dll")]
    private static partial int SHGetKnownFolderPath(ref Guid rfid, uint dwFlags, nint hToken, out nint ppszPath);

    private static string ResolveKnownFolder(Guid folderId, string fallback)
    {
        try
        {
            Guid id = folderId;
            if (SHGetKnownFolderPath(ref id, 0, nint.Zero, out nint ptr) == 0 && ptr != nint.Zero)
            {
                try
                {
                    string? path = Marshal.PtrToStringUni(ptr);
                    if (!string.IsNullOrWhiteSpace(path) && Directory.Exists(path)) return path;
                }
                finally { Marshal.FreeCoTaskMem(ptr); }
            }
        }
        catch { }
        return fallback;
    }

    private static string? TryResolveWellKnownAlias(string normalizedPosixPath)
    {
        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string pictures = ResolveKnownFolder(FolderIdPictures, Environment.GetFolderPath(Environment.SpecialFolder.MyPictures));
        string documents = ResolveKnownFolder(FolderIdDocuments, Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
        string desktop = ResolveKnownFolder(FolderIdDesktop, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        string downloads = ResolveKnownFolder(FolderIdDownloads, Path.Combine(userProfile, "Downloads"));

        return normalizedPosixPath.TrimEnd('/').ToLowerInvariant() switch
        {
            "/pictures" => pictures,
            "/pictures/screenshots" or "/dcim/screenshots" => ResolveKnownFolder(FolderIdScreenshots, Path.Combine(pictures, "Screenshots")),
            "/dcim/camera" => ResolveKnownFolder(FolderIdCameraRoll, Path.Combine(pictures, "Camera Roll")),
            "/download" or "/downloads" => downloads,
            "/documents" => documents,
            "/desktop" => desktop,
            _ => null
        };
    }

    private static string ToWindowsPosixPath(string physicalPath)
    {
        string full = Path.GetFullPath(physicalPath);
        if (full.Length >= 2 && char.IsAsciiLetter(full[0]) && full[1] == ':')
        {
            string rest = full[2..].Replace('\\', '/').TrimEnd('/');
            return string.IsNullOrEmpty(rest) ? $"/{char.ToUpperInvariant(full[0])}" : $"/{char.ToUpperInvariant(full[0])}{rest}";
        }
        return "/" + full.Replace('\\', '/').Trim('/');
    }

    private static (long TotalBytes, long FreeBytes) QueryLocalFixedDrivesSpace()
    {
        long total = 0, free = 0;
        uint mask = WinFspNative.GetLogicalDrives();
        for (int i = 0; i < 26; i++)
        {
            if ((mask & (1u << i)) == 0) continue;
            string root = $"{(char)('A' + i)}:\\";
            if (WinFspNative.GetDriveTypeW(root) != WinFspNative.DRIVE_FIXED) continue;
            if (WinFspNative.GetDiskFreeSpaceExW(root, out ulong avail, out ulong totalB, out _))
            {
                total += (long)Math.Min(totalB, (ulong)long.MaxValue - (ulong)total);
                free += (long)Math.Min(avail, (ulong)long.MaxValue - (ulong)free);
            }
        }
        return (total, free);
    }
}
