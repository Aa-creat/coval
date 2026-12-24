using Coval.Core.Protocol;

namespace Coval.Capabilities;

public static class SingleSyncRootManager
{
    public const int MaxReadChunkBytes = 192 * 1024;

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
    public static VfsListResultPayload ListLocalRoot(string normalizedPosixPath)
    {
        if (normalizedPosixPath == "/")
        {
            var drives = new List<VfsEntryDto>();
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                if (!drive.IsReady) continue;
                string letter = drive.Name.TrimEnd('\\', ':').ToUpperInvariant();
                if (string.IsNullOrEmpty(letter)) continue;
                drives.Add(new VfsEntryDto($"{letter}:", "/" + letter, true, drive.TotalSize, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()));
            }
            return new VfsListResultPayload("/", true, null, drives);
        }

        string? physical = ResolveWindowsPhysicalPath(normalizedPosixPath);
        if (physical is null || !Directory.Exists(physical))
        {
            return new VfsListResultPayload(normalizedPosixPath, false, "目录不存在或无权限访问", []);
        }

        var entries = new List<VfsEntryDto>();
        try
        {
            var dirInfo = new DirectoryInfo(physical);
            foreach (DirectoryInfo sub in dirInfo.EnumerateDirectories().OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase).Take(256))
            {
                if ((sub.Attributes & FileAttributes.System) != 0) continue;
                entries.Add(new VfsEntryDto(
                    sub.Name,
                    $"{normalizedPosixPath.TrimEnd('/')}/{sub.Name}",
                    true,
                    0,
                    new DateTimeOffset(sub.LastWriteTimeUtc).ToUnixTimeMilliseconds()));
            }
            foreach (FileInfo file in dirInfo.EnumerateFiles().OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase).Take(512))
            {
                if ((file.Attributes & FileAttributes.System) != 0) continue;
                entries.Add(new VfsEntryDto(
                    file.Name,
                    $"{normalizedPosixPath.TrimEnd('/')}/{file.Name}",
                    false,
                    file.Length,
                    new DateTimeOffset(file.LastWriteTimeUtc).ToUnixTimeMilliseconds()));
            }
        }
        catch (Exception ex)
        {
            return new VfsListResultPayload(normalizedPosixPath, false, ex.Message, []);
        }
        return new VfsListResultPayload(normalizedPosixPath, true, null, entries);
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
                    return new VfsMutateResultPayload(true, null);
                case "delete":
                    if (Directory.Exists(physical)) Directory.Delete(physical, recursive: true);
                    else if (File.Exists(physical)) File.Delete(physical);
                    return new VfsMutateResultPayload(true, null);
                case "rename":
                    string? dst = ResolveWindowsPhysicalPath(ClipboardGuard.NormalizeSafePosixPath(req.TargetPath));
                    if (dst is null) return new VfsMutateResultPayload(false, "目标路径无效");
                    if (Directory.Exists(physical)) Directory.Move(physical, dst);
                    else if (File.Exists(physical)) File.Move(physical, dst, overwrite: true);
                    return new VfsMutateResultPayload(true, null);
                case "write_chunk":
                    string? parent = Path.GetDirectoryName(physical);
                    if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                    byte[] bytes = string.IsNullOrEmpty(req.DataB64) ? [] : Convert.FromBase64String(req.DataB64);
                    using (var fs = new FileStream(physical, req.Offset == 0 ? FileMode.Create : FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read))
                    {
                        fs.Seek(req.Offset, SeekOrigin.Begin);
                        fs.Write(bytes, 0, bytes.Length);
                    }
                    return new VfsMutateResultPayload(true, null);
                default:
                    return new VfsMutateResultPayload(false, "不支持的操作");
            }
        }
        catch (Exception ex)
        {
            return new VfsMutateResultPayload(false, ex.Message);
        }
    }

    public static string? ResolveWindowsPhysicalPath(string normalizedPosixPath)
    {
        string[] segments = normalizedPosixPath.TrimStart('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0) return null;
        string driveSeg = segments[0].TrimEnd(':');
        if (driveSeg.Length != 1 || !char.IsAsciiLetter(driveSeg[0])) return null;
        string root = $"{char.ToUpperInvariant(driveSeg[0])}:\\";
        if (segments.Length == 1) return root;
        string combined = Path.Combine([root, .. segments[1..]]);
        string full = Path.GetFullPath(combined);
        return full.StartsWith(root, StringComparison.OrdinalIgnoreCase) ? full : null;
    }
}
