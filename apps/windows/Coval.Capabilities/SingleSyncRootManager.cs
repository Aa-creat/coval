using Coval.Core.Protocol;

namespace Coval.Capabilities;

public static class SingleSyncRootManager
{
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

    public static VfsListResultPayload ListLocalSharedFolder(string normalizedPosixPath)
    {
        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Dictionary<string, string> roots = new(StringComparer.OrdinalIgnoreCase)
        {
            ["Downloads"] = Path.Combine(userProfile, "Downloads"),
            ["Documents"] = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            ["Pictures"] = Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),
            ["Desktop"] = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            ["Coval"] = EnsureRootDirectory()
        };

        if (normalizedPosixPath == "/")
        {
            var topEntries = new List<VfsEntryDto>();
            foreach ((string alias, string physical) in roots)
            {
                if (!Directory.Exists(physical)) continue;
                var info = new DirectoryInfo(physical);
                topEntries.Add(new VfsEntryDto(
                    alias,
                    "/" + alias,
                    true,
                    0,
                    new DateTimeOffset(info.LastWriteTimeUtc).ToUnixTimeMilliseconds()));
            }
            return new VfsListResultPayload("/", true, null, topEntries);
        }

        string[] segments = normalizedPosixPath.TrimStart('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0 || !roots.TryGetValue(segments[0], out string? rootPhysical))
        {
            return new VfsListResultPayload(normalizedPosixPath, false, "目录不存在或无权限访问", []);
        }

        string targetPhysical = rootPhysical;
        for (int i = 1; i < segments.Length; i++)
        {
            targetPhysical = Path.Combine(targetPhysical, segments[i]);
        }

        string fullRoot = Path.GetFullPath(rootPhysical);
        string fullTarget = Path.GetFullPath(targetPhysical);
        if (!fullTarget.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase) || !Directory.Exists(fullTarget))
        {
            return new VfsListResultPayload(normalizedPosixPath, false, "路径无效或不存在", []);
        }

        var entries = new List<VfsEntryDto>();
        try
        {
            var dirInfo = new DirectoryInfo(fullTarget);
            foreach (DirectoryInfo sub in dirInfo.EnumerateDirectories().OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase).Take(64))
            {
                if ((sub.Attributes & FileAttributes.Hidden) != 0) continue;
                entries.Add(new VfsEntryDto(
                    sub.Name,
                    $"{normalizedPosixPath.TrimEnd('/')}/{sub.Name}",
                    true,
                    0,
                    new DateTimeOffset(sub.LastWriteTimeUtc).ToUnixTimeMilliseconds()));
            }
            foreach (FileInfo file in dirInfo.EnumerateFiles().OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase).Take(64))
            {
                if ((file.Attributes & FileAttributes.Hidden) != 0) continue;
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
}
