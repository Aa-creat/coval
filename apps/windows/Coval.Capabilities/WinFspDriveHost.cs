using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Text;
using Coval.Core.Vfs;

[assembly: InternalsVisibleTo("Coval.Core.Tests")]

namespace Coval.Capabilities;

/// <summary>
/// Single-device independent drive-letter host backed by WinFsp (M:-Z: tail auto-allocation).
/// Runs unprivileged inside Coval.App.exe (Local DOS Device Namespace, zero WinFsp.Launcher).
/// </summary>
public sealed class WinFspDriveHost : IDisposable
{
    private static readonly ConcurrentDictionary<char, byte> MountedLetters = new();
    private readonly IRemoteFsClient _fsClient;
    private readonly VfsChangeTracker _changeTracker;
    private readonly bool _enableShellNotify;
    private readonly ConcurrentDictionary<string, WinFspDeviceVolume> _volumes = new(StringComparer.Ordinal);
    private readonly object _mountGate = new();
    public bool IsAvailable { get; }

    public static bool IsCovalMountedDrive(char letter) =>
        MountedLetters.ContainsKey(char.ToUpperInvariant(letter));

    internal static void SetMountedDriveForTesting(char letter, bool mounted)
    {
        char upper = char.ToUpperInvariant(letter);
        if (mounted) MountedLetters[upper] = 1;
        else MountedLetters.TryRemove(upper, out _);
    }

    public WinFspDriveHost(IRemoteFsClient fsClient, int changeCoalesceWindowMs = VfsChangeTracker.DefaultCoalesceWindowMs, bool enableShellNotify = true)
    {
        ArgumentNullException.ThrowIfNull(fsClient);
        _fsClient = fsClient;
        _enableShellNotify = enableShellNotify;
        _changeTracker = new VfsChangeTracker(changeCoalesceWindowMs);
        _changeTracker.BatchInvalidated += OnChangeBatchInvalidated;
        WinFspNative.EnsureResolverRegistered();
        IsAvailable = WinFspNative.IsWinFspInstalled();
    }

    public string? GetMountPoint(string peerId) =>
        _volumes.TryGetValue(peerId, out var vol) ? vol.DriveLetter : null;

    public long GetPathEpoch(string peerId, string posixPath) =>
        _changeTracker.GetPathEpoch(peerId, posixPath);

    /// <summary>
    /// Invalidates local CVDT block cache and WinFsp directory/path cache for a changed remote file or directory,
    /// and coalesces Explorer SHChangeNotify directory refreshes via <see cref="VfsChangeTracker"/>.
    /// </summary>
    public void NotifyRemoteChange(string peerId, string changedPosixPath)
    {
        if (string.IsNullOrWhiteSpace(peerId) || string.IsNullOrWhiteSpace(changedPosixPath)) return;
        string norm = VfsChangeTracker.NormalizePosix(changedPosixPath);
        _fsClient.InvalidatePathCache(peerId, norm);
        if (_volumes.TryGetValue(peerId, out var vol))
        {
            vol.NotifyRemoteChange(norm);
        }
        _changeTracker.NotifyPathChanged(peerId, norm);
    }

    /// <summary>
    /// Invalidates local CVDT block cache and WinFsp directory subtree cache for a changed remote directory
    /// (for example from a <c>vfs_mutate_result.changedParent</c> response).
    /// </summary>
    public void NotifyRemoteDirectoryChanged(string peerId, string changedDirPosixPath)
    {
        if (string.IsNullOrWhiteSpace(peerId) || string.IsNullOrWhiteSpace(changedDirPosixPath)) return;
        string normDir = VfsChangeTracker.NormalizePosix(changedDirPosixPath);
        _fsClient.InvalidatePathCache(peerId, normDir);
        if (_volumes.TryGetValue(peerId, out var vol))
        {
            vol.NotifyRemoteDirectoryChanged(normDir);
        }
        _changeTracker.NotifyDirectoryChanged(peerId, normDir);
    }

    /// <summary>
    /// Deduplicated invalidation after a remote <c>vfs_mutate</c> succeeds: invalidates <paramref name="changedParent"/>
    /// once when provided, and skips redundant parent-directory invalidation for <paramref name="path"/> or
    /// <paramref name="targetPath"/> when their parent already matches <paramref name="changedParent"/> (still evicting
    /// exact-path CVDT block cache entries).
    /// </summary>
    public void NotifyRemoteMutationResult(string peerId, string path, string? targetPath, string? changedParent)
    {
        if (string.IsNullOrWhiteSpace(peerId)) return;
        string? normChangedParent = string.IsNullOrWhiteSpace(changedParent)
            ? null
            : VfsChangeTracker.NormalizePosix(changedParent);
        if (normChangedParent is not null)
        {
            NotifyRemoteDirectoryChanged(peerId, normChangedParent);
        }
        NotifyMutatedPathIfNeeded(peerId, path, normChangedParent);
        if (!string.IsNullOrWhiteSpace(targetPath))
        {
            NotifyMutatedPathIfNeeded(peerId, targetPath, normChangedParent);
        }
    }

    private void NotifyMutatedPathIfNeeded(string peerId, string posixPath, string? alreadyInvalidatedParent)
    {
        if (string.IsNullOrWhiteSpace(posixPath)) return;
        string norm = VfsChangeTracker.NormalizePosix(posixPath);
        if (alreadyInvalidatedParent is not null &&
            string.Equals(VfsChangeTracker.GetParentPosix(norm), alreadyInvalidatedParent, StringComparison.Ordinal))
        {
            _fsClient.InvalidatePathCache(peerId, norm);
            return;
        }
        NotifyRemoteChange(peerId, norm);
    }

    internal void RegisterVolumeForTesting(string peerId, WinFspDeviceVolume volume) =>
        _volumes[peerId] = volume;

    internal void FlushChangeTrackerForTesting() => _changeTracker.FlushNow();

    private void OnChangeBatchInvalidated(string peerId, IReadOnlyList<string> changedDirs)
    {
        // Directory cache invalidation already ran synchronously in NotifyRemoteChange /
        // NotifyRemoteDirectoryChanged; this coalesced callback only emits Shell refresh notifications
        // so freshly fetched cache entries and path-mapper entries are preserved before ResolvePosixToDrivePath.
        if (!_enableShellNotify || !OperatingSystem.IsWindows()) return;
        if (!_volumes.TryGetValue(peerId, out var vol)) return;
        foreach (string dir in changedDirs)
        {
            try
            {
                string drivePath = vol.ResolvePosixToDrivePath(dir);
                CldApiNative.SHChangeNotifyPath(
                    CldApiNative.SHCNE_UPDATEDIR,
                    CldApiNative.SHCNF_PATHW | CldApiNative.SHCNF_FLUSHNOWAIT,
                    drivePath,
                    null);
            }
            catch { }
        }
    }

    public string? MountDevice(string peerId, string deviceDisplayName, string devicePlatform = "android", string? preferredDriveLetter = null)
    {
        lock (_mountGate)
        {
            try
            {
                Log($"MountDevice peer={peerId[..Math.Min(8, peerId.Length)]} name={deviceDisplayName} platform={devicePlatform} available={IsAvailable}");
                if (!IsAvailable) return null;
                if (_volumes.TryGetValue(peerId, out var existing))
                {
                    if (!string.IsNullOrWhiteSpace(devicePlatform) && !string.Equals(devicePlatform, "android", StringComparison.OrdinalIgnoreCase))
                    {
                        ApplyExplorerDriveIcon(existing.DriveLetter[0], devicePlatform);
                        CldApiNative.SHChangeNotify(CldApiNative.SHCNE_ASSOCCHANGED, CldApiNative.SHCNF_IDLIST, IntPtr.Zero, IntPtr.Zero);
                    }
                    return existing.DriveLetter;
                }

                string? driveLetter = PickAvailableDriveLetter(preferredDriveLetter);
                Log($"Picked driveLetter={driveLetter ?? "null"}");
                if (driveLetter is null) return null;

                ApplyExplorerDriveIcon(driveLetter[0], devicePlatform);
                var vol = new WinFspDeviceVolume(peerId, deviceDisplayName, driveLetter, _fsClient);
                if (!vol.Start())
                {
                    vol.Dispose();
                    ClearExplorerDriveIcon(driveLetter[0]);
                    return null;
                }
                _volumes[peerId] = vol;
                MountedLetters[char.ToUpperInvariant(driveLetter[0])] = 1;
                CldApiNative.SHChangeNotify(CldApiNative.SHCNE_ASSOCCHANGED, CldApiNative.SHCNF_IDLIST, IntPtr.Zero, IntPtr.Zero);
                Log($"MountDevice SUCCESS drive={driveLetter}");
                return driveLetter;
            }
            catch (Exception ex)
            {
                Log($"MountDevice EXCEPTION: {ex}");
                return null;
            }
        }
    }

    private static readonly bool DiagLogEnabled = string.Equals(Environment.GetEnvironmentVariable("COVAL_DIAG_LOG"), "1", StringComparison.Ordinal);

    internal static void Log(string msg)
    {
        if (!DiagLogEnabled) return;
        try
        {
            string logPath = Path.Combine(Path.GetTempPath(), "coval-winfsp.log");
            if (File.Exists(logPath) && new FileInfo(logPath).Length > 5 * 1024 * 1024)
            {
                string backup = logPath + ".1";
                File.Move(logPath, backup, overwrite: true);
            }
            File.AppendAllText(logPath, $"{DateTime.Now:HH:mm:ss.fff} {msg}\n");
        }
        catch { }
    }

    public void UnmountDevice(string peerId)
    {
        lock (_mountGate)
        {
            if (_volumes.TryRemove(peerId, out var vol))
            {
                char letter = vol.DriveLetter[0];
                MountedLetters.TryRemove(char.ToUpperInvariant(letter), out _);
                Log($"UnmountDevice peer={peerId[..Math.Min(8, peerId.Length)]} drive={vol.DriveLetter}");
                vol.Dispose();
                ClearExplorerDriveIcon(letter);
            }
        }
    }

    private static void ApplyExplorerDriveIcon(char driveLetter, string platform)
    {
        try
        {
            string iconFile = platform.ToLowerInvariant() switch
            {
                "tablet" => "drive_tablet.ico",
                "laptop" => "drive_laptop.ico",
                "windows" => "drive_pc.ico",
                _ => "drive_phone.ico"
            };
            string iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", iconFile);
            if (!File.Exists(iconPath)) return;
            string subKey = $@"Software\Classes\Applications\Explorer.exe\Drives\{char.ToUpperInvariant(driveLetter)}\DefaultIcon";
            if (CldApiNative.RegCreateKeyEx(CldApiNative.HKEY_CURRENT_USER, subKey, 0, null, 0, CldApiNative.KEY_WRITE, IntPtr.Zero, out IntPtr hKey, out _) != 0)
                return;
            try
            {
                byte[] bytes = Encoding.Unicode.GetBytes($"{iconPath},0\0");
                _ = CldApiNative.RegSetValueEx(hKey, null, 0, CldApiNative.REG_SZ, bytes, (uint)bytes.Length);
            }
            finally { _ = CldApiNative.RegCloseKey(hKey); }
        }
        catch { }
    }

    private static void ClearExplorerDriveIcon(char driveLetter)
    {
        try
        {
            string subKey = $@"Software\Classes\Applications\Explorer.exe\Drives\{char.ToUpperInvariant(driveLetter)}";
            _ = CldApiNative.RegDeleteTree(CldApiNative.HKEY_CURRENT_USER, subKey);
        }
        catch { }
    }

    private string? PickAvailableDriveLetter(string? preferred)
    {
        uint mask = WinFspNative.GetLogicalDrives();
        var used = new HashSet<char>();
        for (int i = 0; i < 26; i++)
        {
            if ((mask & (1u << i)) != 0) used.Add((char)('A' + i));
        }
        foreach (var v in _volumes.Values) used.Add(char.ToUpperInvariant(v.DriveLetter[0]));

        if (!string.IsNullOrWhiteSpace(preferred) && char.IsAsciiLetter(preferred[0]))
        {
            char p = char.ToUpperInvariant(preferred[0]);
            if (!used.Contains(p)) return $"{p}:";
        }
        for (char c = 'Z'; c >= 'M'; c--)
        {
            if (!used.Contains(c)) return $"{c}:";
        }
        return null;
    }

    public static void CleanupLegacyCloudSyncEntry()
    {
        const string legacyClsid = "{7C0A5E2B-8D41-4A9E-9F22-C0A150000005}";
        try
        {
            string rootPath = SingleSyncRootLayout.GetRootPath();
            if (Directory.Exists(rootPath)) _ = CldApiNative.CfUnregisterSyncRoot(rootPath);
            _ = CldApiNative.RegDeleteTree(CldApiNative.HKEY_CURRENT_USER, $@"Software\Classes\CLSID\{legacyClsid}");
            _ = CldApiNative.RegDeleteTree(CldApiNative.HKEY_CURRENT_USER, $@"Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\{legacyClsid}");
            if (CldApiNative.RegOpenKeyEx(CldApiNative.HKEY_CURRENT_USER, @"Software\Microsoft\Windows\CurrentVersion\Explorer\HideDesktopIcons\NewStartPanel", 0, CldApiNative.KEY_WRITE, out IntPtr hKey) == 0)
            {
                try { _ = CldApiNative.RegDeleteValue(hKey, legacyClsid); }
                finally { _ = CldApiNative.RegCloseKey(hKey); }
            }
            CldApiNative.SHChangeNotify(CldApiNative.SHCNE_ASSOCCHANGED, CldApiNative.SHCNF_IDLIST, IntPtr.Zero, IntPtr.Zero);
        }
        catch { }
    }

    public void Dispose()
    {
        _changeTracker.BatchInvalidated -= OnChangeBatchInvalidated;
        _changeTracker.Dispose();
        foreach (string key in _volumes.Keys.ToList()) UnmountDevice(key);
    }
}
