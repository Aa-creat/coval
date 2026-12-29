using System.Security.Cryptography;
using System.Text;

namespace Coval.Core.Vfs;

/// <summary>
/// Bounded persistent L2 disk LRU cache for versioned CVDT blocks (peerId, posixPath, fileSize, mtimeMs, blockIndex).
/// Stores 1-byte EOF header + raw block bytes in atomic temp-renamed "{pathHash}_{blockHash}.blk" files
/// under %LOCALAPPDATA%\Coval\vfs-cache so InvalidatePath remains accurate across restarts.
/// </summary>
public sealed class VfsDiskBlockCache
{
    public const long DefaultMaxBytes = 512L * 1024 * 1024;
    private readonly string _rootDir;
    private readonly long _maxBytes;
    private readonly object _lock = new();
    private readonly LinkedList<DiskEntry> _lru = new();
    private readonly Dictionary<string, LinkedListNode<DiskEntry>> _byKey = new(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> _keysByPath = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _pathGenerations = new(StringComparer.Ordinal);
    private long _clearVersion;
    private long _nextVersion;
    private long _totalBytes;

    public long TotalBytes
    {
        get { lock (_lock) { return _totalBytes; } }
    }

    public int EntryCount
    {
        get { lock (_lock) { return _byKey.Count; } }
    }

    private long GetVersionLocked(string pathHash) =>
        _pathGenerations.TryGetValue(pathHash, out long g) ? g : _clearVersion;

    public long GetPathVersion(string peerId, string posixPath)
    {
        string pathHash = BuildPathHash(peerId, posixPath);
        lock (_lock) { return GetVersionLocked(pathHash); }
    }

    public VfsDiskBlockCache(string? rootDir = null, long maxBytes = DefaultMaxBytes)
    {
        _rootDir = string.IsNullOrWhiteSpace(rootDir)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Coval", "vfs-cache")
            : rootDir;
        _maxBytes = Math.Max(64L * 1024, maxBytes);
        InitializeExistingEntries();
    }

    public bool TryGet(
        string peerId,
        string posixPath,
        long fileSize,
        long mtimeMs,
        long blockIndex,
        out byte[] data,
        out bool eof)
    {
        data = [];
        eof = false;
        string pathHash = BuildPathHash(peerId, posixPath);
        string key = BuildCompositeKey(pathHash, peerId, posixPath, fileSize, mtimeMs, blockIndex);
        string filePath = Path.Combine(_rootDir, key + ".blk");
        long genSnapshot;
        lock (_lock)
        {
            genSnapshot = GetVersionLocked(pathHash);
            if (_byKey.TryGetValue(key, out var node))
            {
                _lru.Remove(node);
                _lru.AddFirst(node);
            }
            else if (!File.Exists(filePath))
            {
                return false;
            }
        }

        try
        {
            byte[] raw = ReadAllBytesShared(filePath);
            if (raw.Length < 1) return false;
            eof = raw[0] != 0;
            data = raw.Length == 1 ? [] : raw.AsSpan(1).ToArray();
            lock (_lock)
            {
                if (GetVersionLocked(pathHash) != genSnapshot)
                {
                    // Path was invalidated while reading from disk; do not resurrect entry.
                    data = [];
                    eof = false;
                    return false;
                }
                TrackLocked(key, pathHash, raw.Length);
                EvictIfNeededLocked();
            }
            return true;
        }
        catch
        {
            RemoveKey(key);
            return false;
        }
    }

    public void Put(
        string peerId,
        string posixPath,
        long fileSize,
        long mtimeMs,
        long blockIndex,
        ReadOnlySpan<byte> data,
        bool eof,
        long? expectedVersion = null)
    {
        int rawLen = data.Length + 1;
        if (rawLen > _maxBytes) return;
        string pathHash = BuildPathHash(peerId, posixPath);
        string key = BuildCompositeKey(pathHash, peerId, posixPath, fileSize, mtimeMs, blockIndex);
        string finalPath = Path.Combine(_rootDir, key + ".blk");
        string tempPath = Path.Combine(_rootDir, $"{key}.{Guid.NewGuid():N}.tmp");
        long genSnapshot;
        lock (_lock) { long cur = GetVersionLocked(pathHash); genSnapshot = expectedVersion ?? cur; if (cur != genSnapshot) return; }
        try
        {
            Directory.CreateDirectory(_rootDir);
            byte[] buf = new byte[rawLen];
            buf[0] = eof ? (byte)1 : (byte)0;
            data.CopyTo(buf.AsSpan(1));
            File.WriteAllBytes(tempPath, buf);
            lock (_lock)
            {
                if (GetVersionLocked(pathHash) != genSnapshot)
                {
                    TryDeleteQuietly(tempPath);
                    return;
                }
                File.Move(tempPath, finalPath, overwrite: true);
                TrackLocked(key, pathHash, rawLen);
                EvictIfNeededLocked();
            }
        }
        catch
        {
            TryDeleteQuietly(tempPath);
        }
    }

    public void InvalidatePath(string peerId, string posixPath)
    {
        string pathHash = BuildPathHash(peerId, posixPath);
        List<string>? keys = null;
        lock (_lock)
        {
            _pathGenerations[pathHash] = ++_nextVersion;
            if (_keysByPath.Remove(pathHash, out var set))
            {
                keys = [.. set];
                foreach (string k in keys) RemoveNodeLocked(k);
            }
        }
        if (keys is null) return;
        foreach (string k in keys)
        {
            TryDeleteQuietly(Path.Combine(_rootDir, k + ".blk"));
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            _lru.Clear();
            _byKey.Clear();
            _keysByPath.Clear();
            _clearVersion = ++_nextVersion;
            _pathGenerations.Clear();
            _totalBytes = 0;
        }
        try
        {
            if (!Directory.Exists(_rootDir)) return;
            foreach (string f in Directory.EnumerateFiles(_rootDir, "*.blk")) TryDeleteQuietly(f);
            foreach (string f in Directory.EnumerateFiles(_rootDir, "*.tmp")) TryDeleteQuietly(f);
        }
        catch { }
    }

    private void InitializeExistingEntries()
    {
        try
        {
            if (!Directory.Exists(_rootDir)) return;
            foreach (string tmp in Directory.EnumerateFiles(_rootDir, "*.tmp")) TryDeleteQuietly(tmp);
            var files = new DirectoryInfo(_rootDir).GetFiles("*.blk").OrderByDescending(f => f.LastWriteTimeUtc);
            lock (_lock)
            {
                foreach (FileInfo fi in files)
                {
                    string key = Path.GetFileNameWithoutExtension(fi.Name);
                    if (string.IsNullOrWhiteSpace(key)) continue;
                    string pathHash = ExtractPathHashFromKey(key);
                    var node = _lru.AddLast(new DiskEntry(key, pathHash, fi.Length));
                    _byKey[key] = node;
                    _totalBytes += fi.Length;
                    if (!string.IsNullOrEmpty(pathHash))
                    {
                        if (!_keysByPath.TryGetValue(pathHash, out var set))
                        {
                            set = new HashSet<string>(StringComparer.Ordinal);
                            _keysByPath[pathHash] = set;
                        }
                        set.Add(key);
                    }
                }
                EvictIfNeededLocked();
            }
        }
        catch { }
    }

    private void TrackLocked(string key, string pathHash, long sizeBytes)
    {
        if (_byKey.TryGetValue(key, out var existing))
        {
            _totalBytes -= existing.Value.SizeBytes;
            _lru.Remove(existing);
            _byKey.Remove(key);
        }
        var node = _lru.AddFirst(new DiskEntry(key, pathHash, sizeBytes));
        _byKey[key] = node;
        _totalBytes += sizeBytes;
        if (!string.IsNullOrEmpty(pathHash))
        {
            if (!_keysByPath.TryGetValue(pathHash, out var set))
            {
                set = new HashSet<string>(StringComparer.Ordinal);
                _keysByPath[pathHash] = set;
            }
            set.Add(key);
        }
    }

    private void EvictIfNeededLocked()
    {
        while (_totalBytes > _maxBytes && _lru.Last is { } victim)
        {
            string key = victim.Value.Key;
            RemoveNodeLocked(key);
            TryDeleteQuietly(Path.Combine(_rootDir, key + ".blk"));
        }
    }

    private void RemoveKey(string key)
    {
        lock (_lock) { RemoveNodeLocked(key); }
        TryDeleteQuietly(Path.Combine(_rootDir, key + ".blk"));
    }

    private void RemoveNodeLocked(string key)
    {
        if (!_byKey.Remove(key, out var node)) return;
        _lru.Remove(node);
        _totalBytes = Math.Max(0, _totalBytes - node.Value.SizeBytes);
        if (!string.IsNullOrEmpty(node.Value.PathHash) && _keysByPath.TryGetValue(node.Value.PathHash, out var set))
        {
            set.Remove(key);
            if (set.Count == 0) _keysByPath.Remove(node.Value.PathHash);
        }
    }

    private static byte[] ReadAllBytesShared(string filePath)
    {
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        byte[] buf = new byte[fs.Length];
        int total = 0;
        while (total < buf.Length)
        {
            int n = fs.Read(buf, total, buf.Length - total);
            if (n <= 0) break;
            total += n;
        }
        return total == buf.Length ? buf : buf[..total];
    }

    private static string BuildPathHash(string peerId, string posixPath)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{peerId}\0{posixPath}"));
        return Convert.ToHexStringLower(hash.AsSpan(0, 8));
    }

    private static string BuildCompositeKey(string pathHash, string peerId, string posixPath, long fileSize, long mtimeMs, long blockIndex)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{peerId}\0{posixPath}\0{fileSize}\0{mtimeMs}\0{blockIndex}"));
        return $"{pathHash}_{Convert.ToHexStringLower(hash.AsSpan(0, 12))}";
    }

    private static string ExtractPathHashFromKey(string key)
    {
        int sep = key.IndexOf('_');
        return sep > 0 ? key[..sep] : string.Empty;
    }

    private static void TryDeleteQuietly(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    private sealed record DiskEntry(string Key, string PathHash, long SizeBytes);
}
