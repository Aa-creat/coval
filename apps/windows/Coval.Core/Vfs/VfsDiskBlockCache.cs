using System.Security.Cryptography;
using System.Text;

namespace Coval.Core.Vfs;

/// <summary>
/// Bounded persistent L2 disk LRU cache for versioned CVDT blocks (peerId, posixPath, fileSize, mtimeMs, blockIndex).
/// Stores 1-byte EOF header + raw block bytes in atomic temp-renamed .blk files under %LOCALAPPDATA%\Coval\vfs-cache.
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
    private long _totalBytes;

    public long TotalBytes
    {
        get { lock (_lock) { return _totalBytes; } }
    }

    public int EntryCount
    {
        get { lock (_lock) { return _byKey.Count; } }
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
        string key = BuildHashKey(peerId, posixPath, fileSize, mtimeMs, blockIndex);
        string filePath = Path.Combine(_rootDir, key + ".blk");
        lock (_lock)
        {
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
            byte[] raw = File.ReadAllBytes(filePath);
            if (raw.Length < 1) return false;
            eof = raw[0] != 0;
            data = raw.Length == 1 ? [] : raw.AsSpan(1).ToArray();
            lock (_lock)
            {
                TrackLocked(key, MakePathTag(peerId, posixPath), raw.Length);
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
        bool eof)
    {
        int rawLen = data.Length + 1;
        if (rawLen > _maxBytes) return;
        string key = BuildHashKey(peerId, posixPath, fileSize, mtimeMs, blockIndex);
        string finalPath = Path.Combine(_rootDir, key + ".blk");
        string tempPath = Path.Combine(_rootDir, $"{key}.{Environment.CurrentManagedThreadId}.tmp");
        try
        {
            Directory.CreateDirectory(_rootDir);
            byte[] buf = new byte[rawLen];
            buf[0] = eof ? (byte)1 : (byte)0;
            data.CopyTo(buf.AsSpan(1));
            File.WriteAllBytes(tempPath, buf);
            File.Move(tempPath, finalPath, overwrite: true);
            lock (_lock)
            {
                TrackLocked(key, MakePathTag(peerId, posixPath), rawLen);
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
        string pathTag = MakePathTag(peerId, posixPath);
        List<string>? keys = null;
        lock (_lock)
        {
            if (_keysByPath.Remove(pathTag, out var set))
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
            var files = new DirectoryInfo(_rootDir).GetFiles("*.blk").OrderByDescending(f => f.LastWriteTimeUtc);
            lock (_lock)
            {
                foreach (FileInfo fi in files)
                {
                    string key = Path.GetFileNameWithoutExtension(fi.Name);
                    if (string.IsNullOrWhiteSpace(key)) continue;
                    var node = _lru.AddLast(new DiskEntry(key, string.Empty, fi.Length));
                    _byKey[key] = node;
                    _totalBytes += fi.Length;
                }
                EvictIfNeededLocked();
            }
        }
        catch { }
    }

    private void TrackLocked(string key, string pathTag, long sizeBytes)
    {
        if (_byKey.TryGetValue(key, out var existing))
        {
            _totalBytes -= existing.Value.SizeBytes;
            _lru.Remove(existing);
            _byKey.Remove(key);
        }
        var node = _lru.AddFirst(new DiskEntry(key, pathTag, sizeBytes));
        _byKey[key] = node;
        _totalBytes += sizeBytes;
        if (!string.IsNullOrEmpty(pathTag))
        {
            if (!_keysByPath.TryGetValue(pathTag, out var set))
            {
                set = new HashSet<string>(StringComparer.Ordinal);
                _keysByPath[pathTag] = set;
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
        if (!string.IsNullOrEmpty(node.Value.PathTag) && _keysByPath.TryGetValue(node.Value.PathTag, out var set))
        {
            set.Remove(key);
            if (set.Count == 0) _keysByPath.Remove(node.Value.PathTag);
        }
    }

    private static string MakePathTag(string peerId, string posixPath) => $"{peerId}:{posixPath}";

    private static string BuildHashKey(string peerId, string posixPath, long fileSize, long mtimeMs, long blockIndex)
    {
        string raw = $"{peerId}\0{posixPath}\0{fileSize}\0{mtimeMs}\0{blockIndex}";
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexStringLower(hash.AsSpan(0, 16));
    }

    private static void TryDeleteQuietly(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    private sealed record DiskEntry(string Key, string PathTag, long SizeBytes);
}
