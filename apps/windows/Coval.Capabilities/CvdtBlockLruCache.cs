namespace Coval.Capabilities;

public readonly record struct CvdtBlockCacheKey(
    string PeerId,
    string PosixPath,
    long FileSize,
    long MtimeMs,
    long BlockIndex);

/// <summary>
/// Thread-safe bounded RAM LRU cache for versioned CVDT file blocks.
/// </summary>
public sealed class CvdtBlockLruCache
{
    private sealed record Entry(CvdtBlockCacheKey Key, byte[] Data, bool Eof);

    private readonly int _maxBlocks;
    private readonly object _lock = new();
    private readonly LinkedList<Entry> _lruList = new();
    private readonly Dictionary<CvdtBlockCacheKey, LinkedListNode<Entry>> _lruMap = new();

    public CvdtBlockLruCache(int maxBlocks)
    {
        if (maxBlocks <= 0)
            throw new ArgumentOutOfRangeException(nameof(maxBlocks), "Max cache blocks must be positive.");
        _maxBlocks = maxBlocks;
    }

    public int Count
    {
        get { lock (_lock) { return _lruMap.Count; } }
    }

    public bool TryGet(CvdtBlockCacheKey key, out byte[]? data, out bool eof)
    {
        lock (_lock)
        {
            if (_lruMap.TryGetValue(key, out var node))
            {
                _lruList.Remove(node);
                _lruList.AddFirst(node);
                data = node.Value.Data;
                eof = node.Value.Eof;
                return true;
            }
        }
        data = null;
        eof = false;
        return false;
    }

    public void Put(CvdtBlockCacheKey key, byte[] data, bool eof)
    {
        ArgumentNullException.ThrowIfNull(data);
        lock (_lock)
        {
            if (_lruMap.TryGetValue(key, out var existing))
            {
                _lruList.Remove(existing);
                _lruMap.Remove(key);
            }
            var node = _lruList.AddFirst(new Entry(key, data, eof));
            _lruMap[key] = node;
            while (_lruList.Count > _maxBlocks)
            {
                var last = _lruList.Last!;
                _lruList.RemoveLast();
                _lruMap.Remove(last.Value.Key);
            }
        }
    }

    public int InvalidatePath(string peerId, string posixPath)
    {
        if (string.IsNullOrEmpty(peerId) || string.IsNullOrEmpty(posixPath)) return 0;
        lock (_lock)
        {
            List<CvdtBlockCacheKey>? toRemove = null;
            foreach (CvdtBlockCacheKey k in _lruMap.Keys)
            {
                if (string.Equals(k.PeerId, peerId, StringComparison.Ordinal) &&
                    string.Equals(k.PosixPath, posixPath, StringComparison.Ordinal))
                {
                    toRemove ??= [];
                    toRemove.Add(k);
                }
            }
            if (toRemove is null) return 0;
            foreach (CvdtBlockCacheKey k in toRemove)
            {
                if (_lruMap.Remove(k, out var node)) _lruList.Remove(node);
            }
            return toRemove.Count;
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            _lruList.Clear();
            _lruMap.Clear();
        }
    }
}
