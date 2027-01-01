namespace Coval.Core.Vfs;

/// <summary>
/// Thread-safe, bounded directory listing cache for WinFsp with monotonic TTL expiration,
/// expired-first + oldest-entry eviction, and case-insensitive Windows subtree invalidation (#115 §4.3).
/// </summary>
public sealed class WinFspDirCache<T>
{
    public const int DefaultMaxEntries = 512;
    public const long DefaultTtlMs = 30_000;

    private readonly object _lock = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly int _maxEntries;
    private readonly long _ttlMs;
    private readonly Func<long> _monoClockMs;

    public WinFspDirCache(
        int maxEntries = DefaultMaxEntries,
        long ttlMs = DefaultTtlMs,
        Func<long>? monoClockMs = null)
    {
        if (maxEntries <= 0) throw new ArgumentOutOfRangeException(nameof(maxEntries), "maxEntries must be positive.");
        if (ttlMs <= 0) throw new ArgumentOutOfRangeException(nameof(ttlMs), "ttlMs must be positive.");
        _maxEntries = maxEntries;
        _ttlMs = ttlMs;
        _monoClockMs = monoClockMs ?? (() => Environment.TickCount64);
    }

    public int Count
    {
        get { lock (_lock) return _entries.Count; }
    }

    public bool TryGet(string normalizedWinPath, out T value)
    {
        lock (_lock)
        {
            long now = _monoClockMs();
            if (_entries.TryGetValue(normalizedWinPath, out Entry entry))
            {
                if (now - entry.FetchedAtMonoMs < _ttlMs)
                {
                    value = entry.Value;
                    return true;
                }
                _entries.Remove(normalizedWinPath);
            }
        }
        value = default!;
        return false;
    }

    public void Set(string normalizedWinPath, T value)
    {
        lock (_lock)
        {
            long now = _monoClockMs();
            _entries[normalizedWinPath] = new Entry(value, now);
            if (_entries.Count > _maxEntries)
            {
                EvictLocked(now);
            }
        }
    }

    public bool Invalidate(string normalizedWinPath)
    {
        lock (_lock) return _entries.Remove(normalizedWinPath);
    }

    public int InvalidateTree(string normalizedWinDir)
    {
        lock (_lock)
        {
            if (normalizedWinDir == "\\")
            {
                int count = _entries.Count;
                _entries.Clear();
                return count;
            }

            int removed = _entries.Remove(normalizedWinDir) ? 1 : 0;
            string prefix = normalizedWinDir + "\\";
            List<string>? victims = null;
            foreach (string key in _entries.Keys)
            {
                if (key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    victims ??= [];
                    victims.Add(key);
                }
            }
            if (victims is not null)
            {
                foreach (string victim in victims)
                {
                    if (_entries.Remove(victim)) removed++;
                }
            }
            return removed;
        }
    }

    public void Clear()
    {
        lock (_lock) _entries.Clear();
    }

    private void EvictLocked(long now)
    {
        // First pass: remove any expired entries.
        List<string>? expired = null;
        foreach (KeyValuePair<string, Entry> kv in _entries)
        {
            if (now - kv.Value.FetchedAtMonoMs >= _ttlMs)
            {
                expired ??= [];
                expired.Add(kv.Key);
            }
        }
        if (expired is not null)
        {
            foreach (string key in expired) _entries.Remove(key);
        }

        // Second pass: if still over capacity, evict the oldest entry by monotonic timestamp.
        while (_entries.Count > _maxEntries)
        {
            string? oldestKey = null;
            long oldestTs = long.MaxValue;
            foreach (KeyValuePair<string, Entry> kv in _entries)
            {
                if (oldestKey is null || kv.Value.FetchedAtMonoMs < oldestTs)
                {
                    oldestTs = kv.Value.FetchedAtMonoMs;
                    oldestKey = kv.Key;
                }
            }
            if (oldestKey is null) break;
            _entries.Remove(oldestKey);
        }
    }

    private readonly record struct Entry(T Value, long FetchedAtMonoMs);
}
