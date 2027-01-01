using System.Diagnostics;

namespace Coval.Capabilities;

/// <summary>
/// Bounded, reference-counted, idle-TTL read-only FileStream pool for CVDT binary serving.
/// Eviction or disposal drops the pool's reference immediately while allowing in-flight readers
/// to finish safely before closing the underlying OS file handle.
/// </summary>
public sealed class CvdtReadHandlePool : IDisposable
{
    private readonly Dictionary<string, CvdtPooledReadHandle> _pool = new(StringComparer.Ordinal);
    private readonly object _stateLock = new();
    private readonly int _maxPoolSize;
    private readonly long _idleTtlMs;
    private readonly Func<long> _monoClockMs;
    private bool _disposed;

    public CvdtReadHandlePool(int maxPoolSize = 24, long idleTtlMs = 8_000, Func<long>? monoClockMs = null)
    {
        if (maxPoolSize <= 0) throw new ArgumentOutOfRangeException(nameof(maxPoolSize), "Pool size must be positive.");
        if (idleTtlMs <= 0) throw new ArgumentOutOfRangeException(nameof(idleTtlMs), "Idle TTL must be positive.");
        _maxPoolSize = maxPoolSize;
        _idleTtlMs = idleTtlMs;
        _monoClockMs = monoClockMs ?? (() => Environment.TickCount64);
    }

    public int Count
    {
        get { lock (_stateLock) { return _pool.Count; } }
    }

    public CvdtPooledReadHandle Acquire(string physicalPath)
    {
        if (string.IsNullOrEmpty(physicalPath))
            throw new ArgumentException("Physical path must not be empty.", nameof(physicalPath));

        lock (_stateLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_pool.TryGetValue(physicalPath, out var existing) && existing.TryAddRef())
                return existing;
        }

        // Open OS FileStream outside _stateLock so I/O never stalls unrelated pool operations.
        var created = new CvdtPooledReadHandle(physicalPath, _monoClockMs);
        List<CvdtPooledReadHandle>? evicted = null;
        bool releaseCreated = false;
        CvdtPooledReadHandle? winner = null;

        try
        {
            lock (_stateLock)
            {
                if (_disposed)
                {
                    releaseCreated = true;
                    throw new ObjectDisposedException(nameof(CvdtReadHandlePool));
                }

                if (_pool.TryGetValue(physicalPath, out var racing) && racing.TryAddRef())
                {
                    releaseCreated = true;
                    winner = racing;
                }
                else
                {
                    if (_pool.Count >= _maxPoolSize)
                        evicted = CollectEvictionsLocked(_monoClockMs());

                    _pool[physicalPath] = created;
                    if (!created.TryAddRef())
                    {
                        _pool.Remove(physicalPath);
                        releaseCreated = true;
                        throw new InvalidOperationException("Failed to acquire reference on newly created handle.");
                    }
                    winner = created;
                }
            }
        }
        finally
        {
            if (releaseCreated) created.Release();
            if (evicted is not null)
            {
                foreach (var h in evicted) ReleaseSafely(h);
            }
        }

        return winner!;
    }

    public void Evict(string physicalPath)
    {
        if (string.IsNullOrEmpty(physicalPath)) return;
        CvdtPooledReadHandle? removed;
        lock (_stateLock)
        {
            _pool.Remove(physicalPath, out removed);
        }
        if (removed is not null) ReleaseSafely(removed);
    }

    public void Dispose()
    {
        List<CvdtPooledReadHandle>? drained = null;
        lock (_stateLock)
        {
            if (_disposed) return;
            _disposed = true;
            if (_pool.Count > 0)
            {
                drained = new List<CvdtPooledReadHandle>(_pool.Values);
                _pool.Clear();
            }
        }

        if (drained is not null)
        {
            foreach (var handle in drained) ReleaseSafely(handle);
        }
    }

    private List<CvdtPooledReadHandle>? CollectEvictionsLocked(long now)
    {
        List<CvdtPooledReadHandle>? evicted = null;
        List<string>? expiredKeys = null;
        foreach (var kv in _pool)
        {
            if (now - kv.Value.LastAccessMonoMs > _idleTtlMs)
            {
                expiredKeys ??= [];
                expiredKeys.Add(kv.Key);
            }
        }
        if (expiredKeys is not null)
        {
            evicted ??= [];
            foreach (string key in expiredKeys)
            {
                if (_pool.Remove(key, out var h)) evicted.Add(h);
            }
        }

        while (_pool.Count >= _maxPoolSize)
        {
            string? oldestKey = null;
            long oldestTs = 0;
            foreach (var kv in _pool)
            {
                long ts = kv.Value.LastAccessMonoMs;
                if (oldestKey is null || ts < oldestTs)
                {
                    oldestKey = kv.Key;
                    oldestTs = ts;
                }
            }
            if (oldestKey is null) break;
            if (_pool.Remove(oldestKey, out var h))
            {
                evicted ??= [];
                evicted.Add(h);
            }
        }

        return evicted;
    }

    private static void ReleaseSafely(CvdtPooledReadHandle handle)
    {
        try { handle.Release(); }
        catch (Exception ex) { Trace.TraceWarning($"[CvdtReadHandlePool] Release failed: {ex.Message}"); }
    }
}

public sealed class CvdtPooledReadHandle
{
    private readonly FileStream _fs;
    private readonly Func<long> _monoClockMs;
    private readonly object _lock = new();
    private int _refCount = 1; // Pool ownership counts as 1
    private long _lastAccessMonoMs;

    public long LastAccessMonoMs => Volatile.Read(ref _lastAccessMonoMs);

    public CvdtPooledReadHandle(string physicalPath, Func<long>? monoClockMs = null)
    {
        _monoClockMs = monoClockMs ?? (() => Environment.TickCount64);
        _fs = new FileStream(physicalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        Volatile.Write(ref _lastAccessMonoMs, _monoClockMs());
    }

    public bool TryAddRef()
    {
        while (true)
        {
            int cur = Volatile.Read(ref _refCount);
            if (cur <= 0) return false;
            if (Interlocked.CompareExchange(ref _refCount, cur + 1, cur) == cur) return true;
        }
    }

    public int ReadAt(long offset, byte[] buffer, int count, out bool reachedEof)
    {
        lock (_lock)
        {
            Volatile.Write(ref _lastAccessMonoMs, _monoClockMs());
            long len = _fs.Length;
            if (offset >= len) { reachedEof = true; return 0; }
            _fs.Seek(offset, SeekOrigin.Begin);
            int read = _fs.Read(buffer, 0, count);
            reachedEof = offset + read >= len;
            return read;
        }
    }

    public void Release()
    {
        if (Interlocked.Decrement(ref _refCount) == 0)
        {
            lock (_lock) { _fs.Dispose(); }
        }
    }
}
