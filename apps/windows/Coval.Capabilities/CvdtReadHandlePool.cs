using System.Collections.Concurrent;
using System.Diagnostics;

namespace Coval.Capabilities;

/// <summary>
/// Bounded, reference-counted, idle-TTL read-only FileStream pool for CVDT binary serving.
/// Eviction or disposal drops the pool's reference immediately while allowing in-flight readers
/// to finish safely before closing the underlying OS file handle.
/// </summary>
public sealed class CvdtReadHandlePool : IDisposable
{
    private readonly ConcurrentDictionary<string, CvdtPooledReadHandle> _pool = new(StringComparer.Ordinal);
    private readonly int _maxPoolSize;
    private readonly long _idleTtlMs;
    private readonly Func<long> _monoClockMs;
    private int _disposed;

    public CvdtReadHandlePool(int maxPoolSize = 24, long idleTtlMs = 8_000, Func<long>? monoClockMs = null)
    {
        if (maxPoolSize <= 0) throw new ArgumentOutOfRangeException(nameof(maxPoolSize), "Pool size must be positive.");
        if (idleTtlMs <= 0) throw new ArgumentOutOfRangeException(nameof(idleTtlMs), "Idle TTL must be positive.");
        _maxPoolSize = maxPoolSize;
        _idleTtlMs = idleTtlMs;
        _monoClockMs = monoClockMs ?? (() => Environment.TickCount64);
    }

    public int Count => _pool.Count;

    public CvdtPooledReadHandle Acquire(string physicalPath)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (string.IsNullOrEmpty(physicalPath))
            throw new ArgumentException("Physical path must not be empty.", nameof(physicalPath));

        long now = _monoClockMs();
        if (_pool.Count >= _maxPoolSize && !_pool.ContainsKey(physicalPath))
        {
            foreach (var kv in _pool)
            {
                if (now - kv.Value.LastAccessMonoMs > _idleTtlMs && _pool.TryRemove(kv.Key, out var evicted))
                    evicted.Release();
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
                if (_pool.TryRemove(oldestKey, out var evicted)) evicted.Release();
            }
        }

        while (true)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            CvdtPooledReadHandle handle = _pool.GetOrAdd(physicalPath, p => new CvdtPooledReadHandle(p, _monoClockMs));
            if (handle.TryAddRef()) return handle;
            _pool.TryRemove(new KeyValuePair<string, CvdtPooledReadHandle>(physicalPath, handle));
        }
    }

    public void Evict(string physicalPath)
    {
        if (string.IsNullOrEmpty(physicalPath)) return;
        if (_pool.TryRemove(physicalPath, out var handle)) handle.Release();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        foreach (var kv in _pool)
        {
            if (_pool.TryRemove(kv.Key, out var handle))
            {
                try { handle.Release(); }
                catch (Exception ex) { Trace.TraceWarning($"[CvdtReadHandlePool] Release failed: {ex.Message}"); }
            }
        }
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
