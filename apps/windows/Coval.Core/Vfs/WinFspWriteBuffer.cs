using System.Collections.Concurrent;

namespace Coval.Core.Vfs;

/// <summary>
/// Per-(peerId, posixPath) write coalescing buffer for WinFsp virtual drives.
/// Merges sequential small writes into contiguous blocks up to <see cref="MaxBufferBytes"/>
/// (default 512 KiB) before flushing downstream, cutting per-write RPC/RTT overhead dramatically.
/// Serializes all operations per PathKey so in-flight flushes never race with subsequent writes,
/// reads, truncates, renames, or deletes, and preserves old-run integrity if a flush fails.
/// Thread-safe and zero-reflection (PublishTrimmed compatible).
/// </summary>
public sealed class WinFspWriteBuffer : IDisposable
{
    public const int DefaultMaxBufferBytes = 512 * 1024;

    private readonly Func<string, string, long, ReadOnlyMemory<byte>, Task<CovalFsError>> _flushWriter;
    private readonly int _maxBufferBytes;
    private readonly ConcurrentDictionary<PathKey, PathSlot> _slots = new();

    public WinFspWriteBuffer(
        Func<string, string, long, ReadOnlyMemory<byte>, Task<CovalFsError>> flushWriter,
        int maxBufferBytes = DefaultMaxBufferBytes)
    {
        ArgumentNullException.ThrowIfNull(flushWriter);
        if (maxBufferBytes <= 0) throw new ArgumentOutOfRangeException(nameof(maxBufferBytes));
        _flushWriter = flushWriter;
        _maxBufferBytes = maxBufferBytes;
    }

    public int MaxBufferBytes => _maxBufferBytes;
    public int SlotCount => _slots.Count;

    public async Task<CovalFsError> WriteAsync(string peerId, string posixPath, long offset, ReadOnlyMemory<byte> data)
    {
        if (offset < 0) return CovalFsError.Einval;
        if (data.Length == 0) return CovalFsError.Ok;

        var key = new PathKey(peerId, posixPath);
        PathSlot slot = await AcquireLiveSlotAsync(key).ConfigureAwait(false);
        try
        {
            if (slot.Run is { } existing)
            {
                bool contiguous = offset == existing.StartOffset + existing.Length;
                if (contiguous && existing.Length + data.Length <= _maxBufferBytes)
                {
                    existing.Append(data.Span);
                    return CovalFsError.Ok;
                }

                // Flush prior run BEFORE accepting new data so a failed flush never tears state
                // or leaves a gap between lost old bytes and newly buffered bytes.
                byte[] toFlush = existing.Snapshot();
                long flushOffset = existing.StartOffset;
                CovalFsError flushErr = await _flushWriter(peerId, posixPath, flushOffset, toFlush).ConfigureAwait(false);
                if (flushErr != CovalFsError.Ok)
                {
                    return flushErr;
                }
                slot.Run = null;
            }

            if (data.Length >= _maxBufferBytes)
            {
                return await _flushWriter(peerId, posixPath, offset, data).ConfigureAwait(false);
            }

            var created = new PendingRun(offset, Math.Min(_maxBufferBytes, Math.Max(64 * 1024, data.Length * 2)));
            created.Append(data.Span);
            slot.Run = created;
            return CovalFsError.Ok;
        }
        finally
        {
            slot.Gate.Release();
        }
    }

    public CovalFsError WriteBlocking(string peerId, string posixPath, long offset, ReadOnlyMemory<byte> data) =>
        WriteAsync(peerId, posixPath, offset, data).GetAwaiter().GetResult();

    public async Task<CovalFsError> FlushAsync(string peerId, string posixPath)
    {
        var key = new PathKey(peerId, posixPath);
        while (true)
        {
            if (!_slots.TryGetValue(key, out PathSlot? slot)) return CovalFsError.Ok;

            await slot.Gate.WaitAsync().ConfigureAwait(false);
            if (slot.Removed || !_slots.TryGetValue(key, out PathSlot? current) || !ReferenceEquals(current, slot))
            {
                slot.Gate.Release();
                continue;
            }
            try
            {
                if (slot.Run is null || slot.Run.Length == 0)
                {
                    slot.Run = null;
                    return CovalFsError.Ok;
                }

                byte[] toFlush = slot.Run.Snapshot();
                long flushOffset = slot.Run.StartOffset;
                CovalFsError err = await _flushWriter(peerId, posixPath, flushOffset, toFlush).ConfigureAwait(false);
                if (err == CovalFsError.Ok)
                {
                    slot.Run = null;
                }
                return err;
            }
            finally
            {
                slot.Gate.Release();
            }
        }
    }

    public CovalFsError FlushBlocking(string peerId, string posixPath) =>
        FlushAsync(peerId, posixPath).GetAwaiter().GetResult();

    public async Task FlushAllAsync()
    {
        foreach (PathKey key in _slots.Keys.ToArray())
        {
            _ = await FlushAsync(key.PeerId, key.PosixPath).ConfigureAwait(false);
        }
    }

    public void ReleaseSlot(string peerId, string posixPath)
    {
        var key = new PathKey(peerId, posixPath);
        while (_slots.TryGetValue(key, out PathSlot? slot))
        {
            slot.Gate.Wait();
            try
            {
                if (slot.Removed || !_slots.TryGetValue(key, out PathSlot? current) || !ReferenceEquals(current, slot))
                    continue;
                if (slot.Run is null || slot.Run.Length == 0)
                {
                    slot.Run = null;
                    slot.Removed = true;
                    _slots.TryRemove(new KeyValuePair<PathKey, PathSlot>(key, slot));
                }
                return;
            }
            finally
            {
                slot.Gate.Release();
            }
        }
    }

    public void Discard(string peerId, string posixPath)
    {
        var key = new PathKey(peerId, posixPath);
        while (_slots.TryGetValue(key, out PathSlot? slot))
        {
            slot.Gate.Wait();
            try
            {
                if (slot.Removed || !_slots.TryGetValue(key, out PathSlot? current) || !ReferenceEquals(current, slot))
                    continue;
                slot.Run = null;
                slot.Removed = true;
                _slots.TryRemove(new KeyValuePair<PathKey, PathSlot>(key, slot));
                return;
            }
            finally
            {
                slot.Gate.Release();
            }
        }
    }

    private async Task<PathSlot> AcquireLiveSlotAsync(PathKey key)
    {
        while (true)
        {
            PathSlot slot = _slots.GetOrAdd(key, static _ => new PathSlot());
            await slot.Gate.WaitAsync().ConfigureAwait(false);
            if (!slot.Removed && _slots.TryGetValue(key, out PathSlot? current) && ReferenceEquals(current, slot))
                return slot;
            slot.Gate.Release();
        }
    }

    public void Dispose()
    {
        try { FlushAllAsync().GetAwaiter().GetResult(); } catch { }
        _slots.Clear();
    }

    private readonly record struct PathKey(string PeerId, string PosixPath);

    private sealed class PathSlot
    {
        public SemaphoreSlim Gate { get; } = new(1, 1);
        public PendingRun? Run;
        public bool Removed;
    }

    private sealed class PendingRun
    {
        private byte[] _buffer;
        public long StartOffset { get; }
        public int Length { get; private set; }

        public PendingRun(long startOffset, int initialCapacity)
        {
            StartOffset = startOffset;
            _buffer = new byte[Math.Max(4096, initialCapacity)];
        }

        public void Append(ReadOnlySpan<byte> data)
        {
            int needed = Length + data.Length;
            if (needed > _buffer.Length)
            {
                int nextSize = _buffer.Length;
                while (nextSize < needed) nextSize *= 2;
                Array.Resize(ref _buffer, nextSize);
            }
            data.CopyTo(_buffer.AsSpan(Length));
            Length = needed;
        }

        public byte[] Snapshot()
        {
            byte[] result = new byte[Length];
            Buffer.BlockCopy(_buffer, 0, result, 0, Length);
            return result;
        }
    }
}
