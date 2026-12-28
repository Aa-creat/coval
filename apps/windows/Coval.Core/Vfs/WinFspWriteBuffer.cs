namespace Coval.Core.Vfs;

/// <summary>
/// Per-(peerId, posixPath) write coalescing buffer for WinFsp virtual drives.
/// Merges sequential small writes into contiguous blocks up to <see cref="MaxBufferBytes"/>
/// (default 512 KiB) before flushing downstream, cutting per-write RPC/RTT overhead dramatically.
/// Thread-safe and zero-reflection (PublishTrimmed compatible).
/// </summary>
public sealed class WinFspWriteBuffer : IDisposable
{
    public const int DefaultMaxBufferBytes = 512 * 1024;

    private readonly Func<string, string, long, ReadOnlyMemory<byte>, Task<CovalFsError>> _flushWriter;
    private readonly int _maxBufferBytes;
    private readonly Dictionary<PathKey, PendingRun> _pending = new();
    private readonly object _gate = new();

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

    public async Task<CovalFsError> WriteAsync(string peerId, string posixPath, long offset, ReadOnlyMemory<byte> data)
    {
        if (offset < 0) return CovalFsError.Einval;
        if (data.Length == 0) return CovalFsError.Ok;

        var key = new PathKey(peerId, posixPath);
        byte[]? toFlush = null;
        long flushOffset = 0;
        bool shouldBypass = false;

        lock (_gate)
        {
            if (_pending.TryGetValue(key, out PendingRun? run))
            {
                bool contiguous = offset == run.StartOffset + run.Length;
                if (contiguous && run.Length + data.Length <= _maxBufferBytes)
                {
                    run.Append(data.Span);
                    return CovalFsError.Ok;
                }

                // Non-contiguous write or incoming write exceeds coalescing capacity: flush prior run first.
                toFlush = run.Detach();
                flushOffset = run.StartOffset;
                _pending.Remove(key);
            }

            if (data.Length >= _maxBufferBytes)
            {
                shouldBypass = true;
            }
            else
            {
                var created = new PendingRun(offset, Math.Min(_maxBufferBytes, Math.Max(64 * 1024, data.Length * 2)));
                created.Append(data.Span);
                _pending[key] = created;
            }
        }

        if (toFlush is not null)
        {
            CovalFsError err = await _flushWriter(peerId, posixPath, flushOffset, toFlush).ConfigureAwait(false);
            if (err != CovalFsError.Ok) return err;
        }

        if (shouldBypass)
        {
            return await _flushWriter(peerId, posixPath, offset, data).ConfigureAwait(false);
        }

        return CovalFsError.Ok;
    }

    public CovalFsError WriteBlocking(string peerId, string posixPath, long offset, ReadOnlyMemory<byte> data) =>
        WriteAsync(peerId, posixPath, offset, data).GetAwaiter().GetResult();

    public async Task<CovalFsError> FlushAsync(string peerId, string posixPath)
    {
        var key = new PathKey(peerId, posixPath);
        byte[]? toFlush = null;
        long flushOffset = 0;

        lock (_gate)
        {
            if (_pending.TryGetValue(key, out PendingRun? run))
            {
                toFlush = run.Detach();
                flushOffset = run.StartOffset;
                _pending.Remove(key);
            }
        }

        if (toFlush is null || toFlush.Length == 0) return CovalFsError.Ok;
        return await _flushWriter(peerId, posixPath, flushOffset, toFlush).ConfigureAwait(false);
    }

    public CovalFsError FlushBlocking(string peerId, string posixPath) =>
        FlushAsync(peerId, posixPath).GetAwaiter().GetResult();

    public async Task FlushAllAsync()
    {
        List<(PathKey Key, long Offset, byte[] Data)> snapshot;
        lock (_gate)
        {
            if (_pending.Count == 0) return;
            snapshot = new List<(PathKey, long, byte[])>(_pending.Count);
            foreach (var kv in _pending)
            {
                byte[] data = kv.Value.Detach();
                if (data.Length > 0) snapshot.Add((kv.Key, kv.Value.StartOffset, data));
            }
            _pending.Clear();
        }

        foreach (var item in snapshot)
        {
            _ = await _flushWriter(item.Key.PeerId, item.Key.PosixPath, item.Offset, item.Data).ConfigureAwait(false);
        }
    }

    public void Discard(string peerId, string posixPath)
    {
        lock (_gate) { _pending.Remove(new PathKey(peerId, posixPath)); }
    }

    public void Dispose()
    {
        try { FlushAllAsync().GetAwaiter().GetResult(); } catch { }
    }

    private readonly record struct PathKey(string PeerId, string PosixPath);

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

        public byte[] Detach()
        {
            byte[] result = new byte[Length];
            Buffer.BlockCopy(_buffer, 0, result, 0, Length);
            Length = 0;
            return result;
        }
    }
}
