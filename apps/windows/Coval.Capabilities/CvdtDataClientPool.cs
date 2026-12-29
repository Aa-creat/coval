using System.Collections.Concurrent;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Coval.Core.Vfs;

namespace Coval.Capabilities;

/// <summary>
/// High-speed CVDT binary data client pool for Windows.
/// Features: 1-6 warm mTLS data connections per peer, full-duplex frame draining,
/// 64 MiB versioned RAM LRU cache (deviceId, path, size, mtime, blockIndex),
/// Singleflight request deduplication, 64 KiB light head-read (no read-ahead amplification),
/// sequential read-ahead with instant CANCEL_REQ preemption on seek.
/// </summary>
public sealed class CvdtDataClientPool : IDisposable
{
    private const long MaxCacheBytes = 64L * 1024 * 1024;
    private static readonly int MaxCacheBlocks = (int)(MaxCacheBytes / DataTransportProfile.LanDefault.MaxChunkSize);
    private const long ConnIdleTimeoutMs = 60_000;
    public static readonly int[] TransientRetryBackoffMs = [100, 300, 800];
    public static bool IsTransientError(CovalFsError err) => err is CovalFsError.Estale or CovalFsError.Etimedout or CovalFsError.Ebusy;
    private readonly DeviceIdentity _identity;
    private readonly TrustStore _trustStore;
    private readonly CvdtSessionRegistry _registry;
    private readonly ConcurrentDictionary<string, List<CvdtPooledConn>> _peerConns = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, object> _peerConnLocks = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<BlockCacheKey, Task<CvdtReadResult>> _inflightReads = new();
    private readonly ConcurrentDictionary<string, VfsSeqTracker> _seqTrackers = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<uint, CvdtPooledConn>> _activePrefetchStreams = new(StringComparer.Ordinal);
    private readonly VfsQosGate _qosGate = new(maxTotal: 6, reservedInteractive: 2);
    private readonly LinkedList<BlockCacheEntry> _lruList = new();
    private readonly Dictionary<BlockCacheKey, LinkedListNode<BlockCacheEntry>> _lruMap = new();
    private readonly VfsDiskBlockCache _diskCache;
    private readonly object _cacheLock = new();
    private readonly CancellationTokenSource _poolCts = new();
    private int _nextStreamId = 1; // Odd IDs for initiator

    public CvdtDataClientPool(DeviceIdentity identity, TrustStore trustStore, CvdtSessionRegistry registry, VfsDiskBlockCache? diskCache = null)
    {
        _identity = identity;
        _trustStore = trustStore;
        _registry = registry;
        _diskCache = diskCache ?? new VfsDiskBlockCache();
    }

    public DataTransportProfile GetProfile(string peerId) => DataTransportProfile.LanDefault;

    public async Task<CvdtReadResult> ReadAsync(
        string peerId,
        string posixPath,
        long offset,
        int length,
        long knownSize,
        long knownMtimeMs,
        ushort priority = 0,
        CancellationToken ct = default)
    {
        if (length <= 0 || offset < 0) return new CvdtReadResult(false, CovalFsError.Einval, [], true);
        DataTransportProfile profile = GetProfile(peerId);

        // Light head read (<= 64 KiB at offset 0) bypasses 256 KiB read-ahead amplification (e.g. EXIF / header probing).
        if (offset == 0 && length <= CvdtProtocol.LightHeadReadThresholdBytes)
        {
            return await ExecuteRawReadWithRetryAsync(peerId, posixPath, 0, length, priority, ct).ConfigureAwait(false);
        }

        int blockSize = profile.MaxChunkSize;
        long startBlock = offset / blockSize;
        long endBlock = (offset + length - 1) / blockSize;
        string trackerKey = $"{peerId}:{posixPath}";
        if (_seqTrackers.Count > 2048) _seqTrackers.Clear();
        VfsSeqTracker tracker = _seqTrackers.GetOrAdd(trackerKey, _ => new VfsSeqTracker());
        bool isSequential = tracker.ObserveAndCheckSequential(startBlock, endBlock);
        if (!isSequential)
        {
            CancelActiveReads(peerId, posixPath);
        }

        int blockCount = (int)(endBlock - startBlock + 1);
        Task<CvdtReadResult>[] blockTasks = new Task<CvdtReadResult>[blockCount];
        for (int i = 0; i < blockCount; i++)
        {
            blockTasks[i] = ReadBlockSingleflightAsync(peerId, posixPath, startBlock + i, blockSize, knownSize, knownMtimeMs, priority, ct);
        }

        if (isSequential && profile.PrefetchBlocks > 0 && knownSize > 0)
        {
            SchedulePrefetch(peerId, posixPath, endBlock, blockSize, knownSize, knownMtimeMs, profile.PrefetchBlocks);
        }

        CvdtReadResult[] results = blockCount == 1
            ? [await blockTasks[0].ConfigureAwait(false)]
            : await Task.WhenAll(blockTasks).ConfigureAwait(false);

        using var ms = new MemoryStream(length);
        bool eof = false;
        for (int i = 0; i < blockCount; i++)
        {
            CvdtReadResult blkRes = results[i];
            if (!blkRes.Ok) return blkRes;
            long blkStart = (startBlock + i) * blockSize;
            int relStart = (int)Math.Max(0, offset - blkStart);
            int avail = Math.Max(0, blkRes.Data.Length - relStart);
            int need = (int)Math.Min(avail, length - ms.Length);
            if (need > 0) ms.Write(blkRes.Data, relStart, need);
            if (blkRes.Eof || blkRes.Data.Length < blockSize) { eof = true; break; }
        }

        if (isSequential && profile.PrefetchBlocks > 0 && knownSize <= 0 && !eof)
        {
            SchedulePrefetch(peerId, posixPath, endBlock, blockSize, knownSize, knownMtimeMs, profile.PrefetchBlocks);
        }

        return new CvdtReadResult(true, CovalFsError.Ok, ms.ToArray(), eof);
    }

    private void SchedulePrefetch(string peerId, string posixPath, long endBlock, int blockSize, long knownSize, long knownMtimeMs, int count)
    {
        _ = Task.Run(() =>
        {
            for (int p = 1; p <= count; p++)
            {
                long nextBlk = endBlock + p;
                if (knownSize > 0 && nextBlk * blockSize >= knownSize) break;
                _ = ReadBlockSingleflightAsync(peerId, posixPath, nextBlk, blockSize, knownSize, knownMtimeMs, priority: 100, CancellationToken.None);
            }
        });
    }

    private const int MaxParallelWriteChunks = 4;

    public async Task<CovalFsError> WriteAsync(string peerId, string posixPath, long offset, ReadOnlyMemory<byte> data, CvdtWriteFlags flags = CvdtWriteFlags.None, CancellationToken ct = default)
    {
        InvalidatePath(peerId, posixPath);
        int maxChunk = (int)DataChunkHeader.MaxChunkPayloadBytes;
        int total = data.Length;
        if (total <= maxChunk || (flags & CvdtWriteFlags.CreateTruncate) != 0)
        {
            int pos = 0;
            do
            {
                int slicePos = pos, sliceLen = Math.Min(total - pos, maxChunk);
                long sliceOffset = offset + pos;
                CvdtWriteFlags chunkFlags = pos == 0 ? flags : (flags & ~CvdtWriteFlags.CreateTruncate);
                CovalFsError err = await ExecuteMutateWithRetryAsync(
                    peerId,
                    sid => CvdtProtocol.BuildWriteReq(sid, chunkFlags, sliceOffset, posixPath, data.Span.Slice(slicePos, sliceLen)),
                    ct).ConfigureAwait(false);
                if (err != CovalFsError.Ok) return err;
                pos += sliceLen;
            } while (pos < total);
            return CovalFsError.Ok;
        }

        // Pipeline multi-chunk flushes (e.g. 512 KiB coalesced WinFspWriteBuffer flushes) across warm mTLS connections.
        for (int batchStart = 0; batchStart < total; batchStart += maxChunk * MaxParallelWriteChunks)
        {
            int chunkCount = Math.Min(MaxParallelWriteChunks, (total - batchStart + maxChunk - 1) / maxChunk);
            var tasks = new Task<CovalFsError>[chunkCount];
            for (int i = 0; i < chunkCount; i++)
            {
                int slicePos = batchStart + i * maxChunk;
                int sliceLen = Math.Min(total - slicePos, maxChunk);
                long sliceOffset = offset + slicePos;
                tasks[i] = ExecuteMutateWithRetryAsync(
                    peerId,
                    sid => CvdtProtocol.BuildWriteReq(sid, CvdtWriteFlags.None, sliceOffset, posixPath, data.Span.Slice(slicePos, sliceLen)),
                    ct);
            }
            CovalFsError[] errs = await Task.WhenAll(tasks).ConfigureAwait(false);
            foreach (CovalFsError err in errs)
            {
                if (err != CovalFsError.Ok) return err;
            }
        }
        return CovalFsError.Ok;
    }

    public Task<CovalFsError> TruncateAsync(string peerId, string posixPath, long newSize, CancellationToken ct = default)
    {
        InvalidatePath(peerId, posixPath);
        return ExecuteMutateWithRetryAsync(peerId, sid => CvdtProtocol.BuildTruncateReq(sid, newSize, posixPath), ct);
    }

    public Task<CovalFsError> FlushCloseAsync(string peerId, string posixPath, CancellationToken ct = default) =>
        ExecuteMutateWithRetryAsync(peerId, sid => CvdtProtocol.BuildFlushCloseReq(sid, posixPath), ct);

    private async Task<CovalFsError> ExecuteMutateWithRetryAsync(string peerId, Func<uint, byte[]> buildFrame, CancellationToken ct)
    {
        CovalFsError lastErr = CovalFsError.Estale;
        for (int attempt = 0; attempt <= TransientRetryBackoffMs.Length; attempt++)
        {
            if (!HasEndpoint(peerId)) return CovalFsError.Estale;
            CvdtPooledConn? conn = await AcquireConnAsync(peerId, ct).ConfigureAwait(false);
            if (conn is not null)
            {
                uint sid = NextStreamId();
                CvdtReadResult ack = await conn.ExecuteStreamAsync(sid, buildFrame(sid), ct).ConfigureAwait(false);
                if (ack.Ok) return CovalFsError.Ok;
                lastErr = ack.Error;
                if (!IsTransientError(lastErr)) return lastErr;
                if (lastErr is CovalFsError.Estale or CovalFsError.Etimedout) EvictConn(peerId, conn, forceClose: lastErr == CovalFsError.Estale);
            }
            else lastErr = CovalFsError.Estale;
            if (attempt < TransientRetryBackoffMs.Length && HasEndpoint(peerId))
                await Task.Delay(TransientRetryBackoffMs[attempt], ct).ConfigureAwait(false);
        }
        return lastErr;
    }

    public void CancelActiveReads(string peerId, string posixPath)
    {
        string key = $"{peerId}:{posixPath}";
        if (!_activePrefetchStreams.TryGetValue(key, out var map)) return;
        foreach (var kv in map)
        {
            if (map.TryRemove(kv.Key, out CvdtPooledConn? conn))
            {
                _ = conn.SendCancelAsync(kv.Key);
            }
        }
    }

    public void InvalidatePath(string peerId, string posixPath)
    {
        lock (_cacheLock)
        {
            var toRemove = _lruMap.Keys.Where(k => k.PeerId == peerId && k.PosixPath == posixPath).ToList();
            foreach (BlockCacheKey k in toRemove)
            {
                if (_lruMap.Remove(k, out var node)) _lruList.Remove(node);
            }
        }
        _diskCache.InvalidatePath(peerId, posixPath);
    }

    public void ClosePeer(string peerId)
    {
        if (_peerConns.TryRemove(peerId, out var list))
        {
            lock (list)
            {
                foreach (CvdtPooledConn c in list) c.Dispose();
                list.Clear();
            }
        }
        string prefix = peerId + ":";
        foreach (string k in _seqTrackers.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToList())
            _seqTrackers.TryRemove(k, out _);
        foreach (string k in _activePrefetchStreams.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToList())
            _activePrefetchStreams.TryRemove(k, out _);
    }

    private Task<CvdtReadResult> ReadBlockSingleflightAsync(
        string peerId, string posixPath, long blockIndex, int blockSize, long knownSize, long knownMtimeMs, ushort priority, CancellationToken ct)
    {
        var key = new BlockCacheKey(peerId, posixPath, knownSize, knownMtimeMs, blockIndex);
        if (TryGetCache(key, out byte[]? cached, out bool cachedEof))
        {
            return Task.FromResult(new CvdtReadResult(true, CovalFsError.Ok, cached!, cachedEof));
        }
        if (_diskCache.TryGet(peerId, posixPath, knownSize, knownMtimeMs, blockIndex, out byte[] diskData, out bool diskEof))
        {
            PutCache(key, diskData, diskEof);
            return Task.FromResult(new CvdtReadResult(true, CovalFsError.Ok, diskData, diskEof));
        }

        Task<CvdtReadResult> shared = _inflightReads.GetOrAdd(key, _ => FetchAndCacheBlockAsync(key, blockSize, priority, _poolCts.Token));
        return ct.CanBeCanceled ? shared.WaitAsync(ct) : shared;
    }

    private async Task<CvdtReadResult> FetchAndCacheBlockAsync(BlockCacheKey key, int blockSize, ushort priority, CancellationToken ct)
    {
        long pathVer = _diskCache.GetPathVersion(key.PeerId, key.PosixPath);
        try
        {
            CvdtReadResult res = await ExecuteRawReadWithRetryAsync(key.PeerId, key.PosixPath, key.BlockIndex * blockSize, blockSize, priority, ct).ConfigureAwait(false);
            if (res.Ok && _diskCache.GetPathVersion(key.PeerId, key.PosixPath) == pathVer)
            {
                PutCache(key, res.Data, res.Eof);
                _diskCache.Put(key.PeerId, key.PosixPath, key.FileSize, key.MtimeMs, key.BlockIndex, res.Data, res.Eof, pathVer);
            }
            return res;
        }
        finally
        {
            _inflightReads.TryRemove(key, out _);
        }
    }

    private async Task<CvdtReadResult> ExecuteRawReadWithRetryAsync(string peerId, string posixPath, long offset, int length, ushort priority, CancellationToken ct)
    {
        bool trackPrefetch = priority >= 100;
        if (trackPrefetch && _activePrefetchStreams.Count > 2048) _activePrefetchStreams.Clear();
        var streamMap = trackPrefetch ? _activePrefetchStreams.GetOrAdd($"{peerId}:{posixPath}", _ => new ConcurrentDictionary<uint, CvdtPooledConn>()) : null;
        int maxAttempts = trackPrefetch ? 2 : TransientRetryBackoffMs.Length + 1;
        CovalFsError lastErr = CovalFsError.Estale;
        using VfsQosGate.Lease qosLease = await _qosGate.AcquireAsync(VfsQosGate.ClassifyPriority(priority), ct).ConfigureAwait(false);
        for (int attempt = 0; attempt < maxAttempts; attempt++)
        {
            if (!HasEndpoint(peerId)) return new CvdtReadResult(false, CovalFsError.Estale, [], true);
            CvdtPooledConn? conn = await AcquireConnAsync(peerId, ct).ConfigureAwait(false);
            if (conn is not null)
            {
                uint sid = NextStreamId();
                if (streamMap is not null) streamMap[sid] = conn;
                try
                {
                    CvdtReadResult res = await conn.ExecuteStreamAsync(sid, CvdtProtocol.BuildReadReq(sid, priority, offset, length, posixPath), ct).ConfigureAwait(false);
                    if (res.Ok) return res;
                    lastErr = res.Error;
                    if (!IsTransientError(lastErr)) return res;
                    if (lastErr is CovalFsError.Estale or CovalFsError.Etimedout) EvictConn(peerId, conn, forceClose: lastErr == CovalFsError.Estale);
                }
                finally { streamMap?.TryRemove(sid, out _); }
            }
            else lastErr = CovalFsError.Estale;
            if (attempt + 1 < maxAttempts && HasEndpoint(peerId))
                await Task.Delay(TransientRetryBackoffMs[Math.Min(attempt, TransientRetryBackoffMs.Length - 1)], ct).ConfigureAwait(false);
        }
        return new CvdtReadResult(false, lastErr, [], true);
    }

    private bool HasEndpoint(string peerId) =>
        _registry.TryGet(peerId, out ActivePeerDataEndpoint? ep) && ep is not null && !string.IsNullOrWhiteSpace(ep.RemoteHost);

    private void EvictConn(string peerId, CvdtPooledConn conn, bool forceClose)
    {
        if (_peerConns.TryGetValue(peerId, out var list))
        {
            object locker = _peerConnLocks.GetOrAdd(peerId, _ => new object());
            lock (locker) { list.Remove(conn); }
        }
        if (forceClose) conn.Dispose();
        else conn.Retire();
    }

    private async Task<CvdtPooledConn?> AcquireConnAsync(string peerId, CancellationToken ct)
    {
        if (!_registry.TryGet(peerId, out ActivePeerDataEndpoint? ep) || ep is null || string.IsNullOrWhiteSpace(ep.RemoteHost))
            return null;

        List<CvdtPooledConn> list = _peerConns.GetOrAdd(peerId, _ => []);
        object locker = _peerConnLocks.GetOrAdd(peerId, _ => new object());
        int maxConns = Math.Max(GetProfile(peerId).MaxConcurrentConns, 6);

        CvdtPooledConn? chosen = null;
        bool shouldDial = false;
        lock (locker)
        {
            long now = Environment.TickCount64;
            list.RemoveAll(c =>
            {
                if (!c.IsAlive || (c.InflightCount == 0 && now - c.LastUsedMonoMs > ConnIdleTimeoutMs))
                {
                    c.Dispose();
                    return true;
                }
                return false;
            });
            chosen = list.OrderBy(c => c.InflightCount).FirstOrDefault();
            if (chosen is null || (chosen.InflightCount > 0 && list.Count < maxConns))
            {
                shouldDial = true;
            }
        }

        if (!shouldDial && chosen is not null) return chosen;

        try
        {
            LanTlsSessionTransport transport = await LanTlsSessionTransport.ConnectAsync(
                ep.RemoteHost, ep.RemotePort, _identity, _trustStore, TransportLinkKind.Lan, peerId, ct).ConfigureAwait(false);
            byte[] hs = CvdtProtocol.BuildHandshake(ep.Credentials);
            await transport.RawStream.WriteAsync(hs, ct).ConfigureAwait(false);
            await transport.RawStream.FlushAsync(ct).ConfigureAwait(false);
            byte[] ack = new byte[CvdtProtocol.HandshakeAckBytes];
            if (!await CvdtProtocol.ReadExactAsync(transport.RawStream, ack, ct).ConfigureAwait(false) || ack[0] != (byte)CvdtHandshakeStatus.Ok)
            {
                await transport.DisposeAsync().ConfigureAwait(false);
                return chosen;
            }
            var created = new CvdtPooledConn(transport);
            lock (locker) { list.Add(created); }
            return created;
        }
        catch
        {
            return chosen;
        }
    }

    private uint NextStreamId() => (uint)(Interlocked.Add(ref _nextStreamId, 2) & 0x7FFFFFFF);

    private bool TryGetCache(BlockCacheKey key, out byte[]? data, out bool eof)
    {
        lock (_cacheLock)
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

    private void PutCache(BlockCacheKey key, byte[] data, bool eof)
    {
        lock (_cacheLock)
        {
            if (_lruMap.TryGetValue(key, out var existing))
            {
                _lruList.Remove(existing);
                _lruMap.Remove(key);
            }
            var node = _lruList.AddFirst(new BlockCacheEntry(key, data, eof));
            _lruMap[key] = node;
            while (_lruList.Count > MaxCacheBlocks)
            {
                var last = _lruList.Last!;
                _lruList.RemoveLast();
                _lruMap.Remove(last.Value.Key);
            }
        }
    }

    public void Dispose() { _poolCts.Cancel(); foreach (string peerId in _peerConns.Keys.ToList()) ClosePeer(peerId); _qosGate.Dispose(); }

    private readonly record struct BlockCacheKey(string PeerId, string PosixPath, long FileSize, long MtimeMs, long BlockIndex);
    private sealed record BlockCacheEntry(BlockCacheKey Key, byte[] Data, bool Eof);
}
