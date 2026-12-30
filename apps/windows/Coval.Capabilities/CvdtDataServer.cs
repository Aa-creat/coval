using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using Coval.Core.Protocol;
using Coval.Core.Vfs;

namespace Coval.Capabilities;

/// <summary>
/// High-throughput zero-JSON/zero-Base64 CVDT binary server for Windows.
/// Decouples reader/writer loops so CANCEL_REQ preempts in-flight streams in milliseconds,
/// maintains a short-TTL read-only FileStream pool (FileShare.ReadWrite | Delete),
/// and guarantees all open writable FDs are closed immediately on disconnect.
/// </summary>
public sealed class CvdtDataServer
{
    private const int MaxReadFdPool = 24;
    private const int MaxWriteFdPool = 16;
    private const int MaxReadRequestBytes = 16 * 1024 * 1024;
    private const int MaxPathBytes = 4096;
    private const int MaxConcurrentReads = 16;
    private const long ReadFdIdleTtlMs = 8_000;
    private readonly CvdtSessionRegistry _registry;

    public CvdtDataServer(CvdtSessionRegistry registry) => _registry = registry;

    public async Task HandleStreamAsync(string peerId, Stream stream, byte[] first4AlreadyRead, CancellationToken ct)
    {
        byte[] restHandshake = new byte[CvdtProtocol.HandshakeBytes - 4];
        if (!await CvdtProtocol.ReadExactAsync(stream, restHandshake, ct).ConfigureAwait(false))
            return;

        byte protoVer = restHandshake[0];
        ReadOnlySpan<byte> sessionId16 = restHandshake.AsSpan(1, 16);
        ReadOnlySpan<byte> poolToken32 = restHandshake.AsSpan(17, 32);
        CvdtHandshakeStatus status = _registry.ValidateHandshake(peerId, protoVer, sessionId16, poolToken32);

        byte[] ack = [(byte)status, 0, 0, 0];
        await stream.WriteAsync(ack, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
        if (status != CvdtHandshakeStatus.Ok) return;

        var writeLock = new SemaphoreSlim(1, 1);
        var readConcurrency = new SemaphoreSlim(MaxConcurrentReads, MaxConcurrentReads);
        var activeReadTasks = new ConcurrentDictionary<Task, byte>();
        var cancelledStreams = new ConcurrentDictionary<uint, byte>();
        var readPool = new ConcurrentDictionary<string, PooledReadHandle>(StringComparer.Ordinal);
        var writeHandles = new ConcurrentDictionary<string, FileStream>(StringComparer.Ordinal);

        using var connCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        try
        {
            byte[] opBuf = new byte[5];
            while (!connCts.IsCancellationRequested)
            {
                if (!await CvdtProtocol.ReadExactAsync(stream, opBuf, connCts.Token).ConfigureAwait(false))
                    break;

                CvdtOp op = (CvdtOp)opBuf[0];
                uint streamId = BinaryPrimitives.ReadUInt32BigEndian(opBuf.AsSpan(1, 4));
                switch (op)
                {
                    case CvdtOp.CancelReq:
                        cancelledStreams[streamId] = 1;
                        break;
                    case CvdtOp.ReadReq:
                        if (!await DispatchReadReqAsync(stream, streamId, writeLock, readConcurrency, activeReadTasks, cancelledStreams, readPool, connCts.Token).ConfigureAwait(false))
                            return;
                        break;
                    case CvdtOp.WriteReq:
                        if (!await HandleWriteReqAsync(stream, streamId, writeLock, readPool, writeHandles, connCts.Token).ConfigureAwait(false))
                            return;
                        break;
                    case CvdtOp.TruncateReq:
                        if (!await HandleTruncateReqAsync(stream, streamId, writeLock, readPool, writeHandles, connCts.Token).ConfigureAwait(false))
                            return;
                        break;
                    case CvdtOp.FlushCloseReq:
                        if (!await HandleFlushCloseReqAsync(stream, streamId, writeLock, writeHandles, connCts.Token).ConfigureAwait(false))
                            return;
                        break;
                    default:
                        return;
                }
            }
        }
        catch (OperationCanceledException) { /* expected on disconnect/shutdown */ }
        catch (Exception ex) { Trace.TraceWarning($"[CvdtDataServer] Connection loop error: {ex.Message}"); }
        finally
        {
            connCts.Cancel();
            try { await Task.WhenAll(activeReadTasks.Keys).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception ex) { Trace.TraceWarning($"[CvdtDataServer] Active read drain warning: {ex.Message}"); }
            // Guarantee zero FD leaks or locked local files when session drops.
            foreach (var kv in writeHandles)
            {
                try { kv.Value.Flush(); kv.Value.Dispose(); } catch (Exception ex) { Trace.TraceWarning($"[CvdtDataServer] Write handle cleanup failed: {ex.GetType().Name} (0x{ex.HResult:X8})"); }
            }
            writeHandles.Clear();
            foreach (var kv in readPool)
            {
                try { kv.Value.Release(); } catch (Exception ex) { Trace.TraceWarning($"[CvdtDataServer] Read pool release failed: {ex.Message}"); }
            }
            readPool.Clear();
            readConcurrency.Dispose();
            writeLock.Dispose();
        }
    }

    private static async Task<bool> DispatchReadReqAsync(
        Stream stream,
        uint streamId,
        SemaphoreSlim writeLock,
        SemaphoreSlim readConcurrency,
        ConcurrentDictionary<Task, byte> activeReadTasks,
        ConcurrentDictionary<uint, byte> cancelledStreams,
        ConcurrentDictionary<string, PooledReadHandle> readPool,
        CancellationToken ct)
    {
        byte[] hdr = new byte[16];
        if (!await CvdtProtocol.ReadExactAsync(stream, hdr, ct).ConfigureAwait(false)) return false;
        ushort priority = BinaryPrimitives.ReadUInt16BigEndian(hdr.AsSpan(0, 2));
        long offset = BinaryPrimitives.ReadInt64BigEndian(hdr.AsSpan(2, 8));
        int length = BinaryPrimitives.ReadInt32BigEndian(hdr.AsSpan(10, 4));
        ushort pathLen = BinaryPrimitives.ReadUInt16BigEndian(hdr.AsSpan(14, 2));
        if (pathLen == 0 || pathLen > MaxPathBytes)
        {
            await SendErrorAsync(stream, writeLock, streamId, 0, priority, CovalFsError.Einval, ct).ConfigureAwait(false);
            return false;
        }
        byte[] pathBuf = new byte[pathLen];
        if (!await CvdtProtocol.ReadExactAsync(stream, pathBuf, ct).ConfigureAwait(false)) return false;
        string posixPath = ClipboardGuard.NormalizeSafePosixPath(Encoding.UTF8.GetString(pathBuf));

        // Non-blocking acquire so the main reader loop is NEVER blocked from processing CANCEL_REQ.
        if (!readConcurrency.Wait(0))
        {
            await SendErrorAsync(stream, writeLock, streamId, (ulong)Math.Max(0, offset), priority, CovalFsError.Ebusy, ct).ConfigureAwait(false);
            return true;
        }
        var doneTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        activeReadTasks[doneTcs.Task] = 1;
        _ = Task.Run(async () =>
        {
            PooledReadHandle? handle = null;
            try
            {
                string? physical = SingleSyncRootManager.ResolveWindowsPhysicalPath(posixPath);
                if (physical is null || !File.Exists(physical))
                {
                    await SendErrorAsync(stream, writeLock, streamId, (ulong)Math.Max(0, offset), priority, CovalFsError.Enoent, ct).ConfigureAwait(false);
                    return;
                }
                if (length <= 0 || length > MaxReadRequestBytes || offset < 0)
                {
                    await SendErrorAsync(stream, writeLock, streamId, 0, priority, CovalFsError.Einval, ct).ConfigureAwait(false);
                    return;
                }

                handle = AcquireReadHandle(readPool, physical);
                long remaining = length;
                long cursor = offset;
                byte[] chunkBuf = new byte[Math.Min(length, (int)DataChunkHeader.MaxChunkPayloadBytes)];

                while (remaining > 0)
                {
                    if (cancelledStreams.TryRemove(streamId, out _))
                    {
                        await SendChunkAsync(stream, writeLock, new DataChunkHeader(streamId, (ulong)cursor, priority, (ushort)DataChunkFlags.RstCancel, 0), ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
                        return;
                    }
                    int toRead = (int)Math.Min(remaining, chunkBuf.Length);
                    int read = handle.ReadAt(cursor, chunkBuf, toRead, out bool reachedEof);
                    bool isFinal = reachedEof || read == 0 || (remaining - read <= 0);
                    DataChunkFlags flags = isFinal ? DataChunkFlags.Fin : DataChunkFlags.None;
                    if (reachedEof) flags |= DataChunkFlags.Eof;
                    await SendChunkAsync(
                        stream,
                        writeLock,
                        new DataChunkHeader(streamId, (ulong)cursor, priority, (ushort)flags, (uint)read),
                        chunkBuf.AsMemory(0, read),
                        ct).ConfigureAwait(false);
                    cursor += read;
                    remaining -= read;
                    if (isFinal) break;
                }
            }
            catch (UnauthorizedAccessException)
            {
                await SendErrorAsync(stream, writeLock, streamId, (ulong)Math.Max(0, offset), priority, CovalFsError.Eacces, ct).ConfigureAwait(false);
            }
            catch (IOException)
            {
                await SendErrorAsync(stream, writeLock, streamId, (ulong)Math.Max(0, offset), priority, CovalFsError.Eio, ct).ConfigureAwait(false);
            }
            finally
            {
                handle?.Release();
                cancelledStreams.TryRemove(streamId, out _);
                activeReadTasks.TryRemove(doneTcs.Task, out _);
                doneTcs.TrySetResult();
                try { readConcurrency.Release(); } catch (Exception ex) { Trace.TraceWarning($"[CvdtDataServer] Read semaphore release failed: {ex.Message}"); }
            }
        }, CancellationToken.None);
        return true;
    }

    private static async Task<bool> HandleWriteReqAsync(
        Stream stream,
        uint streamId,
        SemaphoreSlim writeLock,
        ConcurrentDictionary<string, PooledReadHandle> readPool,
        ConcurrentDictionary<string, FileStream> writeHandles,
        CancellationToken ct)
    {
        byte[] hdr = new byte[16];
        if (!await CvdtProtocol.ReadExactAsync(stream, hdr, ct).ConfigureAwait(false)) return false;
        CvdtWriteFlags wFlags = (CvdtWriteFlags)BinaryPrimitives.ReadUInt16BigEndian(hdr.AsSpan(0, 2));
        long offset = BinaryPrimitives.ReadInt64BigEndian(hdr.AsSpan(2, 8));
        int dataLen = BinaryPrimitives.ReadInt32BigEndian(hdr.AsSpan(10, 4));
        ushort pathLen = BinaryPrimitives.ReadUInt16BigEndian(hdr.AsSpan(14, 2));
        if (dataLen < 0 || dataLen > DataChunkHeader.MaxChunkPayloadBytes || pathLen == 0 || pathLen > MaxPathBytes)
        {
            await SendErrorAsync(stream, writeLock, streamId, 0, 0, CovalFsError.Einval, ct).ConfigureAwait(false);
            return false; // Close connection immediately to prevent stream desync
        }
        byte[] pathBuf = new byte[pathLen];
        if (!await CvdtProtocol.ReadExactAsync(stream, pathBuf, ct).ConfigureAwait(false)) return false;
        byte[] dataBuf = new byte[dataLen];
        if (dataLen > 0 && !await CvdtProtocol.ReadExactAsync(stream, dataBuf, ct).ConfigureAwait(false)) return false;

        string posixPath = ClipboardGuard.NormalizeSafePosixPath(Encoding.UTF8.GetString(pathBuf));
        string? physical = SingleSyncRootManager.ResolveWindowsPhysicalPath(posixPath);
        if (physical is null || offset < 0)
        {
            await SendErrorAsync(stream, writeLock, streamId, 0, 0, CovalFsError.Einval, ct).ConfigureAwait(false);
            return true;
        }
        try
        {
            EvictReadHandle(readPool, physical);
            string? parent = Path.GetDirectoryName(physical);
            if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
            FileStream fs = GetOrOpenWriteHandle(writeHandles, physical);
            lock (fs)
            {
                if ((wFlags & CvdtWriteFlags.CreateTruncate) != 0 && offset == 0) fs.SetLength(0);
                fs.Seek(offset, SeekOrigin.Begin);
                if (dataLen > 0) fs.Write(dataBuf, 0, dataLen);
                if ((wFlags & CvdtWriteFlags.Flush) != 0) fs.Flush();
            }
            await SendChunkAsync(stream, writeLock, new DataChunkHeader(streamId, (ulong)offset, 0, (ushort)DataChunkFlags.Fin, 0), ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException)
        {
            await SendErrorAsync(stream, writeLock, streamId, (ulong)Math.Max(0, offset), 0, CovalFsError.Eacces, ct).ConfigureAwait(false);
        }
        catch (IOException)
        {
            await SendErrorAsync(stream, writeLock, streamId, (ulong)Math.Max(0, offset), 0, CovalFsError.Eio, ct).ConfigureAwait(false);
        }
        return true;
    }

    private static async Task<bool> HandleTruncateReqAsync(
        Stream stream,
        uint streamId,
        SemaphoreSlim writeLock,
        ConcurrentDictionary<string, PooledReadHandle> readPool,
        ConcurrentDictionary<string, FileStream> writeHandles,
        CancellationToken ct)
    {
        byte[] hdr = new byte[10];
        if (!await CvdtProtocol.ReadExactAsync(stream, hdr, ct).ConfigureAwait(false)) return false;
        long newSize = BinaryPrimitives.ReadInt64BigEndian(hdr.AsSpan(0, 8));
        ushort pathLen = BinaryPrimitives.ReadUInt16BigEndian(hdr.AsSpan(8, 2));
        if (pathLen == 0 || pathLen > MaxPathBytes)
        {
            await SendErrorAsync(stream, writeLock, streamId, 0, 0, CovalFsError.Einval, ct).ConfigureAwait(false);
            return false;
        }
        byte[] pathBuf = new byte[pathLen];
        if (!await CvdtProtocol.ReadExactAsync(stream, pathBuf, ct).ConfigureAwait(false)) return false;
        string? physical = SingleSyncRootManager.ResolveWindowsPhysicalPath(ClipboardGuard.NormalizeSafePosixPath(Encoding.UTF8.GetString(pathBuf)));
        if (physical is null || newSize < 0)
        {
            await SendErrorAsync(stream, writeLock, streamId, 0, 0, CovalFsError.Einval, ct).ConfigureAwait(false);
            return true;
        }
        try
        {
            EvictReadHandle(readPool, physical);
            FileStream fs = GetOrOpenWriteHandle(writeHandles, physical);
            lock (fs) { fs.SetLength(newSize); }
            await SendChunkAsync(stream, writeLock, new DataChunkHeader(streamId, (ulong)newSize, 0, (ushort)DataChunkFlags.Fin, 0), ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[CvdtDataServer] Truncate failed: {ex.GetType().Name} (0x{ex.HResult:X8})");
            await SendErrorAsync(stream, writeLock, streamId, 0, 0, CovalFsError.Eio, ct).ConfigureAwait(false);
        }
        return true;
    }

    private static async Task<bool> HandleFlushCloseReqAsync(
        Stream stream,
        uint streamId,
        SemaphoreSlim writeLock,
        ConcurrentDictionary<string, FileStream> writeHandles,
        CancellationToken ct)
    {
        byte[] lenBuf = new byte[2];
        if (!await CvdtProtocol.ReadExactAsync(stream, lenBuf, ct).ConfigureAwait(false)) return false;
        ushort pathLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
        if (pathLen == 0 || pathLen > MaxPathBytes)
        {
            await SendErrorAsync(stream, writeLock, streamId, 0, 0, CovalFsError.Einval, ct).ConfigureAwait(false);
            return false;
        }
        byte[] pathBuf = new byte[pathLen];
        if (!await CvdtProtocol.ReadExactAsync(stream, pathBuf, ct).ConfigureAwait(false)) return false;
        string? physical = SingleSyncRootManager.ResolveWindowsPhysicalPath(ClipboardGuard.NormalizeSafePosixPath(Encoding.UTF8.GetString(pathBuf)));
        if (physical is not null && writeHandles.TryRemove(physical, out FileStream? fs))
        {
            try { lock (fs) { fs.Flush(); } fs.Dispose(); } catch (Exception ex) { Trace.TraceWarning($"[CvdtDataServer] Flush-close dispose failed: {ex.GetType().Name} (0x{ex.HResult:X8})"); }
        }
        await SendChunkAsync(stream, writeLock, new DataChunkHeader(streamId, 0, 0, (ushort)DataChunkFlags.Fin, 0), ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
        return true;
    }

    private static PooledReadHandle AcquireReadHandle(ConcurrentDictionary<string, PooledReadHandle> pool, string physical)
    {
        long now = Environment.TickCount64;
        if (pool.Count >= MaxReadFdPool && !pool.ContainsKey(physical))
        {
            foreach (var kv in pool)
            {
                if (now - kv.Value.LastAccessMonoMs > ReadFdIdleTtlMs && pool.TryRemove(kv.Key, out var evicted))
                    evicted.Release();
            }
            while (pool.Count >= MaxReadFdPool)
            {
                var oldest = pool.OrderBy(kv => kv.Value.LastAccessMonoMs).FirstOrDefault();
                if (oldest.Key is null) break;
                if (pool.TryRemove(oldest.Key, out var evicted)) evicted.Release();
            }
        }
        while (true)
        {
            PooledReadHandle handle = pool.GetOrAdd(physical, p => new PooledReadHandle(p));
            if (handle.TryAddRef()) return handle;
            pool.TryRemove(new KeyValuePair<string, PooledReadHandle>(physical, handle));
        }
    }

    private static FileStream GetOrOpenWriteHandle(ConcurrentDictionary<string, FileStream> writeHandles, string physical)
    {
        if (writeHandles.Count >= MaxWriteFdPool && !writeHandles.ContainsKey(physical))
        {
            foreach (string key in writeHandles.Keys.Take(writeHandles.Count - MaxWriteFdPool + 1).ToList())
            {
                if (writeHandles.TryRemove(key, out FileStream? old))
                {
                    try { lock (old) { old.Flush(); } old.Dispose(); } catch (Exception ex) { Trace.TraceWarning($"[CvdtDataServer] Old write handle cleanup failed: {ex.GetType().Name} (0x{ex.HResult:X8})"); }
                }
            }
        }
        return writeHandles.GetOrAdd(physical, p =>
            new FileStream(p, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete));
    }

    private static void EvictReadHandle(ConcurrentDictionary<string, PooledReadHandle> pool, string physical)
    {
        if (pool.TryRemove(physical, out var h)) h.Release();
    }

    private static async Task SendErrorAsync(Stream stream, SemaphoreSlim writeLock, uint streamId, ulong offset, ushort priority, CovalFsError err, CancellationToken ct)
    {
        byte[] errBytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(errBytes, (uint)err);
        var hdr = new DataChunkHeader(streamId, offset, priority, (ushort)(DataChunkFlags.Err | DataChunkFlags.Fin), 4);
        await SendChunkAsync(stream, writeLock, hdr, errBytes, ct).ConfigureAwait(false);
    }

    private static async Task SendChunkAsync(Stream stream, SemaphoreSlim writeLock, DataChunkHeader header, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        byte[] hdrBuf = new byte[DataChunkHeader.SizeBytes];
        header.WriteTo(hdrBuf);
        await writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await stream.WriteAsync(hdrBuf, ct).ConfigureAwait(false);
            if (!payload.IsEmpty) await stream.WriteAsync(payload, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }
        finally { writeLock.Release(); }
    }

    private sealed class PooledReadHandle
    {
        private readonly FileStream _fs;
        private readonly object _lock = new();
        private int _refCount = 1; // Pool ownership counts as 1
        public long LastAccessMonoMs;

        public PooledReadHandle(string physical)
        {
            _fs = new FileStream(physical, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            LastAccessMonoMs = Environment.TickCount64;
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
                LastAccessMonoMs = Environment.TickCount64;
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
}
