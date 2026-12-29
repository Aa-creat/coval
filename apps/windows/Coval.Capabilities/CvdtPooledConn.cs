using System.Buffers.Binary;
using System.Collections.Concurrent;
using Coval.Core.Protocol;
using Coval.Core.Transport;
using Coval.Core.Vfs;

namespace Coval.Capabilities;

internal sealed class CvdtPooledConn : IDisposable
{
    private const long MaxStreamBufferBytes = 16L * 1024L * 1024L;
    private readonly LanTlsSessionTransport _transport;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly ConcurrentDictionary<uint, PendingStream> _pending = new();
    private readonly CancellationTokenSource _cts = new();
    private volatile bool _alive = true;
    private volatile bool _retiring;
    private int _disposed;

    public bool IsAlive => _alive && !_retiring && _transport.IsConnected;
    public int InflightCount => _pending.Count;
    public long LastUsedMonoMs = Environment.TickCount64;

    public CvdtPooledConn(LanTlsSessionTransport transport)
    {
        _transport = transport;
        _ = Task.Run(ReadLoopAsync);
    }

    public async Task<CvdtReadResult> ExecuteStreamAsync(uint streamId, byte[] reqFrame, CancellationToken ct)
    {
        LastUsedMonoMs = Environment.TickCount64;
        var pending = new PendingStream();
        _pending[streamId] = pending;
        try
        {
            await _writeLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await _transport.RawStream.WriteAsync(reqFrame, ct).ConfigureAwait(false);
                await _transport.RawStream.FlushAsync(ct).ConfigureAwait(false);
            }
            finally { _writeLock.Release(); }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _cts.Token);
            timeoutCts.CancelAfter(8_000);
            await using var reg = timeoutCts.Token.Register(() =>
            {
                CovalFsError err = ct.IsCancellationRequested
                    ? CovalFsError.Eio
                    : (_cts.IsCancellationRequested ? CovalFsError.Estale : CovalFsError.Etimedout);
                if (pending.Tcs.TrySetResult(new CvdtReadResult(false, err, [], true)) && !_cts.IsCancellationRequested)
                {
                    _ = SendCancelAsync(streamId);
                }
            });
            return await pending.Tcs.Task.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return new CvdtReadResult(false, CovalFsError.Eio, [], true);
        }
        catch
        {
            _alive = false;
            return new CvdtReadResult(false, CovalFsError.Estale, [], true);
        }
        finally
        {
            _pending.TryRemove(streamId, out _);
            LastUsedMonoMs = Environment.TickCount64;
            if (_retiring && _pending.IsEmpty) Dispose();
        }
    }

    public async Task SendCancelAsync(uint streamId)
    {
        if (!_alive) return;
        _pending.TryRemove(streamId, out var p);
        p?.Tcs.TrySetResult(new CvdtReadResult(false, CovalFsError.Eio, [], true));
        try
        {
            await _writeLock.WaitAsync().ConfigureAwait(false);
            try
            {
                await _transport.RawStream.WriteAsync(CvdtProtocol.BuildCancelReq(streamId)).ConfigureAwait(false);
                await _transport.RawStream.FlushAsync().ConfigureAwait(false);
            }
            finally { _writeLock.Release(); }
        }
        catch { }
    }

    private async Task ReadLoopAsync()
    {
        byte[] hdrBuf = new byte[DataChunkHeader.SizeBytes];
        try
        {
            while (!_cts.IsCancellationRequested && _alive)
            {
                if (!await CvdtProtocol.ReadExactAsync(_transport.RawStream, hdrBuf, _cts.Token).ConfigureAwait(false))
                    break;
                DataChunkHeader hdr = DataChunkHeader.ReadFrom(hdrBuf);
                if (hdr.PayloadLen > DataChunkHeader.MaxChunkPayloadBytes)
                    break;
                int len = (int)hdr.PayloadLen;

                // Drain unknown/cancelled stream payloads cleanly without breaking framing.
                if (!_pending.TryGetValue(hdr.StreamId, out PendingStream? pending))
                {
                    if (len > 0) await CvdtProtocol.DiscardExactAsync(_transport.RawStream, len, _cts.Token).ConfigureAwait(false);
                    continue;
                }

                byte[] payload = len > 0 ? new byte[len] : [];
                if (len > 0 && !await CvdtProtocol.ReadExactAsync(_transport.RawStream, payload, _cts.Token).ConfigureAwait(false))
                    break;

                var flags = (DataChunkFlags)hdr.Flags;
                if ((flags & DataChunkFlags.Err) != 0)
                {
                    CovalFsError err = payload.Length >= 4 ? (CovalFsError)BinaryPrimitives.ReadUInt32BigEndian(payload) : CovalFsError.Eio;
                    pending.Tcs.TrySetResult(new CvdtReadResult(false, err, [], true));
                }
                else if ((flags & DataChunkFlags.RstCancel) != 0)
                {
                    pending.Tcs.TrySetResult(new CvdtReadResult(false, CovalFsError.Eio, [], true));
                }
                else
                {
                    if ((flags & DataChunkFlags.Fin) != 0 && pending.Buffer.Length == 0)
                    {
                        bool isEof = (flags & DataChunkFlags.Eof) != 0 || len == 0;
                        pending.Tcs.TrySetResult(new CvdtReadResult(true, CovalFsError.Ok, payload, isEof));
                    }
                    else
                    {
                        if (len > 0)
                        {
                            if (pending.Buffer.Length + len > MaxStreamBufferBytes) break;
                            pending.Buffer.Write(payload, 0, len);
                        }
                        if ((flags & DataChunkFlags.Fin) != 0)
                        {
                            bool isEof = (flags & DataChunkFlags.Eof) != 0 || len == 0;
                            byte[] assembled = pending.Buffer.ToArray();
                            pending.DisposeBuffer();
                            pending.Tcs.TrySetResult(new CvdtReadResult(true, CovalFsError.Ok, assembled, isEof));
                        }
                    }
                }
            }
        }
        catch { }
        finally
        {
            _alive = false;
            foreach (var kv in _pending)
            {
                kv.Value.DisposeBuffer();
                kv.Value.Tcs.TrySetResult(new CvdtReadResult(false, CovalFsError.Estale, [], true));
            }
            _pending.Clear();
        }
    }

    public void Retire()
    {
        _retiring = true;
        if (_pending.IsEmpty) Dispose();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _alive = false;
        try { _cts.Cancel(); } catch { }
        _ = _transport.DisposeAsync();
    }

    private sealed class PendingStream
    {
        public MemoryStream Buffer { get; } = new();
        public TaskCompletionSource<CvdtReadResult> Tcs { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void DisposeBuffer() { try { Buffer.Dispose(); } catch { } }
    }
}
