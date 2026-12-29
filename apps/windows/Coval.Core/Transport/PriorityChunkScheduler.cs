using Coval.Core.Protocol;

namespace Coval.Core.Transport;

public static class ChunkPriority
{
    public const ushort High = 0;
    public const ushort Normal = 100;
    public const ushort Bulk = 200;
}

public static class ChunkFlags
{
    public const ushort None = 0x0000;
    public const ushort Fin = 0x0001;
    public const ushort RstCancel = 0x0002;
    public const ushort Err = 0x0004;
    public const ushort Resume = 0x0008;
    public const ushort Eof = 0x0010;
}

public sealed record QueuedChunk(DataChunkHeader Header, ReadOnlyMemory<byte> Payload);

public sealed class PriorityChunkScheduler
{
    private readonly object _gate = new();
    private readonly PriorityQueue<QueuedChunk, (ushort Priority, long Sequence)> _queue = new();
    private long _sequence;

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _queue.Count;
            }
        }
    }

    public void Enqueue(DataChunkHeader header, ReadOnlyMemory<byte> payload)
    {
        if (payload.Length != header.PayloadLen)
        {
            throw new ArgumentException("Payload length does not match DataChunkHeader.PayloadLen.");
        }
        if (header.PayloadLen > DataChunkHeader.MaxChunkPayloadBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(header), "Chunk exceeds 256 KiB ceiling.");
        }

        lock (_gate)
        {
            long seq = ++_sequence;
            _queue.Enqueue(new QueuedChunk(header, payload), (header.Priority, seq));
        }
    }

    public bool TryDequeue(out QueuedChunk? chunk)
    {
        lock (_gate)
        {
            return _queue.TryDequeue(out chunk, out _);
        }
    }
}
