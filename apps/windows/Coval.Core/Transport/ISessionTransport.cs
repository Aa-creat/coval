using Coval.Core.Protocol;

namespace Coval.Core.Transport;

public static class DataChunkStreamCodec
{
    public static async Task WriteChunkAsync(
        Stream stream,
        DataChunkHeader header,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken = default)
    {
        if (payload.Length != header.PayloadLen)
        {
            throw new ArgumentException("Payload length mismatch.");
        }
        byte[] headerBuf = new byte[DataChunkHeader.SizeBytes];
        header.WriteTo(headerBuf);
        await stream.WriteAsync(headerBuf, cancellationToken).ConfigureAwait(false);
        if (!payload.IsEmpty)
        {
            await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        }
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async Task<QueuedChunk?> ReadChunkAsync(
        Stream stream,
        CancellationToken cancellationToken = default)
    {
        byte[] headerBuf = new byte[DataChunkHeader.SizeBytes];
        int read = await ReadExactOrEofAsync(stream, headerBuf, cancellationToken).ConfigureAwait(false);
        if (read == 0)
        {
            return null;
        }

        DataChunkHeader header = DataChunkHeader.ReadFrom(headerBuf);
        byte[] payload = new byte[header.PayloadLen];
        if (header.PayloadLen > 0)
        {
            int bodyRead = await ReadExactOrEofAsync(stream, payload, cancellationToken).ConfigureAwait(false);
            if (bodyRead < payload.Length)
            {
                throw new EndOfStreamException("Truncated data chunk payload.");
            }
        }
        return new QueuedChunk(header, payload);
    }

    private static async Task<int> ReadExactOrEofAsync(
        Stream stream,
        byte[] buffer,
        CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(offset), cancellationToken).ConfigureAwait(false);
            if (n == 0)
            {
                return offset == 0 ? 0 : throw new EndOfStreamException("Unexpected EOF mid-frame.");
            }
            offset += n;
        }
        return offset;
    }
}
