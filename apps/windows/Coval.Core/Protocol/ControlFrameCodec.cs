using System.Buffers.Binary;
using System.Text.Json;

namespace Coval.Core.Protocol;

public static class ControlFrameCodec
{
    public const int LengthPrefixBytes = 4;
    public const int MaxPayloadBytes = 8 * 1024 * 1024;

    public static byte[] Encode(ControlEnvelope envelope)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(envelope, CovalJsonContext.Default.ControlEnvelope);
        if (json.Length > MaxPayloadBytes)
        {
            throw new InvalidDataException($"ControlEnvelope exceeds max size ({json.Length} > {MaxPayloadBytes}).");
        }

        byte[] frame = new byte[LengthPrefixBytes + json.Length];
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(0, LengthPrefixBytes), (uint)json.Length);
        json.CopyTo(frame.AsSpan(LengthPrefixBytes));
        return frame;
    }

    public static async Task WriteFrameAsync(
        Stream stream,
        ControlEnvelope envelope,
        CancellationToken cancellationToken = default)
    {
        byte[] frame = Encode(envelope);
        await stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async Task<ControlEnvelope?> ReadFrameAsync(
        Stream stream,
        CancellationToken cancellationToken = default)
    {
        byte[] lenBuf = new byte[LengthPrefixBytes];
        bool hasHeader = await ReadExactOrEofAsync(stream, lenBuf, cancellationToken).ConfigureAwait(false);
        if (!hasHeader)
        {
            return null;
        }

        uint payloadLen = BinaryPrimitives.ReadUInt32BigEndian(lenBuf);
        if (payloadLen == 0 || payloadLen > MaxPayloadBytes)
        {
            throw new InvalidDataException($"Invalid ControlEnvelope frame length: {payloadLen}.");
        }

        byte[] payload = new byte[payloadLen];
        bool hasBody = await ReadExactOrEofAsync(stream, payload, cancellationToken).ConfigureAwait(false);
        if (!hasBody)
        {
            throw new EndOfStreamException("Unexpected EOF while reading ControlEnvelope payload.");
        }

        return JsonSerializer.Deserialize(payload, CovalJsonContext.Default.ControlEnvelope)
            ?? throw new InvalidDataException("ControlEnvelope deserialized to null.");
    }

    private static async Task<bool> ReadExactOrEofAsync(
        Stream stream,
        byte[] buffer,
        CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return offset == 0 ? false : throw new EndOfStreamException("Truncated control frame.");
            }
            offset += read;
        }
        return true;
    }
}
