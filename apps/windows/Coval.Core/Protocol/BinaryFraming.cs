using System.Buffers.Binary;

namespace Coval.Core.Protocol;

public readonly record struct DataChunkHeader(
    uint StreamId,
    ulong Offset,
    ushort Priority,
    ushort Flags,
    uint PayloadLen)
{
    public const int SizeBytes = 20;
    public const uint MaxChunkPayloadBytes = 262_144;
    public const uint WanMediaActiveLowWatermarkBytes = 32_768;

    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < SizeBytes)
        {
            throw new ArgumentException("Destination buffer smaller than 20-byte DataChunkHeader.");
        }
        if (PayloadLen > MaxChunkPayloadBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(PayloadLen), "Chunk exceeds 256 KiB ceiling.");
        }

        BinaryPrimitives.WriteUInt32BigEndian(destination[0..4], StreamId);
        BinaryPrimitives.WriteUInt64BigEndian(destination[4..12], Offset);
        BinaryPrimitives.WriteUInt16BigEndian(destination[12..14], Priority);
        BinaryPrimitives.WriteUInt16BigEndian(destination[14..16], Flags);
        BinaryPrimitives.WriteUInt32BigEndian(destination[16..20], PayloadLen);
    }

    public static DataChunkHeader ReadFrom(ReadOnlySpan<byte> source)
    {
        if (source.Length < SizeBytes)
        {
            throw new ArgumentException("Source buffer smaller than 20-byte DataChunkHeader.");
        }
        uint payloadLen = BinaryPrimitives.ReadUInt32BigEndian(source[16..20]);
        if (payloadLen > MaxChunkPayloadBytes)
        {
            throw new InvalidDataException($"Invalid DataChunkHeader payload length {payloadLen}.");
        }
        return new DataChunkHeader(
            BinaryPrimitives.ReadUInt32BigEndian(source[0..4]),
            BinaryPrimitives.ReadUInt64BigEndian(source[4..12]),
            BinaryPrimitives.ReadUInt16BigEndian(source[12..14]),
            BinaryPrimitives.ReadUInt16BigEndian(source[14..16]),
            payloadLen);
    }
}

public readonly record struct MediaFragmentHeader(
    byte StreamEpoch,
    uint FrameId,
    ushort FragIdx,
    ushort FragTotal,
    byte Flags,
    long CaptureMonoUs)
{
    public const int SizeBytes = 18;
    public const int MaxFragmentPayloadBytes = 16_384;

    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < SizeBytes)
        {
            throw new ArgumentException("Destination buffer smaller than 18-byte MediaFragmentHeader.");
        }
        if (FragTotal == 0 || FragIdx >= FragTotal)
        {
            throw new ArgumentOutOfRangeException(nameof(FragIdx), "Invalid fragment index/total.");
        }

        destination[0] = StreamEpoch;
        BinaryPrimitives.WriteUInt32BigEndian(destination[1..5], FrameId);
        BinaryPrimitives.WriteUInt16BigEndian(destination[5..7], FragIdx);
        BinaryPrimitives.WriteUInt16BigEndian(destination[7..9], FragTotal);
        destination[9] = Flags;
        BinaryPrimitives.WriteInt64BigEndian(destination[10..18], CaptureMonoUs);
    }

    public static MediaFragmentHeader ReadFrom(ReadOnlySpan<byte> source)
    {
        if (source.Length < SizeBytes)
        {
            throw new ArgumentException("Source buffer smaller than 18-byte MediaFragmentHeader.");
        }
        ushort fragIdx = BinaryPrimitives.ReadUInt16BigEndian(source[5..7]);
        ushort fragTotal = BinaryPrimitives.ReadUInt16BigEndian(source[7..9]);
        if (fragTotal == 0 || fragIdx >= fragTotal)
        {
            throw new InvalidDataException("Corrupt MediaFragmentHeader fragment bounds.");
        }
        return new MediaFragmentHeader(
            source[0],
            BinaryPrimitives.ReadUInt32BigEndian(source[1..5]),
            fragIdx,
            fragTotal,
            source[9],
            BinaryPrimitives.ReadInt64BigEndian(source[10..18]));
    }
}
