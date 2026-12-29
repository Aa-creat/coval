using System.Buffers.Binary;

namespace Coval.Core.Media;

/// <summary>
/// Shared-memory NV12 ring protocol shared between Session 1 Coval.App and Session 0 Coval.VirtualCamSource.dll.
/// Layout (64 bytes, little-endian):
/// [0..4]   magic ("CVCM" = 0x4356434D)
/// [4..8]   version (1)
/// [8..12]  width (even)
/// [12..16] height (even)
/// [16..20] slotCount (3)
/// [20..24] slotStrideBytes (width * height * 3 / 2)
/// [24..32] writeSequence (int64 monotonic)
/// [32..40] captureMonoUs (int64 monotonic)
/// [40..44] activeSlotIndex (0..slotCount-1)
/// [44..48] flags (0x01 = active, 0x02 = stopped)
/// [48..64] reserved zero padding
/// </summary>
public static class VirtualCamRingProtocol
{
    public const uint Magic = 0x4356434Du;
    public const uint Version = 1u;
    public const int HeaderSizeBytes = 64;
    public const int SlotCount = 3;
    public const uint FlagActive = 0x01u;
    public const uint FlagStopped = 0x02u;

    public static int ComputeNv12FrameBytes(int width, int height)
    {
        if (width <= 0 || height <= 0 || (width & 1) != 0 || (height & 1) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(width), "NV12 dimensions must be positive even integers.");
        }
        return checked(width * height * 3 / 2);
    }

    public static int ComputeTotalRingBytes(int width, int height) =>
        checked(HeaderSizeBytes + SlotCount * ComputeNv12FrameBytes(width, height));

    public static void InitializeHeader(Span<byte> ringBuffer, int width, int height)
    {
        int stride = ComputeNv12FrameBytes(width, height);
        int total = HeaderSizeBytes + SlotCount * stride;
        if (ringBuffer.Length < total) throw new ArgumentException("Ring buffer too small.", nameof(ringBuffer));

        ringBuffer[..HeaderSizeBytes].Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(ringBuffer[0..4], Magic);
        BinaryPrimitives.WriteUInt32LittleEndian(ringBuffer[4..8], Version);
        BinaryPrimitives.WriteUInt32LittleEndian(ringBuffer[8..12], (uint)width);
        BinaryPrimitives.WriteUInt32LittleEndian(ringBuffer[12..16], (uint)height);
        BinaryPrimitives.WriteUInt32LittleEndian(ringBuffer[16..20], SlotCount);
        BinaryPrimitives.WriteUInt32LittleEndian(ringBuffer[20..24], (uint)stride);
        BinaryPrimitives.WriteUInt32LittleEndian(ringBuffer[44..48], FlagActive);
    }

    public static long WriteNv12Frame(
        Span<byte> ringBuffer,
        ReadOnlySpan<byte> nv12Frame,
        int width,
        int height,
        long captureMonoUs,
        long previousSequence)
    {
        int stride = ComputeNv12FrameBytes(width, height);
        if (nv12Frame.Length != stride)
        {
            throw new ArgumentException($"Expected {stride} NV12 bytes, got {nv12Frame.Length}.", nameof(nv12Frame));
        }
        long nextSeq = previousSequence + 1;
        int slot = (int)(nextSeq % SlotCount);
        int offset = HeaderSizeBytes + slot * stride;
        nv12Frame.CopyTo(ringBuffer.Slice(offset, stride));

        BinaryPrimitives.WriteInt64LittleEndian(ringBuffer[32..40], captureMonoUs);
        BinaryPrimitives.WriteUInt32LittleEndian(ringBuffer[40..44], (uint)slot);
        BinaryPrimitives.WriteUInt32LittleEndian(ringBuffer[44..48], FlagActive);
        Thread.MemoryBarrier();
        BinaryPrimitives.WriteInt64LittleEndian(ringBuffer[24..32], nextSeq);
        return nextSeq;
    }

    public static bool TryReadLatestNv12Frame(
        ReadOnlySpan<byte> ringBuffer,
        Span<byte> destination,
        out long sequence,
        out long captureMonoUs)
    {
        sequence = 0;
        captureMonoUs = 0;
        if (ringBuffer.Length < HeaderSizeBytes) return false;
        if (BinaryPrimitives.ReadUInt32LittleEndian(ringBuffer[0..4]) != Magic) return false;
        if (BinaryPrimitives.ReadUInt32LittleEndian(ringBuffer[4..8]) != Version) return false;

        long seq1 = BinaryPrimitives.ReadInt64LittleEndian(ringBuffer[24..32]);
        Thread.MemoryBarrier();
        if (seq1 <= 0) return false;
        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(ringBuffer[44..48]);
        if ((flags & FlagStopped) != 0 || (flags & FlagActive) == 0) return false;

        long ts = BinaryPrimitives.ReadInt64LittleEndian(ringBuffer[32..40]);
        uint slotCount = BinaryPrimitives.ReadUInt32LittleEndian(ringBuffer[16..20]);
        uint stride = BinaryPrimitives.ReadUInt32LittleEndian(ringBuffer[20..24]);
        uint slot = BinaryPrimitives.ReadUInt32LittleEndian(ringBuffer[40..44]);
        if (slotCount == 0 || slot >= slotCount || stride == 0 || stride > int.MaxValue || destination.Length < (int)stride) return false;

        long offset = HeaderSizeBytes + (long)slot * stride;
        if (offset < HeaderSizeBytes || offset + stride > ringBuffer.Length) return false;

        ringBuffer.Slice((int)offset, (int)stride).CopyTo(destination[..(int)stride]);
        Thread.MemoryBarrier();
        long seq2 = BinaryPrimitives.ReadInt64LittleEndian(ringBuffer[24..32]);
        if (seq2 != seq1) return false;
        captureMonoUs = ts;
        sequence = seq1;
        return true;
    }
}
