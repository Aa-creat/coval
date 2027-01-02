using System.Buffers.Binary;

namespace Coval.Core.Media;

public readonly record struct CvmdVideoFrame(
    byte Flags,
    int Width,
    int Height,
    long CaptureMonoUs,
    byte[] Payload);

/// <summary>
/// Same-port "CVMD" binary media stream framing over mTLS (port 47820).
/// Frame layout: [4B payloadLen BE][1B flags][2B width BE][2B height BE][8B captureMonoUs BE][payload].
/// </summary>
public static class CvmdStreamProtocol
{
    public const int FrameHeaderBytes = 17;
    public const int MaxFramePayloadBytes = 4 * 1024 * 1024;
    public const byte CodecMask = 0x30;
    public const byte CodecH264 = 0x00;
    public const byte CodecHevc = 0x10;
    public const byte CodecAv1 = 0x20;
    public const byte FlagAudioPcm = 0x80;
    public const byte FlagAudioOpus = 0x08;
    public const byte FlagVirtualCamNv12 = 0x40;
    public const byte FlagVirtualMicPcm = 0x04;
    public static readonly byte[] MagicBytes = "CVMD"u8.ToArray();

    public static byte GetCodecFlag(byte flags) => (byte)(flags & CodecMask);

    public static bool IsAudioFrame(byte flags) => (flags & (FlagAudioPcm | FlagAudioOpus)) != 0;

    public static bool IsAudioOpusFrame(byte flags) => (flags & FlagAudioOpus) != 0;

    public static bool IsAudioPcmFrame(byte flags) => (flags & FlagAudioPcm) != 0 && (flags & FlagAudioOpus) == 0;

    public static bool IsVirtualCamFrame(byte flags) => (flags & FlagVirtualCamNv12) != 0;

    public static bool IsVirtualMicFrame(byte flags) => (flags & FlagVirtualMicPcm) != 0;

    public static CvmdVideoFrame CreateAudioPcmFrame(int sampleRate, int channels, long captureMonoUs, byte[] pcm16Bytes) =>
        new(
            FlagAudioPcm,
            Math.Clamp(sampleRate, 8000, 65535),
            Math.Clamp(channels, 1, 2),
            captureMonoUs,
            pcm16Bytes);

    public static CvmdVideoFrame CreateAudioOpusFrame(int sampleRate, int channels, long captureMonoUs, byte[] opusPacketBytes) =>
        new(
            FlagAudioOpus,
            Math.Clamp(sampleRate, 8000, 65535),
            Math.Clamp(channels, 1, 2),
            captureMonoUs,
            opusPacketBytes);

    public static CvmdVideoFrame CreateVirtualCamNv12Frame(int width, int height, long captureMonoUs, byte[] nv12Bytes) =>
        new(
            FlagVirtualCamNv12,
            Math.Clamp(width, 2, ushort.MaxValue),
            Math.Clamp(height, 2, ushort.MaxValue),
            captureMonoUs,
            nv12Bytes);

    public static bool IsCvmdMagic(ReadOnlySpan<byte> first4) =>
        first4.Length == 4
        && first4[0] == (byte)'C'
        && first4[1] == (byte)'V'
        && first4[2] == (byte)'M'
        && first4[3] == (byte)'D';

    public static async Task WriteFrameAsync(Stream stream, CvmdVideoFrame frame, CancellationToken ct)
    {
        if (frame.Payload.Length > MaxFramePayloadBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(frame), "CVMD frame exceeds 4 MiB ceiling.");
        }
        byte[] hdr = new byte[FrameHeaderBytes];
        BinaryPrimitives.WriteInt32BigEndian(hdr.AsSpan(0, 4), frame.Payload.Length);
        hdr[4] = frame.Flags;
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(5, 2), (ushort)Math.Clamp(frame.Width, 0, ushort.MaxValue));
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(7, 2), (ushort)Math.Clamp(frame.Height, 0, ushort.MaxValue));
        BinaryPrimitives.WriteInt64BigEndian(hdr.AsSpan(9, 8), frame.CaptureMonoUs);
        await stream.WriteAsync(hdr, ct).ConfigureAwait(false);
        if (frame.Payload.Length > 0)
        {
            await stream.WriteAsync(frame.Payload, ct).ConfigureAwait(false);
        }
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    public static async Task<CvmdVideoFrame?> ReadFrameAsync(Stream stream, CancellationToken ct)
    {
        byte[] hdr = new byte[FrameHeaderBytes];
        if (!await ReadExactAsync(stream, hdr, ct).ConfigureAwait(false)) return null;

        int payloadLen = BinaryPrimitives.ReadInt32BigEndian(hdr.AsSpan(0, 4));
        if (payloadLen < 0 || payloadLen > MaxFramePayloadBytes) return null;

        byte flags = hdr[4];
        int width = BinaryPrimitives.ReadUInt16BigEndian(hdr.AsSpan(5, 2));
        int height = BinaryPrimitives.ReadUInt16BigEndian(hdr.AsSpan(7, 2));
        long captureUs = BinaryPrimitives.ReadInt64BigEndian(hdr.AsSpan(9, 8));

        byte[] payload = payloadLen == 0 ? [] : new byte[payloadLen];
        if (payloadLen > 0 && !await ReadExactAsync(stream, payload, ct).ConfigureAwait(false))
        {
            return null;
        }
        return new CvmdVideoFrame(flags, width, height, captureUs, payload);
    }

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(read, buffer.Length - read), ct).ConfigureAwait(false);
            if (n <= 0) return false;
            read += n;
        }
        return true;
    }
}
