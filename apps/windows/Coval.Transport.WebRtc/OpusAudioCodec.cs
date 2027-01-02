using System.Runtime.InteropServices;

namespace Coval.Transport.WebRtc;

/// <summary>
/// Managed, zero-reflection wrapper around native libopus (opus.dll) for 48 kHz 20ms
/// low-latency audio streaming with In-band FEC and packet-loss concealment (PLC).
/// </summary>
public static class OpusAudioCodec
{
    public const int DefaultSampleRate = 48_000;
    public const int DefaultChannels = 2;
    public const int DefaultFrameSamplesPerChannel = 960; // 20 ms at 48 kHz
    public const int DefaultBitrateBps = 64_000;
    public const int DefaultPacketLossPercent = 5;
    public const int MaxPacketBytes = 1276;

    private static readonly int[] ValidSampleRates = [8_000, 12_000, 16_000, 24_000, 48_000];

    public static bool TryLoadNativeLibrary()
    {
        if (!NativeLibrary.TryLoad("opus", out nint handle))
        {
            return false;
        }
        NativeLibrary.Free(handle);
        return true;
    }

    public static void ValidateParameters(int sampleRate, int channels, int frameSamplesPerChannel)
    {
        if (Array.IndexOf(ValidSampleRates, sampleRate) < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(sampleRate), "Unsupported Opus sample rate.");
        }
        if (channels is < 1 or > 2)
        {
            throw new ArgumentOutOfRangeException(nameof(channels), "Opus channels must be 1 or 2.");
        }
        if (frameSamplesPerChannel <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(frameSamplesPerChannel), "Frame size must be positive.");
        }
        // Opus allows 2.5, 5, 10, 20, 40, 60 ms frames (samples * 400 / sampleRate in {1,2,4,8,16,24}).
        int units = frameSamplesPerChannel * 400;
        if (units % sampleRate != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(frameSamplesPerChannel), "Unsupported Opus frame duration.");
        }
        int quarterMs10 = units / sampleRate;
        if (quarterMs10 is not (1 or 2 or 4 or 8 or 16 or 24))
        {
            throw new ArgumentOutOfRangeException(nameof(frameSamplesPerChannel), "Unsupported Opus frame duration.");
        }
    }

    public static int ExpectedInterleavedSamples(int frameSamplesPerChannel, int channels)
    {
        if (frameSamplesPerChannel <= 0) throw new ArgumentOutOfRangeException(nameof(frameSamplesPerChannel));
        if (channels is < 1 or > 2) throw new ArgumentOutOfRangeException(nameof(channels));
        return checked(frameSamplesPerChannel * channels);
    }
}

public sealed class OpusEncoderSession : IDisposable
{
    private readonly object _sync = new();
    private nint _handle;
    private bool _disposed;

    public int SampleRate { get; }
    public int Channels { get; }
    public int FrameSamplesPerChannel { get; }

    public OpusEncoderSession(
        int sampleRate = OpusAudioCodec.DefaultSampleRate,
        int channels = OpusAudioCodec.DefaultChannels,
        int frameSamplesPerChannel = OpusAudioCodec.DefaultFrameSamplesPerChannel,
        int bitrateBps = OpusAudioCodec.DefaultBitrateBps,
        bool enableInbandFec = true,
        int expectedPacketLossPercent = OpusAudioCodec.DefaultPacketLossPercent)
    {
        OpusAudioCodec.ValidateParameters(sampleRate, channels, frameSamplesPerChannel);
        if (bitrateBps is < 6_000 or > 510_000)
        {
            throw new ArgumentOutOfRangeException(nameof(bitrateBps));
        }
        if (expectedPacketLossPercent is < 0 or > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(expectedPacketLossPercent));
        }

        nint handle = OpusNative.OpusEncoderCreate(sampleRate, channels, OpusNative.ApplicationRestrictedLowDelay, out int err);
        if (handle == 0 || err != OpusNative.OpusOk)
        {
            if (handle != 0) OpusNative.OpusEncoderDestroy(handle);
            GC.SuppressFinalize(this);
            throw new InvalidOperationException($"opus_encoder_create failed with error {err}.");
        }

        try
        {
            ApplyEncoderCtl(handle, OpusNative.SetBitrateRequest, bitrateBps, "SET_BITRATE");
            ApplyEncoderCtl(handle, OpusNative.SetInbandFecRequest, enableInbandFec ? 1 : 0, "SET_INBAND_FEC");
            ApplyEncoderCtl(handle, OpusNative.SetPacketLossPercRequest, expectedPacketLossPercent, "SET_PACKET_LOSS_PERC");
            ApplyEncoderCtl(handle, OpusNative.SetComplexityRequest, 6, "SET_COMPLEXITY");
        }
        catch
        {
            OpusNative.OpusEncoderDestroy(handle);
            GC.SuppressFinalize(this);
            throw;
        }

        _handle = handle;
        SampleRate = sampleRate;
        Channels = channels;
        FrameSamplesPerChannel = frameSamplesPerChannel;
    }

    private static void ApplyEncoderCtl(nint handle, int request, int value, string name)
    {
        int rc = OpusNative.OpusEncoderCtlInt(handle, request, value);
        if (rc != OpusNative.OpusOk)
        {
            throw new InvalidOperationException($"opus_encoder_ctl({name}) failed with error {rc}.");
        }
    }

    public unsafe int Encode(ReadOnlySpan<short> pcmInterleaved, Span<byte> outputBuffer)
    {
        int expectedSamples = OpusAudioCodec.ExpectedInterleavedSamples(FrameSamplesPerChannel, Channels);
        if (pcmInterleaved.Length < expectedSamples)
        {
            throw new ArgumentException($"Expected at least {expectedSamples} PCM16 samples.", nameof(pcmInterleaved));
        }
        if (outputBuffer.IsEmpty)
        {
            throw new ArgumentException("Output buffer cannot be empty.", nameof(outputBuffer));
        }

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed || _handle == 0, this);
            fixed (short* pcmPtr = pcmInterleaved)
            fixed (byte* outPtr = outputBuffer)
            {
                int encoded = OpusNative.OpusEncode(_handle, (nint)pcmPtr, FrameSamplesPerChannel, (nint)outPtr, outputBuffer.Length);
                if (encoded < 0)
                {
                    throw new InvalidOperationException($"opus_encode failed with error {encoded}.");
                }
                return encoded;
            }
        }
    }

    public void Dispose()
    {
        DisposeCore();
        GC.SuppressFinalize(this);
    }

    ~OpusEncoderSession() => DisposeCore();

    private void DisposeCore()
    {
        nint h;
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            h = _handle;
            _handle = 0;
        }
        if (h != 0) OpusNative.OpusEncoderDestroy(h);
    }
}

public sealed class OpusDecoderSession : IDisposable
{
    private readonly object _sync = new();
    private nint _handle;
    private bool _disposed;

    public int SampleRate { get; }
    public int Channels { get; }
    public int FrameSamplesPerChannel { get; }

    public OpusDecoderSession(
        int sampleRate = OpusAudioCodec.DefaultSampleRate,
        int channels = OpusAudioCodec.DefaultChannels,
        int frameSamplesPerChannel = OpusAudioCodec.DefaultFrameSamplesPerChannel)
    {
        OpusAudioCodec.ValidateParameters(sampleRate, channels, frameSamplesPerChannel);
        nint handle = OpusNative.OpusDecoderCreate(sampleRate, channels, out int err);
        if (handle == 0 || err != OpusNative.OpusOk)
        {
            if (handle != 0) OpusNative.OpusDecoderDestroy(handle);
            GC.SuppressFinalize(this);
            throw new InvalidOperationException($"opus_decoder_create failed with error {err}.");
        }

        _handle = handle;
        SampleRate = sampleRate;
        Channels = channels;
        FrameSamplesPerChannel = frameSamplesPerChannel;
    }

    public unsafe int Decode(ReadOnlySpan<byte> encodedPacket, Span<short> pcmOutInterleaved, bool decodeFec = false)
    {
        int expectedSamples = OpusAudioCodec.ExpectedInterleavedSamples(FrameSamplesPerChannel, Channels);
        if (pcmOutInterleaved.Length < expectedSamples)
        {
            throw new ArgumentException($"Expected at least {expectedSamples} PCM16 output samples.", nameof(pcmOutInterleaved));
        }

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed || _handle == 0, this);
            fixed (short* outPtr = pcmOutInterleaved)
            {
                int decodedPerCh;
                if (encodedPacket.IsEmpty)
                {
                    // Packet-loss concealment (PLC): pass NULL data pointer and len=0.
                    decodedPerCh = OpusNative.OpusDecode(_handle, 0, 0, (nint)outPtr, FrameSamplesPerChannel, 0);
                }
                else
                {
                    fixed (byte* inPtr = encodedPacket)
                    {
                        decodedPerCh = OpusNative.OpusDecode(
                            _handle, (nint)inPtr, encodedPacket.Length, (nint)outPtr, FrameSamplesPerChannel, decodeFec ? 1 : 0);
                    }
                }

                if (decodedPerCh < 0)
                {
                    throw new InvalidOperationException($"opus_decode failed with error {decodedPerCh}.");
                }
                return decodedPerCh;
            }
        }
    }

    public void Dispose()
    {
        DisposeCore();
        GC.SuppressFinalize(this);
    }

    ~OpusDecoderSession() => DisposeCore();

    private void DisposeCore()
    {
        nint h;
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            h = _handle;
            _handle = 0;
        }
        if (h != 0) OpusNative.OpusDecoderDestroy(h);
    }
}
