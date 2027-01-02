using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Coval.Transport.WebRtc;

/// <summary>
/// Byte-oriented Opus encoder for 20ms PCM16 CVMD audio chunks with graceful fallback
/// when native opus.dll is unavailable on the host.
/// </summary>
public sealed class CvmdAudioOpusEncoder : IDisposable
{
    private readonly OpusEncoderSession _encoder;
    private readonly byte[] _scratch = new byte[OpusAudioCodec.MaxPacketBytes];
    private readonly int _expectedPcmBytes;
    private readonly object _sync = new();
    private bool _disposed;

    public int SampleRate => _encoder.SampleRate;
    public int Channels => _encoder.Channels;
    public int ExpectedPcmBytes => _expectedPcmBytes;

    private CvmdAudioOpusEncoder(OpusEncoderSession encoder)
    {
        _encoder = encoder;
        _expectedPcmBytes = OpusAudioCodec.ExpectedInterleavedSamples(encoder.FrameSamplesPerChannel, encoder.Channels) * sizeof(short);
    }

    public static CvmdAudioOpusEncoder? TryCreate(
        int sampleRate = OpusAudioCodec.DefaultSampleRate,
        int channels = OpusAudioCodec.DefaultChannels,
        int bitrateBps = OpusAudioCodec.DefaultBitrateBps)
    {
        if (!OpusAudioCodec.TryLoadNativeLibrary())
        {
            return null;
        }
        try
        {
            int frameSamples = sampleRate / 50; // 20 ms
            var session = new OpusEncoderSession(
                sampleRate: sampleRate,
                channels: channels,
                frameSamplesPerChannel: frameSamples,
                bitrateBps: bitrateBps,
                enableInbandFec: true,
                expectedPacketLossPercent: OpusAudioCodec.DefaultPacketLossPercent);
            return new CvmdAudioOpusEncoder(session);
        }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[CvmdAudioOpusEncoder] Falling back to PCM16 (Opus init failed): {ex.Message}");
            return null;
        }
    }

    public bool TryEncodePcm16Bytes(ReadOnlySpan<byte> pcm16Bytes, out byte[] opusPacket)
    {
        opusPacket = [];
        if (pcm16Bytes.Length != _expectedPcmBytes)
        {
            return false;
        }
        lock (_sync)
        {
            if (_disposed) return false;
            try
            {
                ReadOnlySpan<short> pcmShorts = MemoryMarshal.Cast<byte, short>(pcm16Bytes);
                int encodedLen = _encoder.Encode(pcmShorts, _scratch);
                if (encodedLen <= 0) return false;
                opusPacket = _scratch.AsSpan(0, encodedLen).ToArray();
                return true;
            }
            catch (Exception ex)
            {
                Trace.TraceWarning($"[CvmdAudioOpusEncoder] Encode failed: {ex.Message}");
                return false;
            }
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            _encoder.Dispose();
        }
    }
}

/// <summary>
/// Lazy, auto-reconfiguring byte-oriented Opus decoder for incoming CVMD FlagAudioOpus frames.
/// Decodes 20ms Opus packets (or PLC when payload is empty) into 16-bit little-endian PCM bytes.
/// </summary>
public sealed class CvmdAudioOpusDecoder : IDisposable
{
    private readonly object _sync = new();
    private OpusDecoderSession? _decoder;
    private short[] _pcmScratch = [];
    private int _configuredRate;
    private int _configuredChannels;
    private bool _nativeUnavailable;
    private bool _disposed;

    public bool TryDecodeToPcm16Bytes(
        ReadOnlySpan<byte> opusPacket,
        int sampleRate,
        int channels,
        out byte[] pcm16Bytes,
        bool decodeFec = false)
    {
        pcm16Bytes = [];
        int sr = sampleRate > 0 ? sampleRate : OpusAudioCodec.DefaultSampleRate;
        int ch = channels is 1 or 2 ? channels : OpusAudioCodec.DefaultChannels;

        lock (_sync)
        {
            if (_disposed || _nativeUnavailable) return false;

            if (_decoder is null || _configuredRate != sr || _configuredChannels != ch)
            {
                _decoder?.Dispose();
                _decoder = null;
                if (!OpusAudioCodec.TryLoadNativeLibrary())
                {
                    _nativeUnavailable = true;
                    return false;
                }
                try
                {
                    int frameSamples = sr / 50; // 20 ms
                    _decoder = new OpusDecoderSession(sr, ch, frameSamples);
                    int maxSamples = OpusAudioCodec.ExpectedInterleavedSamples(frameSamples, ch);
                    if (_pcmScratch.Length < maxSamples)
                    {
                        _pcmScratch = new short[maxSamples];
                    }
                    _configuredRate = sr;
                    _configuredChannels = ch;
                }
                catch (Exception ex)
                {
                    Trace.TraceWarning($"[CvmdAudioOpusDecoder] Decoder init failed ({sr}Hz/{ch}ch): {ex.Message}");
                    return false;
                }
            }

            try
            {
                int decodedPerCh = _decoder.Decode(opusPacket, _pcmScratch, decodeFec);
                if (decodedPerCh <= 0) return false;
                int totalSamples = checked(decodedPerCh * ch);
                ReadOnlySpan<byte> pcmBytesSpan = MemoryMarshal.AsBytes(_pcmScratch.AsSpan(0, totalSamples));
                pcm16Bytes = pcmBytesSpan.ToArray();
                return true;
            }
            catch (Exception ex)
            {
                Trace.TraceWarning($"[CvmdAudioOpusDecoder] Decode failed: {ex.Message}");
                return false;
            }
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            _decoder?.Dispose();
            _decoder = null;
        }
    }
}
