using Coval.Transport.WebRtc;
using Xunit;

namespace Coval.Core.Tests;

public sealed class OpusAndRtcNativeTests
{
    [Fact]
    public void OpusAudioCodec_ValidatesSampleRateChannelsAndFrameDuration()
    {
        OpusAudioCodec.ValidateParameters(48_000, 2, 960);
        OpusAudioCodec.ValidateParameters(48_000, 1, 480);
        OpusAudioCodec.ValidateParameters(16_000, 1, 320);

        Assert.Equal(1920, OpusAudioCodec.ExpectedInterleavedSamples(960, 2));
        Assert.Throws<ArgumentOutOfRangeException>(() => OpusAudioCodec.ValidateParameters(44_100, 2, 960));
        Assert.Throws<ArgumentOutOfRangeException>(() => OpusAudioCodec.ValidateParameters(48_000, 0, 960));
        Assert.Throws<ArgumentOutOfRangeException>(() => OpusAudioCodec.ValidateParameters(48_000, 3, 960));
        Assert.Throws<ArgumentOutOfRangeException>(() => OpusAudioCodec.ValidateParameters(48_000, 2, 777));
    }

    [Fact]
    public void OpusNative_WhenBundled_EncodesDecodesAndConcealsPacketLoss()
    {
        if (!OpusAudioCodec.TryLoadNativeLibrary())
        {
            return;
        }

        string? version = OpusNative.TryGetVersionString();
        Assert.False(string.IsNullOrWhiteSpace(version));
        Assert.Contains("opus", version, StringComparison.OrdinalIgnoreCase);

        const int frameSamples = OpusAudioCodec.DefaultFrameSamplesPerChannel;
        const int channels = OpusAudioCodec.DefaultChannels;
        short[] pcmIn = new short[frameSamples * channels];
        for (int i = 0; i < frameSamples; i++)
        {
            double phase = 2.0 * Math.PI * 440.0 * i / OpusAudioCodec.DefaultSampleRate;
            short sample = (short)(Math.Sin(phase) * 12_000.0);
            pcmIn[i * 2] = sample;
            pcmIn[i * 2 + 1] = (short)(sample / 2);
        }

        byte[] packet = new byte[OpusAudioCodec.MaxPacketBytes];
        short[] pcmOut = new short[frameSamples * channels];

        using var encoder = new OpusEncoderSession();
        using var decoder = new OpusDecoderSession();

        // Warm up 2 frames to settle encoder lookahead and verify non-empty output.
        int encodedLen = 0;
        for (int f = 0; f < 3; f++)
        {
            encodedLen = encoder.Encode(pcmIn, packet);
            Assert.InRange(encodedLen, 1, packet.Length);
            int decodedPerCh = decoder.Decode(packet.AsSpan(0, encodedLen), pcmOut);
            Assert.Equal(frameSamples, decodedPerCh);
        }

        long energy = 0;
        for (int i = 0; i < pcmOut.Length; i++)
        {
            energy += Math.Abs(pcmOut[i]);
        }
        Assert.True(energy > 0, "Decoded Opus sine wave should have non-zero energy.");

        // Verify packet-loss concealment (PLC) path on empty packet.
        int plcSamples = decoder.Decode(ReadOnlySpan<byte>.Empty, pcmOut);
        Assert.Equal(frameSamples, plcSamples);
    }

    [Fact]
    public void RtcPeerSession_WhenDatachannelBundled_InitializesAndCreatesPeerConnection()
    {
        if (!RtcPeerSession.IsNativeLibraryAvailable)
        {
            return;
        }

        Assert.True(RtcPeerSession.IsNativeLibraryAvailable);

        using var session = new RtcPeerSession("test-peer", "test-session");
        Assert.True(session.TryOpenAsOfferer());
        Assert.False(session.IsControlOpen);
        Assert.Equal(0, session.GetControlBufferedBytes());
    }
}
