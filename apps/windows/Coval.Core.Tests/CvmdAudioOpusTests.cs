using System.Runtime.InteropServices;
using Coval.Core.Media;
using Coval.Transport.WebRtc;
using Xunit;

namespace Coval.Core.Tests;

public sealed class CvmdAudioOpusTests
{
    [Fact]
    public async Task CvmdStreamProtocol_AudioOpusAndPcmFlags_AreDistinctAndRoundTrip()
    {
        byte[] opusPayload = [0xFC, 0x01, 0x02, 0x03, 0x04];
        byte[] pcmPayload = [0x10, 0x00, 0x20, 0x00];

        var opusFrame = CvmdStreamProtocol.CreateAudioOpusFrame(48_000, 2, 123_456L, opusPayload);
        var pcmFrame = CvmdStreamProtocol.CreateAudioPcmFrame(48_000, 2, 123_999L, pcmPayload);

        Assert.Equal(CvmdStreamProtocol.FlagAudioOpus, opusFrame.Flags);
        Assert.True(CvmdStreamProtocol.IsAudioFrame(opusFrame.Flags));
        Assert.True(CvmdStreamProtocol.IsAudioOpusFrame(opusFrame.Flags));
        Assert.False(CvmdStreamProtocol.IsAudioPcmFrame(opusFrame.Flags));
        Assert.False(CvmdStreamProtocol.IsVirtualCamFrame(opusFrame.Flags));
        Assert.False(CvmdStreamProtocol.IsVirtualMicFrame(opusFrame.Flags));

        Assert.Equal(CvmdStreamProtocol.FlagAudioPcm, pcmFrame.Flags);
        Assert.True(CvmdStreamProtocol.IsAudioFrame(pcmFrame.Flags));
        Assert.True(CvmdStreamProtocol.IsAudioPcmFrame(pcmFrame.Flags));
        Assert.False(CvmdStreamProtocol.IsAudioOpusFrame(pcmFrame.Flags));

        // Video keyframe must not match either audio flag.
        Assert.False(CvmdStreamProtocol.IsAudioFrame(0x11));

        using var ms = new MemoryStream();
        await CvmdStreamProtocol.WriteFrameAsync(ms, opusFrame, CancellationToken.None);
        await CvmdStreamProtocol.WriteFrameAsync(ms, pcmFrame, CancellationToken.None);
        ms.Position = 0;

        var readOpus = await CvmdStreamProtocol.ReadFrameAsync(ms, CancellationToken.None);
        var readPcm = await CvmdStreamProtocol.ReadFrameAsync(ms, CancellationToken.None);

        Assert.NotNull(readOpus);
        Assert.Equal(CvmdStreamProtocol.FlagAudioOpus, readOpus!.Value.Flags);
        Assert.Equal(48_000, readOpus.Value.Width);
        Assert.Equal(2, readOpus.Value.Height);
        Assert.Equal(123_456L, readOpus.Value.CaptureMonoUs);
        Assert.Equal(opusPayload, readOpus.Value.Payload);

        Assert.NotNull(readPcm);
        Assert.Equal(CvmdStreamProtocol.FlagAudioPcm, readPcm!.Value.Flags);
        Assert.Equal(pcmPayload, readPcm.Value.Payload);
    }

    [Fact]
    public void CvmdAudioOpusCodec_EncodeDecodeRoundTrip_PlcAndReconfigure()
    {
        if (!OpusAudioCodec.TryLoadNativeLibrary())
        {
            return;
        }

        using var encoder = CvmdAudioOpusEncoder.TryCreate(48_000, 2, 64_000);
        Assert.NotNull(encoder);
        Assert.Equal(3840, encoder!.ExpectedPcmBytes);

        // Reject mismatched PCM chunk sizes cleanly.
        Assert.False(encoder.TryEncodePcm16Bytes(new byte[100], out _));

        // Generate 20ms 48kHz stereo 440Hz sine wave PCM16 bytes.
        short[] pcmShorts = new short[960 * 2];
        for (int i = 0; i < 960; i++)
        {
            short sample = (short)(Math.Sin(2.0 * Math.PI * 440.0 * i / 48_000.0) * 12_000);
            pcmShorts[i * 2] = sample;
            pcmShorts[i * 2 + 1] = sample;
        }
        byte[] pcmBytes = MemoryMarshal.AsBytes(pcmShorts.AsSpan()).ToArray();

        Assert.True(encoder.TryEncodePcm16Bytes(pcmBytes, out byte[] opusPacket));
        Assert.InRange(opusPacket.Length, 8, 400); // ~24x smaller than 3840B raw PCM16

        using var decoder = new CvmdAudioOpusDecoder();
        Assert.True(decoder.TryDecodeToPcm16Bytes(opusPacket, 48_000, 2, out byte[] decodedPcm));
        Assert.Equal(3840, decodedPcm.Length);

        // Packet-loss concealment (empty packet) must still produce a 20ms stereo PCM16 frame.
        Assert.True(decoder.TryDecodeToPcm16Bytes(ReadOnlySpan<byte>.Empty, 48_000, 2, out byte[] plcPcm));
        Assert.Equal(3840, plcPcm.Length);

        // Reconfigure decoder dynamically to mono 48kHz.
        using var monoEncoder = CvmdAudioOpusEncoder.TryCreate(48_000, 1, 32_000);
        Assert.NotNull(monoEncoder);
        byte[] monoPcm = new byte[960 * 2];
        Assert.True(monoEncoder!.TryEncodePcm16Bytes(monoPcm, out byte[] monoPacket));
        Assert.True(decoder.TryDecodeToPcm16Bytes(monoPacket, 48_000, 1, out byte[] decodedMono));
        Assert.Equal(1920, decodedMono.Length);
    }
}
