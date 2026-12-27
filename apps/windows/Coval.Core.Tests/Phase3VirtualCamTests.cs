using Coval.Core.Media;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase3VirtualCamTests
{
    [Fact]
    public async Task CvmdVirtualCamFrame_RoundTrip_PreservesNv12PayloadAndDimensions()
    {
        int w = 64;
        int h = 48;
        int nv12Len = VirtualCamRingProtocol.ComputeNv12FrameBytes(w, h);
        byte[] nv12 = new byte[nv12Len];
        for (int i = 0; i < nv12.Length; i++) nv12[i] = (byte)((i * 7) & 0xFF);

        CvmdVideoFrame frame = CvmdStreamProtocol.CreateVirtualCamNv12Frame(w, h, 987_654L, nv12);
        Assert.True(CvmdStreamProtocol.IsVirtualCamFrame(frame.Flags));
        Assert.False(CvmdStreamProtocol.IsVirtualMicFrame(frame.Flags));

        using var ms = new MemoryStream();
        await CvmdStreamProtocol.WriteFrameAsync(ms, frame, CancellationToken.None);
        ms.Position = 0;

        CvmdVideoFrame? decoded = await CvmdStreamProtocol.ReadFrameAsync(ms, CancellationToken.None);
        Assert.NotNull(decoded);
        Assert.True(CvmdStreamProtocol.IsVirtualCamFrame(decoded.Value.Flags));
        Assert.Equal(w, decoded.Value.Width);
        Assert.Equal(h, decoded.Value.Height);
        Assert.Equal(nv12, decoded.Value.Payload);
    }

    [Fact]
    public void VirtualCamRingProtocol_WriteAndReadLatestNv12Frame_MatchesByteForByte()
    {
        int w = 160;
        int h = 120;
        int stride = VirtualCamRingProtocol.ComputeNv12FrameBytes(w, h);
        byte[] ring = new byte[VirtualCamRingProtocol.ComputeTotalRingBytes(w, h)];
        VirtualCamRingProtocol.InitializeHeader(ring, w, h);

        byte[] frame1 = new byte[stride];
        byte[] frame2 = new byte[stride];
        Array.Fill(frame1, (byte)0x33);
        Array.Fill(frame2, (byte)0x7A);

        long seq = VirtualCamRingProtocol.WriteNv12Frame(ring, frame1, w, h, 1000L, 0L);
        seq = VirtualCamRingProtocol.WriteNv12Frame(ring, frame2, w, h, 2000L, seq);
        Assert.Equal(2L, seq);

        byte[] readBack = new byte[stride];
        bool ok = VirtualCamRingProtocol.TryReadLatestNv12Frame(ring, readBack, out long readSeq, out long readTs);
        Assert.True(ok);
        Assert.Equal(2L, readSeq);
        Assert.Equal(2000L, readTs);
        Assert.Equal(frame2, readBack);
    }
}
