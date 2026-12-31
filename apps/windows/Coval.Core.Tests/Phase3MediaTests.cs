using System.Text.Json;
using Coval.Core.Media;
using Coval.Core.Protocol;
using Coval.Transport.WebRtc;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase3MediaTests
{
    [Fact]
    public void MediaFragmenter_And_Reassembler_RoundTrip_MultiFragment_Frame()
    {
        byte[] frame = new byte[40_000];
        for (int i = 0; i < frame.Length; i++) frame[i] = (byte)(i * 31 + 7);

        List<byte[]> packets = MediaFragmenter.Fragment(
            streamEpoch: 3,
            frameId: 1024,
            flags: MediaFragmentFlags.KeyframeIdr,
            captureMonoUs: 9_876_543_210,
            payload: frame);

        Assert.Equal(3, packets.Count);
        var reassembler = new MediaFrameReassembler();

        ReassembleResult r0 = reassembler.Ingest(packets[0], nowMonoMs: 100, srttMs: 12.0);
        Assert.Null(r0.CompletedFrame);
        Assert.False(r0.RequestPli);

        ReassembleResult r2 = reassembler.Ingest(packets[2], nowMonoMs: 102, srttMs: 12.0);
        Assert.Null(r2.CompletedFrame);

        ReassembleResult r1 = reassembler.Ingest(packets[1], nowMonoMs: 105, srttMs: 12.0);
        Assert.NotNull(r1.CompletedFrame);
        Assert.Equal(frame, r1.CompletedFrame!.Value.Payload);
        Assert.Equal((byte)3, r1.CompletedFrame.Value.StreamEpoch);
        Assert.Equal(1024u, r1.CompletedFrame.Value.FrameId);
    }

    [Fact]
    public void MediaFrameReassembler_Drops_Old_Epoch_And_Triggers_Pli_On_Deadline()
    {
        byte[] payload = new byte[20_000];
        List<byte[]> oldEpoch = MediaFragmenter.Fragment(1, 10, MediaFragmentFlags.None, 1000, payload);
        List<byte[]> newEpoch = MediaFragmenter.Fragment(2, 11, MediaFragmentFlags.KeyframeIdr, 2000, payload);

        var reassembler = new MediaFrameReassembler();
        reassembler.Ingest(oldEpoch[0], nowMonoMs: 1000, srttMs: 20.0);
        Assert.True(reassembler.PruneExpiredAndDetectGap(nowMonoMs: 1085, srttMs: 20.0));

        reassembler.Ingest(newEpoch[0], nowMonoMs: 1100, srttMs: 20.0);
        Assert.Equal((byte)2, reassembler.ActiveEpoch);
        // Stale epoch packet must be ignored without corrupting active epoch
        ReassembleResult stale = reassembler.Ingest(oldEpoch[1], nowMonoMs: 1105, srttMs: 20.0);
        Assert.Null(stale.CompletedFrame);
        Assert.Equal((byte)2, reassembler.ActiveEpoch);
    }

    [Fact]
    public void MediaFrameReassembler_Ignores_Malformed_Fragment_Headers_Without_Throwing()
    {
        var reassembler = new MediaFrameReassembler();

        // fragTotal == 0 (MediaFragmentHeader.ReadFrom throws InvalidDataException; Ingest must catch and ignore)
        byte[] zeroTotal = new byte[MediaFragmentHeader.SizeBytes + 4];
        Assert.Throws<System.IO.InvalidDataException>(() => MediaFragmentHeader.ReadFrom(zeroTotal));
        ReassembleResult r0 = reassembler.Ingest(zeroTotal, nowMonoMs: 100, srttMs: 10.0);
        Assert.Null(r0.CompletedFrame);
        Assert.False(r0.RequestPli);

        // fragIdx (2) >= fragTotal (2) in big-endian wire format
        byte[] outOfBoundsIdx = new byte[MediaFragmentHeader.SizeBytes + 4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(outOfBoundsIdx.AsSpan(5, 2), 2);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(outOfBoundsIdx.AsSpan(7, 2), 2);
        Assert.Throws<System.IO.InvalidDataException>(() => MediaFragmentHeader.ReadFrom(outOfBoundsIdx));
        ReassembleResult r1 = reassembler.Ingest(outOfBoundsIdx, nowMonoMs: 101, srttMs: 10.0);
        Assert.Null(r1.CompletedFrame);
        Assert.False(r1.RequestPli);

        // fragTotal (513) > MaxFragmentsPerFrame (512) in big-endian wire format
        byte[] excessiveTotal = new byte[MediaFragmentHeader.SizeBytes + 4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(excessiveTotal.AsSpan(5, 2), 0);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(excessiveTotal.AsSpan(7, 2), 513);
        ReassembleResult r2 = reassembler.Ingest(excessiveTotal, nowMonoMs: 102, srttMs: 10.0);
        Assert.Null(r2.CompletedFrame);
        Assert.False(r2.RequestPli);
    }

    [Fact]
    public void MediaAbrController_Enforces_Watermark_Drop_And_Bitrate_Bounds()
    {
        var abr = new MediaAbrController(initialBitrateBps: 8_000_000);
        Assert.Equal(131_072, abr.ComputeHighWatermarkBytes());
        Assert.False(abr.ShouldDropPFrame(100_000));
        Assert.True(abr.ShouldDropPFrame(150_000));

        int reduced = abr.UpdateBitrate(bufferedAmountBytes: 200_000, srttMs: 60.0, minRttMs: 20.0, pliTriggered: true);
        Assert.True(reduced < 8_000_000);
        Assert.InRange(reduced, MediaAbrController.MinBitrateBps, MediaAbrController.MaxBitrateBps);
    }

    [Fact]
    public void MinRttClockSync_Clamps_Resample_Ratio_To_Point_Three_Percent()
    {
        var sync = new MinRttClockSync();
        sync.RecordSample(1000, localSendUs: 1_000_000, remoteRecvUs: 2_010_000, localRecvUs: 1_020_000);
        Assert.Equal(20_000.0, sync.MinRttUs);
        Assert.Equal(1.003, MinRttClockSync.ComputeAudioResampleRatio(500_000.0), precision: 6);
        Assert.Equal(0.997, MinRttClockSync.ComputeAudioResampleRatio(-500_000.0), precision: 6);
    }

    [Fact]
    public void InputDeadmanGuard_Trips_On_CtrlAltEsc_And_800ms_Timeout()
    {
        var guard = new InputDeadmanGuard();
        guard.OnKeyState(0x11, true, 100);
        guard.OnKeyState(0x12, true, 110);
        Assert.True(guard.OnKeyState(0x1B, true, 120));
        Assert.Empty(guard.PressedKeys);
        Assert.False(guard.IsActive);

        guard.OnMouseButton(1, true, 500);
        Assert.False(guard.CheckTimeoutAndRelease(1299));
        Assert.True(guard.CheckTimeoutAndRelease(1300));
        Assert.Empty(guard.PressedButtons);
    }

    [Fact]
    public void Phase3Payloads_And_RtcChannelProfiles_Match_Spec()
    {
        var sig = new RtcSignalPayload("sess-1", "offer", Sdp: "v=0", WindowId: "main", BitrateBps: 8_000_000);
        string json = JsonSerializer.Serialize(sig, Phase3JsonContext.Default.RtcSignalPayload);
        RtcSignalPayload? back = JsonSerializer.Deserialize(json, Phase3JsonContext.Default.RtcSignalPayload);
        Assert.Equal(sig, back);

        RtcDataChannelInit video = RtcNative.CreateVideoChannelInit();
        Assert.False(video.Reliability.IsUnordered);
        Assert.True(video.Reliability.IsUnreliable);
        Assert.Equal(2u, video.Reliability.MaxRetransmits);

        RtcDataChannelInit audio = RtcNative.CreateAudioChannelInit();
        Assert.True(audio.Reliability.IsUnordered);
        Assert.True(audio.Reliability.IsUnreliable);
        Assert.Equal(0u, audio.Reliability.MaxRetransmits);
    }
}
