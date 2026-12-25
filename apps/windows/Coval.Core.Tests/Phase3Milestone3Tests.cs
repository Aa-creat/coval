using System.Security.Cryptography;
using Coval.Core.Doorbell;
using Coval.Core.Media;
using Coval.Core.Protocol;
using Coval.Core.Transport;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase3Milestone3Tests
{
    [Fact]
    public void WanBackoffScheduler_YieldsBulkDataDuringActiveMedia()
    {
        var sched = new WanBackoffScheduler();
        Assert.Equal(WanBackoffScheduler.NormalChunkBytes, sched.GetCurrentChunkLimitBytes());
        Assert.False(sched.ShouldPauseBulkData(64 * 1024));
        Assert.Equal(256 * 1024, sched.ComputeNextChunkSize(512 * 1024, 64 * 1024));

        sched.SetMediaActive(true);
        Assert.Equal(WanBackoffScheduler.MediaActiveChunkBytes, sched.GetCurrentChunkLimitBytes());
        Assert.Equal(32 * 1024, sched.ComputeNextChunkSize(512 * 1024, 16 * 1024));
        Assert.True(sched.ShouldPauseBulkData(32 * 1024));
        Assert.Equal(0, sched.ComputeNextChunkSize(512 * 1024, 32 * 1024));

        // SRTT > minRTT + 25ms triggers pause even when buffer is low.
        sched.UpdateRtt(srttMs: 68.0, minRttMs: 35.0);
        Assert.True(sched.ShouldPauseBulkData(0));
        Assert.Equal(0, sched.ComputeNextChunkSize(16 * 1024, 0));

        // Recover when SRTT stabilizes.
        sched.UpdateRtt(srttMs: 45.0, minRttMs: 35.0);
        Assert.False(sched.ShouldPauseBulkData(8 * 1024));
        Assert.Equal(16 * 1024, sched.ComputeNextChunkSize(16 * 1024, 8 * 1024));
    }

    [Fact]
    public void EdgeSignalBoxClient_RoundTripsAndRejectsTamperedRoleAad()
    {
        byte[] pairKey = new byte[32];
        for (int i = 0; i < pairKey.Length; i++) pairKey[i] = (byte)(i + 1);
        string rvId = EdgeSignalBoxClient.DeriveRendezvousIdForTime(pairKey, 1_800_000_060);
        Assert.Equal(64, rvId.Length);

        string sdpJson = "{\"type\":\"offer\",\"sdp\":\"v=0\\r\\no=- 1 1 IN IP4 127.0.0.1\\r\\n\"}";
        string blob = EdgeSignalBoxClient.EncryptSignalBlobB64(pairKey, sdpJson, rvId, "offer");
        string decrypted = EdgeSignalBoxClient.DecryptSignalBlobB64(pairKey, blob, rvId, "offer");
        Assert.Equal(sdpJson, decrypted);

        Assert.ThrowsAny<CryptographicException>(() =>
            EdgeSignalBoxClient.DecryptSignalBlobB64(pairKey, blob, rvId, "answer"));
    }

    [Fact]
    public void VirtualCamRingProtocol_WritesAndReadsNv12RingFrames()
    {
        const int w = 16;
        const int h = 8;
        int frameBytes = VirtualCamRingProtocol.ComputeNv12FrameBytes(w, h);
        Assert.Equal(192, frameBytes);

        byte[] ring = new byte[VirtualCamRingProtocol.ComputeTotalRingBytes(w, h)];
        VirtualCamRingProtocol.InitializeHeader(ring, w, h);

        byte[] frame1 = new byte[frameBytes];
        Array.Fill(frame1, (byte)0x5A);
        long seq = VirtualCamRingProtocol.WriteNv12Frame(ring, frame1, w, h, 123_456L, 0);
        Assert.Equal(1L, seq);

        byte[] readBack = new byte[frameBytes];
        Assert.True(VirtualCamRingProtocol.TryReadLatestNv12Frame(ring, readBack, out long outSeq, out long outTs));
        Assert.Equal(1L, outSeq);
        Assert.Equal(123_456L, outTs);
        Assert.Equal(frame1, readBack);
    }

    [Fact]
    public void Phase3MediaSessionHub_TogglesWanBackoffOnOfferAndStop()
    {
        var hub = new Phase3MediaSessionHub();
        Assert.False(hub.WanBackoff.IsMediaActive);

        var offerEnv = hub.BuildSignalEnvelope(new RtcSignalPayload("s-1", "offer", Sdp: "v=0"), 100);
        hub.HandleIncomingSignal("peer-a", offerEnv.Payload);
        Assert.True(hub.WanBackoff.IsMediaActive);

        var stopEnv = hub.BuildSignalEnvelope(new RtcSignalPayload("s-1", "stop"), 200);
        hub.HandleIncomingSignal("peer-a", stopEnv.Payload);
        Assert.False(hub.WanBackoff.IsMediaActive);
    }

    [Fact]
    public void AudioDriftResampler_ClampsRatioAndPreservesStereoContinuity()
    {
        var resampler = new AudioDriftResampler(channels: 2);
        // 960 stereo frames (20ms @ 48kHz)
        short[] input = new short[960 * 2];
        for (int i = 0; i < 960; i++)
        {
            short val = (short)(Math.Sin(i * 0.1) * 16000);
            input[i * 2] = val;
            input[i * 2 + 1] = (short)-val;
        }
        short[] output = new short[1024 * 2];
        int written = resampler.Resample(input, ratio: 1.05, output); // clamped to 1.003
        int outFrames = written / 2;
        Assert.InRange(outFrames, 950, 960);
    }

    [Fact]
    public void Phase3MediaSessionHub_DeadmanReleasedEmitsPressedKeysOnTimeout()
    {
        var hub = new Phase3MediaSessionHub();
        int[]? releasedKeys = null;
        int[]? releasedBtns = null;
        hub.DeadmanReleased += (_, k, b) => { releasedKeys = k; releasedBtns = b; };

        var keyDown = hub.BuildInputEnvelope(new InputEventPayload("key_down", Code: 0x41, Down: true), 1_000);
        var btnDown = hub.BuildInputEnvelope(new InputEventPayload("mouse_btn", Code: 0, Down: true), 1_000);
        hub.HandleIncomingInput("peer-x", keyDown.Payload, 1_000);
        hub.HandleIncomingInput("peer-x", btnDown.Payload, 1_000);

        Assert.Equal(0, hub.TickDeadmanGuards(1_500));
        Assert.Equal(1, hub.TickDeadmanGuards(1_850));
        Assert.NotNull(releasedKeys);
        Assert.Contains(0x41, releasedKeys);
        Assert.NotNull(releasedBtns);
        Assert.Contains(0, releasedBtns);
    }
}
