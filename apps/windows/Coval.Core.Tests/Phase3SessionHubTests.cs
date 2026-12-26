using Coval.Core.Media;
using Coval.Core.Protocol;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase3SessionHubTests
{
    [Fact]
    public void Hub_Routes_RtcSignal_Pli_And_Input_Deadman_EndToEnd()
    {
        var hub = new Phase3MediaSessionHub();
        RtcSignalPayload? requestedPli = null;
        AssembledMediaFrame? assembled = null;
        hub.SignalRequested += (_, sig) => requestedPli = sig;
        hub.FrameAssembled += (_, frame) => assembled = frame;

        ControlEnvelope offerEnv = hub.BuildSignalEnvelope(
            new RtcSignalPayload("sess-cast-1", "offer", Sdp: "v=0", WindowId: "main"),
            nowMonoMs: 1000);
        Assert.Equal("rtc_signal", offerEnv.Type);
        hub.HandleIncomingSignal("peer-phone-01", offerEnv.Payload);

        // Simulate missing fragment triggering PLI after deadline
        byte[] payload = new byte[20_000];
        List<byte[]> frags = MediaFragmenter.Fragment(1, 50, MediaFragmentFlags.KeyframeIdr, 5000, payload);
        hub.IngestMediaPacket("peer-phone-01", frags[0], nowMonoMs: 1000, srttMs: 20.0);
        // Second packet arrives after 85ms deadline -> triggers PLI
        List<byte[]> nextFrags = MediaFragmenter.Fragment(1, 51, MediaFragmentFlags.None, 6000, new byte[100]);
        hub.IngestMediaPacket("peer-phone-01", nextFrags[0], nowMonoMs: 1090, srttMs: 20.0);

        Assert.NotNull(assembled);
        Assert.Equal(51u, assembled!.Value.FrameId);
        Assert.NotNull(requestedPli);
        Assert.Equal("pli", requestedPli!.Kind);

        // Verify input deadman guard trips after 800ms
        ControlEnvelope keyEnv = hub.BuildInputEnvelope(new InputEventPayload("key_down", Code: 0x41, Down: true), 2000);
        Assert.False(hub.HandleIncomingInput("peer-phone-01", keyEnv.Payload, 2000));
        Assert.Equal(0, hub.TickDeadmanGuards(2799));
        Assert.Equal(1, hub.TickDeadmanGuards(2800));
        Assert.False(hub.GetSnapshot("peer-phone-01")!.InputActive);
    }
}
