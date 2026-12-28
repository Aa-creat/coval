using System.Text.Json;
using Coval.Core.Media;
using Coval.Core.Protocol;
using Coval.Core.Session;
using Xunit;

namespace Coval.Core.Tests;

public sealed class PowerAdaptivePolicyTests
{
    [Fact]
    public void LanBroadcastDelayScalesByDiscoveryConnectionAndStandby()
    {
        Assert.Equal(2_500, PowerAdaptivePolicy.LanBroadcastDelayMs(strangerDiscoveryActive: true, hasDisconnectedTrustedPeer: false));
        Assert.Equal(10_000, PowerAdaptivePolicy.LanBroadcastDelayMs(strangerDiscoveryActive: false, hasDisconnectedTrustedPeer: true));
        Assert.Equal(60_000, PowerAdaptivePolicy.LanBroadcastDelayMs(strangerDiscoveryActive: false, hasDisconnectedTrustedPeer: false));
        Assert.Equal(0, PowerAdaptivePolicy.LanBroadcastDelayMs(strangerDiscoveryActive: false, hasDisconnectedTrustedPeer: true, isDeepStandby: true));
        Assert.Equal(2_500, PowerAdaptivePolicy.LanBroadcastDelayMs(strangerDiscoveryActive: true, hasDisconnectedTrustedPeer: true, isDeepStandby: true));
    }

    [Fact]
    public void DeepStandbyTriggersAtThirtyMinutesAndPausesWanAndBle()
    {
        Assert.False(PowerAdaptivePolicy.IsDeepStandby(29L * 60_000L));
        Assert.True(PowerAdaptivePolicy.IsDeepStandby(30L * 60_000L));

        Assert.Equal(20_000, PowerAdaptivePolicy.WanGuardIntervalMs(hasDisconnectedTrustedPeer: true));
        Assert.Equal(60_000, PowerAdaptivePolicy.WanGuardIntervalMs(hasDisconnectedTrustedPeer: false));
        Assert.Equal(0, PowerAdaptivePolicy.WanGuardIntervalMs(hasDisconnectedTrustedPeer: true, isDeepStandby: true));

        Assert.False(PowerAdaptivePolicy.ShouldPauseBleWatcher(activeBleLinks: 0, trustedPeerCount: 0));
        Assert.False(PowerAdaptivePolicy.ShouldPauseBleWatcher(activeBleLinks: 0, trustedPeerCount: 1));
        Assert.True(PowerAdaptivePolicy.ShouldPauseBleWatcher(activeBleLinks: 1, trustedPeerCount: 1));
        Assert.True(PowerAdaptivePolicy.ShouldPauseBleWatcher(activeBleLinks: 0, trustedPeerCount: 1, isDeepStandby: true));
        Assert.False(PowerAdaptivePolicy.ShouldKeepLocalStandbyListeners(isDeepStandby: true, localStandbyEnabled: false));
        Assert.True(PowerAdaptivePolicy.ShouldKeepLocalStandbyListeners(isDeepStandby: true, localStandbyEnabled: true));
        Assert.False(PowerAdaptivePolicy.ShouldPauseBleWatcher(activeBleLinks: 0, trustedPeerCount: 1, isDeepStandby: true, localStandbyEnabled: true));
    }

    [Fact]
    public void ScreenCastVfrBackoffSnapsBackImmediatelyOnChangedFrame()
    {
        Assert.Equal(16, PowerAdaptivePolicy.ScreenCastNextFrameDelayMs(16, 0));
        Assert.Equal(16, PowerAdaptivePolicy.ScreenCastNextFrameDelayMs(16, 2));
        Assert.Equal(33, PowerAdaptivePolicy.ScreenCastNextFrameDelayMs(16, 3));
        Assert.Equal(50, PowerAdaptivePolicy.ScreenCastNextFrameDelayMs(16, 15));
    }

    [Fact]
    public void DiagLoggingDefaultsOffAndOptInViaEnv()
    {
        Assert.False(PowerAdaptivePolicy.IsDiagLoggingEnabled(null));
        Assert.False(PowerAdaptivePolicy.IsDiagLoggingEnabled("0"));
        Assert.True(PowerAdaptivePolicy.IsDiagLoggingEnabled("1"));
        Assert.True(PowerAdaptivePolicy.IsDiagLoggingEnabled("true"));
    }

    [Fact]
    public void MediaSessionHubTracksActiveInputGuardsForEventDrivenDeadman()
    {
        var hub = new Phase3MediaSessionHub();
        Assert.False(hub.HasActiveInputGuards);

        JsonElement down = JsonSerializer.SerializeToElement(new InputEventPayload("key_down", Code: 65, Down: true), Phase3JsonContext.Default.InputEventPayload);
        hub.HandleIncomingInput("peer-a", down, nowMonoMs: 1_000);
        Assert.True(hub.HasActiveInputGuards);

        JsonElement rel = JsonSerializer.SerializeToElement(new InputEventPayload("release_all"), Phase3JsonContext.Default.InputEventPayload);
        hub.HandleIncomingInput("peer-a", rel, nowMonoMs: 1_100);
        Assert.False(hub.HasActiveInputGuards);
    }
}
