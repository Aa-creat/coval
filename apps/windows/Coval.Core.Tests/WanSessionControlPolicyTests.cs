using System.Text.Json;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class WanSessionControlPolicyTests
{
    [Fact]
    public void ClassifyInboundEnvelope_FailsClosedWhenUntrusted()
    {
        Assert.Equal(WanInboundControlAction.DropUntrusted, WanSessionControlPolicy.ClassifyInboundEnvelope("ping", isPeerTrusted: false));
        Assert.Equal(WanInboundControlAction.DropUntrusted, WanSessionControlPolicy.ClassifyInboundEnvelope("unpair", isPeerTrusted: false));
        Assert.Equal(WanInboundControlAction.DropUntrusted, WanSessionControlPolicy.ClassifyInboundEnvelope("clipboard_push", isPeerTrusted: false));
    }

    [Fact]
    public void ClassifyInboundEnvelope_RoutesUnpairDisconnectAndSynergyCorrectly()
    {
        Assert.Equal(WanInboundControlAction.HandlePing, WanSessionControlPolicy.ClassifyInboundEnvelope("ping", isPeerTrusted: true));
        Assert.Equal(WanInboundControlAction.IgnorePong, WanSessionControlPolicy.ClassifyInboundEnvelope("pong", isPeerTrusted: true));
        Assert.Equal(WanInboundControlAction.HandleRemoteUnpair, WanSessionControlPolicy.ClassifyInboundEnvelope("unpair", isPeerTrusted: true));
        Assert.Equal(WanInboundControlAction.HandleRemoteDisconnect, WanSessionControlPolicy.ClassifyInboundEnvelope("disconnect", isPeerTrusted: true));
        Assert.Equal(WanInboundControlAction.ForwardToSynergy, WanSessionControlPolicy.ClassifyInboundEnvelope("clipboard_push", isPeerTrusted: true));
        Assert.Equal(WanInboundControlAction.ForwardToSynergy, WanSessionControlPolicy.ClassifyInboundEnvelope("vfs_list", isPeerTrusted: true));
    }

    [Fact]
    public void BuildPeerControlEnvelope_ProducesCanonicalV5UnpairAndDisconnectJson()
    {
        ControlEnvelope unpair = WanSessionControlPolicy.BuildPeerControlEnvelope("unpair", "user_unpair", 42_000L);
        string json = JsonSerializer.Serialize(unpair, CovalJsonContext.Default.ControlEnvelope);
        ControlEnvelope? parsed = JsonSerializer.Deserialize(json, CovalJsonContext.Default.ControlEnvelope);

        Assert.NotNull(parsed);
        Assert.Equal(5, parsed!.V);
        Assert.Equal("unpair", parsed.Type);
        Assert.Equal(42_000L, parsed.MonoMs);
        Assert.Equal("user_unpair", parsed.Payload.GetProperty("reason").GetString());

        ControlEnvelope fallback = WanSessionControlPolicy.BuildPeerControlEnvelope("  ", "", 99L);
        Assert.Equal("disconnect", fallback.Type);
        Assert.Equal("user_disconnect", fallback.Payload.GetProperty("reason").GetString());
    }
}
