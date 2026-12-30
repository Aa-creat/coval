using Coval.Core.Media;
using Coval.Core.Protocol;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase3CastConsentTests
{
    [Fact]
    public void TryBeginPrompt_UntrustedPeer_RejectsImmediately()
    {
        var gate = new ScreenCastConsentGate();

        CastConsentBeginResult result = gate.TryBeginPrompt("peer-unknown", "sid-1", isTrustedPeer: false, nowMonoMs: 1_000L);

        Assert.False(result.ShouldPrompt);
        Assert.Null(result.Pending);
        Assert.NotNull(result.ImmediateRejectResponse);
        Assert.Equal("cast_resp", result.ImmediateRejectResponse!.Kind);
        Assert.Equal("sid-1", result.ImmediateRejectResponse.SessionId);
        Assert.False(result.ImmediateRejectResponse.Accepted);
        Assert.Equal("untrusted_peer", result.ImmediateRejectResponse.Error);
        Assert.Null(gate.CurrentPending);
    }

    [Fact]
    public void TryBeginPrompt_TrustedPeer_RequiresExplicitApprovalOrDenial()
    {
        var gate = new ScreenCastConsentGate();

        CastConsentBeginResult begin = gate.TryBeginPrompt("peer-a", "sid-allow", isTrustedPeer: true, nowMonoMs: 1_000L);
        Assert.True(begin.ShouldPrompt);
        Assert.NotNull(begin.Pending);
        Assert.Null(begin.ImmediateRejectResponse);

        bool resolved = gate.TryResolve("peer-a", "sid-allow", accepted: true, error: null, out RtcSignalPayload resp);
        Assert.True(resolved);
        Assert.Equal("cast_resp", resp.Kind);
        Assert.Equal("sid-allow", resp.SessionId);
        Assert.True(resp.Accepted);
        Assert.Null(resp.Error);
        Assert.Null(gate.CurrentPending);
    }

    [Fact]
    public void TryBeginPrompt_ConcurrentRequestWhilePending_ReturnsConsentBusy()
    {
        var gate = new ScreenCastConsentGate(promptTimeoutMs: 30_000L);
        CastConsentBeginResult first = gate.TryBeginPrompt("peer-a", "sid-1", isTrustedPeer: true, nowMonoMs: 5_000L);
        Assert.True(first.ShouldPrompt);

        CastConsentBeginResult second = gate.TryBeginPrompt("peer-b", "sid-2", isTrustedPeer: true, nowMonoMs: 10_000L);
        Assert.False(second.ShouldPrompt);
        Assert.NotNull(second.ImmediateRejectResponse);
        Assert.False(second.ImmediateRejectResponse!.Accepted);
        Assert.Equal("consent_busy", second.ImmediateRejectResponse.Error);

        // Original pending request remains intact until resolved.
        Assert.Equal("sid-1", gate.CurrentPending?.SessionId);
        Assert.False(gate.TryResolve("peer-b", "sid-2", accepted: true, error: null, out _));
        Assert.True(gate.TryResolve("peer-a", "sid-1", accepted: false, error: "user_denied", out RtcSignalPayload denyResp));
        Assert.False(denyResp.Accepted);
        Assert.Equal("user_denied", denyResp.Error);
    }

    [Fact]
    public void TryBeginPrompt_ExpiredPendingRequest_AllowsNewPromptAfterMonotonicTimeout()
    {
        var gate = new ScreenCastConsentGate(promptTimeoutMs: 30_000L);
        CastConsentBeginResult first = gate.TryBeginPrompt("peer-a", "sid-stale", isTrustedPeer: true, nowMonoMs: 1_000L);
        Assert.True(first.ShouldPrompt);

        CastConsentBeginResult next = gate.TryBeginPrompt("peer-b", "sid-fresh", isTrustedPeer: true, nowMonoMs: 31_000L);
        Assert.True(next.ShouldPrompt);
        Assert.Equal("sid-fresh", next.Pending?.SessionId);
        Assert.Equal("peer-b", gate.CurrentPending?.PeerId);
    }
}
