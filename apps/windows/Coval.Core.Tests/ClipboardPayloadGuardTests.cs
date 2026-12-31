using System.Text;
using Coval.Core.Synergy;
using Xunit;

namespace Coval.Core.Tests;

public sealed class ClipboardPayloadGuardTests
{
    private const long NowMs = 1_770_000_000_000L;

    [Fact]
    public void EvaluateOutbound_BlocksSensitiveAndDisallowedMimeTypes()
    {
        var guard = new ClipboardPayloadGuard();
        var data = Encoding.UTF8.GetBytes("hello coval");

        var sensitive = guard.EvaluateOutbound("text/plain; charset=utf-8", data, isSensitive: true, NowMs);
        Assert.False(sensitive.Allowed);
        Assert.Equal("sensitive_content_blocked", sensitive.RejectReason);

        var html = guard.EvaluateOutbound("text/html", data, isSensitive: false, NowMs);
        Assert.False(html.Allowed);
        Assert.Equal("unsupported_mime_type", html.RejectReason);

        var svg = guard.EvaluateOutbound("image/svg+xml", data, isSensitive: false, NowMs);
        Assert.False(svg.Allowed);
        Assert.Equal("unsupported_mime_type", svg.RejectReason);
    }

    [Fact]
    public void RecordInbound_SuppressesOutboundEchoWithinWindow_AndAllowsAfterExpiry()
    {
        var guard = new ClipboardPayloadGuard(echoWindowMs: 5_000L);
        var data = Encoding.UTF8.GetBytes("synced clipboard text");

        var inbound = guard.RecordInbound("text/plain; charset=utf-8", data, NowMs);
        Assert.True(inbound.Allowed);
        Assert.Equal("text/plain", inbound.NormalizedMimeType);

        var echo = guard.EvaluateOutbound("text/plain", data, isSensitive: false, NowMs + 2_000L);
        Assert.False(echo.Allowed);
        Assert.Equal("echo_suppressed", echo.RejectReason);

        var afterExpiry = guard.EvaluateOutbound("text/plain", data, isSensitive: false, NowMs + 5_000L);
        Assert.True(afterExpiry.Allowed);
        Assert.Equal(inbound.ContentSha256Hex, afterExpiry.ContentSha256Hex);
    }

    [Fact]
    public void EvaluateOutbound_EnforcesTextByteCap()
    {
        var guard = new ClipboardPayloadGuard();
        var oversized = new byte[ClipboardPayloadGuard.MaxTextBytes + 1];

        var res = guard.EvaluateOutbound("text/plain", oversized, isSensitive: false, NowMs);
        Assert.False(res.Allowed);
        Assert.Equal("payload_too_large", res.RejectReason);
    }
}
