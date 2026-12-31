using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeTurnCredentialsCodecTests
{
    private const long NowMs = 1_770_000_000_000L;

    [Fact]
    public void TryParse_ParsesArraySingleObjectAndIpv6IceServers()
    {
        const string arrayJson = """
        {
          "ttl": 1800,
          "iceServers": [
            { "urls": ["stun:stun.cloudflare.com:3478", "stun:[2001:db8::1]:3478"] },
            {
              "urls": ["turn:turn.cloudflare.com:3478?transport=udp", "turns:turn.cloudflare.com:5349?transport=tcp"],
              "username": "u-123",
              "credential": "super-secret-turn-token"
            }
          ]
        }
        """;

        var ok = EdgeTurnCredentialsCodec.TryParse(arrayJson, NowMs, out var creds, out var error);
        Assert.True(ok, error);
        Assert.NotNull(creds);
        Assert.Equal(2, creds!.IceServers.Count);
        Assert.Equal(1800, creds.TtlSeconds);
        Assert.Equal(NowMs + 1_800_000L, creds.ExpiresAtMs);

        const string singleObjJson = """
        {
          "iceServers": {
            "urls": ["turns:turn.cloudflare.com:5349?transport=tcp"],
            "username": "cf-user",
            "credential": "cf-pass"
          }
        }
        """;

        var singleOk = EdgeTurnCredentialsCodec.TryParse(singleObjJson, NowMs, out var singleCreds, out var singleErr);
        Assert.True(singleOk, singleErr);
        Assert.NotNull(singleCreds);
        Assert.Single(singleCreds!.IceServers);
        Assert.Equal(EdgeTurnCredentialsCodec.DefaultTtlSeconds, singleCreds.TtlSeconds);
    }

    [Theory]
    [InlineData("http://evil.example/turn")]
    [InlineData("https://evil.example/turn")]
    [InlineData("javascript:alert(1)")]
    [InlineData("turn:user:pass@turn.example:3478")]
    [InlineData("turn:turn.example:3478\r\nX-Injected: 1")]
    [InlineData("stun://turn.example:3478")]
    [InlineData("stun::3478")]
    [InlineData("turn:example.com:0")]
    [InlineData("turn:example.com:99999")]
    [InlineData("turn:example.com:abc")]
    [InlineData("turn:example.com:")]
    [InlineData("turn:example.com/path")]
    [InlineData("turn:example.com#frag")]
    public void IsValidIceUrl_RejectsUnsafeSchemesHostsPortsAndInjectedChars(string badUrl)
    {
        Assert.False(EdgeTurnCredentialsCodec.IsValidIceUrl(badUrl));
    }

    [Fact]
    public void TryParse_RejectsTrailingTokensOverflowAndMissingTurnCredentials()
    {
        const string trailingJson = """{"iceServers":[{"urls":"stun:stun.cloudflare.com:3478"}]}trailing""";
        Assert.False(EdgeTurnCredentialsCodec.TryParse(trailingJson, NowMs, out _, out var trailErr));
        Assert.Equal("invalid_json", trailErr);

        const string validStun = """{"ttl":3600,"iceServers":[{"urls":"stun:stun.cloudflare.com:3478"}]}""";
        Assert.False(EdgeTurnCredentialsCodec.TryParse(validStun, long.MaxValue - 1000L, out _, out var overflowErr));
        Assert.Equal("invalid_timestamp", overflowErr);

        const string missingTurnCreds = """
        {
          "iceServers": [
            { "urls": ["turns:turn.cloudflare.com:5349?transport=tcp"] }
          ]
        }
        """;

        Assert.False(EdgeTurnCredentialsCodec.TryParse(missingTurnCreds, NowMs, out _, out var err));
        Assert.Equal("missing_turn_credentials", err);

        const string lowTtlJson = """
        {
          "ttl": 10,
          "iceServers": [{ "urls": "stun:stun.cloudflare.com:3478" }]
        }
        """;
        Assert.True(EdgeTurnCredentialsCodec.TryParse(lowTtlJson, NowMs, out var lowCreds, out _));
        Assert.Equal(EdgeTurnCredentialsCodec.MinTtlSeconds, lowCreds!.TtlSeconds);

        const string highTtlJson = """
        {
          "ttl": 999999,
          "iceServers": [{ "urls": "stun:stun.cloudflare.com:3478" }]
        }
        """;
        Assert.True(EdgeTurnCredentialsCodec.TryParse(highTtlJson, NowMs, out var highCreds, out _));
        Assert.Equal(EdgeTurnCredentialsCodec.MaxTtlSeconds, highCreds!.TtlSeconds);
    }

    [Fact]
    public void ShouldRefresh_AndToStringRedaction_WorkAsExpected()
    {
        var server = new EdgeIceServer(
            new[] { "turns:turn.cloudflare.com:5349?transport=tcp" },
            "u-secret-user-123",
            "top-secret-password-999");
        var creds = new EdgeTurnCredentials(new[] { server }, 120, NowMs, NowMs + 120_000L);

        Assert.False(creds.ShouldRefresh(NowMs + 89_999L, 30_000L));
        Assert.True(creds.ShouldRefresh(NowMs + 90_000L, 30_000L));

        var serverStr = server.ToString();
        Assert.DoesNotContain("top-secret-password-999", serverStr, StringComparison.Ordinal);
        Assert.DoesNotContain("u-secret-user-123", serverStr, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", serverStr, StringComparison.Ordinal);
        Assert.DoesNotContain("top-secret-password-999", creds.ToString(), StringComparison.Ordinal);
    }
}
