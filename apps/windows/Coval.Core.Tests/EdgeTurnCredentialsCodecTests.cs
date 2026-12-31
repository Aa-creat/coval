using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeTurnCredentialsCodecTests
{
    private const long NowMs = 1_770_000_000_000L;

    [Fact]
    public void TryParse_ParsesArrayAndSingleObjectIceServers()
    {
        const string arrayJson = """
        {
          "ttl": 1800,
          "iceServers": [
            { "urls": "stun:stun.cloudflare.com:3478" },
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
    public void IsValidIceUrl_RejectsUnsafeSchemesAndInjectedChars(string badUrl)
    {
        Assert.False(EdgeTurnCredentialsCodec.IsValidIceUrl(badUrl));
    }

    [Fact]
    public void TryParse_RejectsTurnWithoutCredentials_AndClampsTtl()
    {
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
            "u-123",
            "top-secret-password-999");
        var creds = new EdgeTurnCredentials(new[] { server }, 120, NowMs, NowMs + 120_000L);

        Assert.False(creds.ShouldRefresh(NowMs + 89_999L, 30_000L));
        Assert.True(creds.ShouldRefresh(NowMs + 90_000L, 30_000L));

        Assert.DoesNotContain("top-secret-password-999", server.ToString(), StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", server.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("top-secret-password-999", creds.ToString(), StringComparison.Ordinal);
    }
}
