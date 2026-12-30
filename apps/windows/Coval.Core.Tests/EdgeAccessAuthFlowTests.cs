using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeAccessAuthFlowTests
{
    [Fact]
    public void ComputeCodeChallengeS256_MatchesRfc7636TestVector()
    {
        const string verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        const string expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        Assert.Equal(expected, EdgeAccessAuthFlow.ComputeCodeChallengeS256(verifier));
    }

    [Fact]
    public void BuildWindowsLoopbackRedirectUri_ValidatesPortRange()
    {
        Assert.Equal("http://127.0.0.1:43821/cb", EdgeAccessAuthFlow.BuildWindowsLoopbackRedirectUri(43821));
        Assert.Throws<ArgumentOutOfRangeException>(() => EdgeAccessAuthFlow.BuildWindowsLoopbackRedirectUri(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => EdgeAccessAuthFlow.BuildWindowsLoopbackRedirectUri(65536));
    }

    [Fact]
    public void BuildAuthorizeUrl_RejectsNonRootBaseOrUntrustedRedirect()
    {
        string verifier = EdgeAccessAuthFlow.GenerateCodeVerifier();
        string challenge = EdgeAccessAuthFlow.ComputeCodeChallengeS256(verifier);

        Assert.Throws<ArgumentException>(() =>
            EdgeAccessAuthFlow.BuildAuthorizeUrl("http://edge.example.com", EdgeAccessAuthFlow.AndroidAppLinkRedirectUri, "s1", challenge));
        Assert.Throws<ArgumentException>(() =>
            EdgeAccessAuthFlow.BuildAuthorizeUrl("https://user:pass@edge.example.com", EdgeAccessAuthFlow.AndroidAppLinkRedirectUri, "s1", challenge));
        Assert.Throws<ArgumentException>(() =>
            EdgeAccessAuthFlow.BuildAuthorizeUrl("https://edge.example.com/subpath", EdgeAccessAuthFlow.AndroidAppLinkRedirectUri, "s1", challenge));
        Assert.Throws<ArgumentException>(() =>
            EdgeAccessAuthFlow.BuildAuthorizeUrl("https://edge.example.com/?a=1", EdgeAccessAuthFlow.AndroidAppLinkRedirectUri, "s1", challenge));
        Assert.Throws<ArgumentException>(() =>
            EdgeAccessAuthFlow.BuildAuthorizeUrl("https://edge.example.com/#frag", EdgeAccessAuthFlow.AndroidAppLinkRedirectUri, "s1", challenge));

        Assert.False(EdgeAccessAuthFlow.IsAllowedRedirectUri("https://evil.example.com/cb"));
        Assert.False(EdgeAccessAuthFlow.IsAllowedRedirectUri("coval://edge-enroll:8080"));
        Assert.False(EdgeAccessAuthFlow.IsAllowedRedirectUri("coval://user@edge-enroll"));
        Assert.False(EdgeAccessAuthFlow.IsAllowedRedirectUri("coval://edge-enroll?foo=bar"));
        Assert.False(EdgeAccessAuthFlow.IsAllowedRedirectUri("coval://edge-enroll#frag"));
        Assert.False(EdgeAccessAuthFlow.IsAllowedRedirectUri("http://127.0.0.1:43821/a/../cb"));
        Assert.False(EdgeAccessAuthFlow.IsAllowedRedirectUri("http://user@127.0.0.1:43821/cb"));
    }

    [Fact]
    public void CreateSession_AndValidateCallback_SucceedsOnceAndBlocksReplay()
    {
        string redirect = EdgeAccessAuthFlow.BuildWindowsLoopbackRedirectUri(51234);
        EdgeAccessAuthSession session = EdgeAccessAuthFlow.CreateSession(
            "https://coval-edge.example.workers.dev/",
            redirect,
            nowMonoMs: 1_000,
            ttlMs: 60_000,
            deviceId: "win-device-01");

        Assert.True(EdgeAccessAuthFlow.IsValidCodeVerifier(session.CodeVerifier));
        Assert.Contains("code_challenge_method=S256", session.AuthorizeUrl);
        Assert.Contains("device_id=win-device-01", session.AuthorizeUrl);

        string callback = $"{redirect}?state={Uri.EscapeDataString(session.State)}&code=auth-code-999";
        EdgeAccessCallbackResult first = session.ValidateAndConsumeCallback(callback, nowMonoMs: 10_000);
        Assert.True(first.IsSuccess);
        Assert.Equal("auth-code-999", first.AuthorizationCode);
        Assert.Equal(session.CodeVerifier, first.CodeVerifier);
        Assert.Equal(redirect, first.RedirectUri);
        Assert.True(session.IsConsumed);

        EdgeAccessCallbackResult replay = session.ValidateAndConsumeCallback(callback, nowMonoMs: 10_001);
        Assert.Equal(EdgeAccessCallbackStatus.ReplayDetected, replay.Status);
    }

    [Fact]
    public void ValidateCallback_RejectsWrongStateWithoutAbortingLegitimateCallback()
    {
        EdgeAccessAuthSession session = EdgeAccessAuthFlow.CreateSession(
            "https://coval-edge.example.workers.dev",
            EdgeAccessAuthFlow.AndroidAppLinkRedirectUri,
            nowMonoMs: 5_000,
            ttlMs: 60_000);

        EdgeAccessCallbackResult forged = session.ValidateAndConsumeCallback(
            "coval://edge-enroll?state=wrong-state&code=evil-code",
            nowMonoMs: 6_000);
        Assert.Equal(EdgeAccessCallbackStatus.StateMismatch, forged.Status);
        Assert.False(session.IsConsumed);

        EdgeAccessCallbackResult legit = session.ValidateAndConsumeCallback(
            $"coval://edge-enroll?state={Uri.EscapeDataString(session.State)}&code=real-code",
            nowMonoMs: 7_000);
        Assert.True(legit.IsSuccess);
        Assert.Equal("real-code", legit.AuthorizationCode);
    }

    [Fact]
    public void ValidateCallback_RejectsMalformedEncodingDuplicateParamsFragmentAndUserInfo()
    {
        EdgeAccessAuthSession session = EdgeAccessAuthFlow.CreateSession(
            "https://coval-edge.example.workers.dev",
            EdgeAccessAuthFlow.AndroidAppLinkRedirectUri,
            nowMonoMs: 1_000,
            ttlMs: 60_000);

        Assert.Equal(
            EdgeAccessCallbackStatus.InvalidRedirectUri,
            session.ValidateAndConsumeCallback($"coval://user@edge-enroll?state={session.State}&code=abc", 2_000).Status);
        Assert.Equal(
            EdgeAccessCallbackStatus.InvalidRedirectUri,
            session.ValidateAndConsumeCallback($"coval://edge-enroll?state={session.State}&code=abc#frag", 2_000).Status);
        Assert.Equal(
            EdgeAccessCallbackStatus.InvalidRedirectUri,
            session.ValidateAndConsumeCallback($"coval://edge-enroll?state={session.State}&code=%ZZ", 2_000).Status);
        Assert.Equal(
            EdgeAccessCallbackStatus.InvalidRedirectUri,
            session.ValidateAndConsumeCallback($"coval://edge-enroll?state=evil&state={session.State}&code=abc", 2_000).Status);
        Assert.Equal(
            EdgeAccessCallbackStatus.InvalidRedirectUri,
            session.ValidateAndConsumeCallback($"coval://edge-enroll?state={session.State}&code=a&code=b", 2_000).Status);
        Assert.False(session.IsConsumed);
    }

    [Fact]
    public void ValidateCallback_RejectsExpiredAndProviderErrorAndReplayAfterError()
    {
        EdgeAccessAuthSession expiredSession = EdgeAccessAuthFlow.CreateSession(
            "https://coval-edge.example.workers.dev",
            EdgeAccessAuthFlow.AndroidAppLinkRedirectUri,
            nowMonoMs: 1_000,
            ttlMs: 5_000);
        EdgeAccessCallbackResult exp = expiredSession.ValidateAndConsumeCallback(
            $"coval://edge-enroll?state={Uri.EscapeDataString(expiredSession.State)}&code=abc",
            nowMonoMs: 6_001);
        Assert.Equal(EdgeAccessCallbackStatus.Expired, exp.Status);

        EdgeAccessAuthSession errSession = EdgeAccessAuthFlow.CreateSession(
            "https://coval-edge.example.workers.dev",
            EdgeAccessAuthFlow.AndroidAppLinkRedirectUri,
            nowMonoMs: 1_000,
            ttlMs: 60_000);
        EdgeAccessCallbackResult providerErr = errSession.ValidateAndConsumeCallback(
            $"coval://edge-enroll?state={Uri.EscapeDataString(errSession.State)}&error=access_denied&error_description=User+cancelled",
            nowMonoMs: 2_500);
        Assert.Equal(EdgeAccessCallbackStatus.ProviderError, providerErr.Status);
        Assert.Equal("access_denied", providerErr.ErrorCode);
        Assert.Equal("User cancelled", providerErr.ErrorDescription);
        Assert.True(errSession.IsConsumed);

        EdgeAccessCallbackResult replay = errSession.ValidateAndConsumeCallback(
            $"coval://edge-enroll?state={Uri.EscapeDataString(errSession.State)}&code=late-code",
            nowMonoMs: 2_600);
        Assert.Equal(EdgeAccessCallbackStatus.ReplayDetected, replay.Status);
    }
}
