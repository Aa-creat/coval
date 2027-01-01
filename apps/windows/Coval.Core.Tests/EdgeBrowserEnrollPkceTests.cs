using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeBrowserEnrollPkceTests
{
    private static readonly string EdgeOrigin = $"{Uri.UriSchemeHttps}{Uri.SchemeDelimiter}edge.coval.test";

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => handler(request);
    }

    [Fact]
    public async Task LoopbackListener_IgnoresFavicon_AndValidatesMatchingCallback()
    {
        using var listener = new LoopbackAuthCallbackListener();
        EdgeAccessAuthSession session = EdgeAccessAuthFlow.CreateSession(
            EdgeOrigin,
            listener.RedirectUri,
            nowMonoMs: 1_000L);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task<EdgeAccessCallbackResult> waitTask = listener.WaitForCallbackAsync(session, () => 2_000L, cts.Token);

        using var http = new HttpClient();
        string baseLoopback = $"{Uri.UriSchemeHttp}{Uri.SchemeDelimiter}127.0.0.1:{listener.Port}";
        using HttpResponseMessage fav = await http.GetAsync($"{baseLoopback}/favicon.ico", cts.Token);
        Assert.Equal(HttpStatusCode.NotFound, fav.StatusCode);

        using HttpResponseMessage cb = await http.GetAsync(
            $"{baseLoopback}/cb?code=auth-code-win-42&state={Uri.EscapeDataString(session.State)}",
            cts.Token);
        Assert.Equal(HttpStatusCode.OK, cb.StatusCode);

        EdgeAccessCallbackResult result = await waitTask;
        Assert.True(result.IsSuccess);
        Assert.Equal("auth-code-win-42", result.AuthorizationCode);
        Assert.Equal(session.CodeVerifier, result.CodeVerifier);
        Assert.Equal(listener.RedirectUri, result.RedirectUri);
    }

    [Fact]
    public async Task LoopbackListener_RejectsStateMismatch_With400()
    {
        using var listener = new LoopbackAuthCallbackListener();
        EdgeAccessAuthSession session = EdgeAccessAuthFlow.CreateSession(
            EdgeOrigin,
            listener.RedirectUri,
            nowMonoMs: 1_000L);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task<EdgeAccessCallbackResult> waitTask = listener.WaitForCallbackAsync(session, () => 2_000L, cts.Token);

        using var http = new HttpClient();
        string baseLoopback = $"{Uri.UriSchemeHttp}{Uri.SchemeDelimiter}127.0.0.1:{listener.Port}";
        using HttpResponseMessage cb = await http.GetAsync(
            $"{baseLoopback}/cb?code=auth-code-bad&state=wrong-state",
            cts.Token);
        Assert.Equal(HttpStatusCode.BadRequest, cb.StatusCode);

        EdgeAccessCallbackResult result = await waitTask;
        Assert.False(result.IsSuccess);
        Assert.Equal(EdgeAccessCallbackStatus.StateMismatch, result.Status);
    }

    [Fact]
    public async Task EdgeBrowserEnrollClient_SendsPkceAndEs256PopPayload_AndParses201()
    {
        string? capturedBody = null;
        string? capturedPath = null;
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string expectedDeviceId = Convert.ToHexString(SHA256.HashData(key.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
        string verifier = EdgeAccessAuthFlow.GenerateCodeVerifier();
        string redirectUri = EdgeAccessAuthFlow.BuildWindowsLoopbackRedirectUri(51234);

        var handler = new StubHttpMessageHandler(async req =>
        {
            capturedPath = req.RequestUri?.AbsolutePath;
            capturedBody = await req.Content!.ReadAsStringAsync();
            string respJson = JsonSerializer.Serialize(new
            {
                ok = true,
                deviceId = expectedDeviceId,
                alg = "ES256",
                enrolledAtMs = 1_770_000_000_000L,
                subject = "user-sub-1",
                email = "alice@example.com",
            });
            return new HttpResponseMessage(HttpStatusCode.Created)
            {
                Content = new StringContent(respJson, Encoding.UTF8, "application/json"),
            };
        });
        using var http = new HttpClient(handler);
        using var client = new EdgeBrowserEnrollClient(http, ownsHttp: false, clockMs: () => 1_770_000_000_000L);

        EdgeEnrollOutcome outcome = await client.CompleteEs256Async(
            EdgeOrigin,
            "one-time-code-xyz",
            verifier,
            redirectUri,
            key,
            deviceLabel: "Alice-PC");

        Assert.True(outcome.Ok);
        Assert.Equal(201, outcome.StatusCode);
        Assert.Equal(expectedDeviceId, outcome.DeviceId);
        Assert.Equal("ES256", outcome.Alg);
        Assert.Equal(EdgeBrowserEnrollClient.CompletePath, capturedPath);

        Assert.NotNull(capturedBody);
        using JsonDocument doc = JsonDocument.Parse(capturedBody!);
        Assert.Equal("one-time-code-xyz", doc.RootElement.GetProperty("code").GetString());
        Assert.Equal(verifier, doc.RootElement.GetProperty("codeVerifier").GetString());
        Assert.Equal(redirectUri, doc.RootElement.GetProperty("redirectUri").GetString());
        Assert.Equal(expectedDeviceId, doc.RootElement.GetProperty("deviceId").GetString());
        Assert.Equal("Alice-PC", doc.RootElement.GetProperty("label").GetString());
        Assert.False(string.IsNullOrWhiteSpace(doc.RootElement.GetProperty("popSignatureB64Url").GetString()));
    }

    [Fact]
    public async Task EdgeBrowserEnrollClient_RejectsInvalidInputsFailClosed()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var client = new EdgeBrowserEnrollClient();
        string validVerifier = EdgeAccessAuthFlow.GenerateCodeVerifier();
        string validRedirect = EdgeAccessAuthFlow.BuildWindowsLoopbackRedirectUri(51234);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.CompleteEs256Async(EdgeOrigin, "code", "short", validRedirect, key));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.CompleteEs256Async(EdgeOrigin, "code", validVerifier, $"{Uri.UriSchemeHttps}{Uri.SchemeDelimiter}evil.test/cb", key));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.CompleteEs256Async($"{Uri.UriSchemeHttp}{Uri.SchemeDelimiter}insecure.test", "code", validVerifier, validRedirect, key));
    }
}
