using System.Net;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeAccountDirectoryClientTests
{
    private const string SampleDeviceId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string OtherDeviceId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    private sealed class StubHttpHandler(Func<HttpRequestMessage, byte[], HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            byte[] body = request.Content is null
                ? []
                : await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            return responder(request, body);
        }
    }

    [Fact]
    public async Task EnrollAsync_SendsAccessJwtAndPopPayload_Parses201()
    {
        string? capturedJwt = null;
        string? capturedPath = null;
        string? capturedBody = null;

        using var http = new HttpClient(new StubHttpHandler((req, body) =>
        {
            capturedPath = req.RequestUri?.AbsolutePath;
            capturedJwt = req.Headers.GetValues(EdgeAccountDirectoryClient.AccessJwtHeaderName).Single();
            capturedBody = Encoding.UTF8.GetString(body);
            return new HttpResponseMessage(HttpStatusCode.Created)
            {
                Content = new StringContent(
                    """{"ok":true,"deviceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","alg":"ES256","enrolledAtMs":1735600000000}""",
                    Encoding.UTF8,
                    "application/json"),
            };
        }));

        using var client = new EdgeAccountDirectoryClient(http);
        var outcome = await client.EnrollAsync(
            "https://edge.example.test/",
            "header.payload.sig",
            new EdgeEnrollRequest(
                SampleDeviceId,
                "ES256",
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtest",
                1735600000000L,
                "0123456789abcdef0123456789abcdef",
                "popSigB64Url",
                "My PC"));

        Assert.True(outcome.Ok);
        Assert.Equal(201, outcome.StatusCode);
        Assert.Equal("/v1/enroll", capturedPath);
        Assert.Equal("header.payload.sig", capturedJwt);
        Assert.Equal(SampleDeviceId, outcome.DeviceId);
        Assert.Equal("ES256", outcome.Alg);
        Assert.Equal(1735600000000L, outcome.EnrolledAtMs);
        Assert.Contains("\"label\":\"My PC\"", capturedBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ListDevicesAsync_WithEs256PopSigner_VerifiesSignatureAndParsesDevices()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = ecdsa.ExportSubjectPublicKeyInfo();
        EdgeDeviceAuthVerifyResult? verifyResult = null;

        using var http = new HttpClient(new StubHttpHandler((req, body) =>
        {
            var hdrs = new EdgeDeviceRequestHeaders(
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderDeviceId).Single(),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderKeyAlg).Single(),
                long.Parse(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderTimestamp).Single(), System.Globalization.CultureInfo.InvariantCulture),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderNonce).Single(),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderSignature).Single());
            verifyResult = EdgeDeviceAuthSigner.Verify(
                hdrs,
                "GET",
                "/v1/devices",
                body,
                spki,
                nowMs: hdrs.TimestampMs);

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"ok":true,"subject":"user@example.com","devices":[{"deviceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","alg":"ES256","spkiBase64":"AAAA","subject":"user@example.com","enrolledAtMs":1735600000000,"label":"Phone"}]}""",
                    Encoding.UTF8,
                    "application/json"),
            };
        }));

        EdgeRequestPopSigner signer = (method, path, body) =>
            EdgeDeviceAuthSigner.SignEs256(ecdsa, method, path, body, 1735600000000L);

        using var client = new EdgeAccountDirectoryClient(http, defaultPopSigner: signer);
        var outcome = await client.ListDevicesAsync("https://edge.example.test");

        Assert.NotNull(verifyResult);
        Assert.True(verifyResult!.IsValid);
        Assert.True(outcome.Ok);
        Assert.Equal("user@example.com", outcome.Subject);
        Assert.Single(outcome.Devices);
        Assert.Equal("Phone", outcome.Devices[0].Label);
        Assert.False(outcome.Devices[0].IsRevoked);
    }

    [Fact]
    public async Task RevokeDeviceAsync_SignsExactBodyBytes_AndParsesRevokedRecord()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = ecdsa.ExportSubjectPublicKeyInfo();
        EdgeDeviceAuthVerifyResult? verifyResult = null;
        string? capturedBody = null;

        using var http = new HttpClient(new StubHttpHandler((req, body) =>
        {
            capturedBody = Encoding.UTF8.GetString(body);
            var hdrs = new EdgeDeviceRequestHeaders(
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderDeviceId).Single(),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderKeyAlg).Single(),
                long.Parse(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderTimestamp).Single(), System.Globalization.CultureInfo.InvariantCulture),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderNonce).Single(),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderSignature).Single());
            verifyResult = EdgeDeviceAuthSigner.Verify(
                hdrs,
                "POST",
                "/v1/devices/revoke",
                body,
                spki,
                nowMs: hdrs.TimestampMs);

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"ok":true,"record":{"deviceId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","alg":"ES256","spkiBase64":"BBBB","subject":"user@example.com","enrolledAtMs":1735600000000,"revokedAtMs":1735600123000,"revokeReason":"lost phone"}}""",
                    Encoding.UTF8,
                    "application/json"),
            };
        }));

        EdgeRequestPopSigner signer = (method, path, body) =>
            EdgeDeviceAuthSigner.SignEs256(ecdsa, method, path, body, 1735600000000L);

        using var client = new EdgeAccountDirectoryClient(http, defaultPopSigner: signer);
        var outcome = await client.RevokeDeviceAsync("https://edge.example.test", OtherDeviceId.ToUpperInvariant(), "lost phone");

        Assert.NotNull(verifyResult);
        Assert.True(verifyResult!.IsValid);
        Assert.True(outcome.Ok);
        Assert.NotNull(outcome.Record);
        Assert.True(outcome.Record!.IsRevoked);
        Assert.Equal("lost phone", outcome.Record.RevokeReason);
        Assert.Contains(OtherDeviceId, capturedBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RejectsNonHttpsNonOriginAndInvalidInputs()
    {
        using var http = new HttpClient(new StubHttpHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)));
        using var client = new EdgeAccountDirectoryClient(http);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.ListDevicesAsync("http://edge.example.test", accessJwt: "a.b.c"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.ListDevicesAsync("https://user:pass@edge.example.test", accessJwt: "a.b.c"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.ListDevicesAsync("https://edge.example.test?a=1", accessJwt: "a.b.c"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.ListDevicesAsync("https://edge.example.test#frag", accessJwt: "a.b.c"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.ListDevicesAsync("https://edge.example.test/prefix", accessJwt: "a.b.c"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.ListDevicesAsync("https://edge.example.test"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.RevokeDeviceAsync("https://edge.example.test", "not-hex", accessJwt: "a.b.c"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.RevokeDeviceAsync("https://edge.example.test", SampleDeviceId, new string('a', 129), accessJwt: "a.b.c"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.RevokeDeviceAsync("https://edge.example.test", SampleDeviceId, "bad\nreason", accessJwt: "a.b.c"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.EnrollAsync(
                "https://edge.example.test",
                "a.b.c",
                new EdgeEnrollRequest("not-hex", "ES256", "pub", 1L, "0123456789abcdef0123456789abcdef", "sig")));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.EnrollAsync(
                "https://edge.example.test",
                "bad\r\njwt",
                new EdgeEnrollRequest(SampleDeviceId, "ES256", "pub", 1L, "0123456789abcdef0123456789abcdef", "sig")));
    }

    [Fact]
    public async Task HandlesRateLimitRetryAfter_SanitizesError_AndRejectsOversizedBody()
    {
        using var http429 = new HttpClient(new StubHttpHandler((_, _) =>
        {
            var resp = new HttpResponseMessage((HttpStatusCode)429)
            {
                Content = new StringContent(
                    "{\"ok\":false,\"error\":\"rate_limited\r\n" + new string('x', 200) + "\"}",
                    Encoding.UTF8,
                    "application/json"),
            };
            resp.Headers.TryAddWithoutValidation("Retry-After", "45");
            return resp;
        }));
        using var client429 = new EdgeAccountDirectoryClient(http429);
        var rateLimited = await client429.ListDevicesAsync("https://edge.example.test", accessJwt: "a.b.c");
        Assert.False(rateLimited.Ok);
        Assert.Equal(429, rateLimited.StatusCode);
        Assert.Equal(45, rateLimited.RetryAfterSec);
        Assert.NotNull(rateLimited.Error);
        Assert.True(rateLimited.Error!.Length <= 128);
        Assert.DoesNotContain('\n', rateLimited.Error);

        using var httpBadJson = new HttpClient(new StubHttpHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("<html>proxy</html>", Encoding.UTF8, "text/html"),
        }));
        using var clientBadJson = new EdgeAccountDirectoryClient(httpBadJson);
        var malformed = await clientBadJson.ListDevicesAsync("https://edge.example.test", accessJwt: "a.b.c");
        Assert.False(malformed.Ok);
        Assert.Equal("invalid_json_response", malformed.Error);

        using var httpOversized = new HttpClient(new StubHttpHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(new string('A', EdgeEnrollmentHttpClient.MaxResponseBodyBytes + 64), Encoding.UTF8, "application/json"),
        }));
        using var clientOversized = new EdgeAccountDirectoryClient(httpOversized);
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            clientOversized.ListDevicesAsync("https://edge.example.test", accessJwt: "a.b.c"));
    }
}
