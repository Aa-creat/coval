using System.Net;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeEnrollmentHttpClientTests
{
    private const string HttpsScheme = "https";
    private const string HttpScheme = "http";
    private static readonly string EdgeOrigin = $"{HttpsScheme}://localhost:8443";

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        public HttpRequestMessage? LastRequest { get; private set; }
        public string? LastBody { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            LastRequest = request;
            LastBody = request.Content is not null
                ? await request.Content.ReadAsStringAsync(ct).ConfigureAwait(false)
                : null;
            return responder(request);
        }
    }

    [Fact]
    public void ValidateBaseUrl_EnforcesHttpsAndRejectsUnsafeInputs()
    {
        Uri ok = EdgeEnrollmentHttpClient.ValidateBaseUrl(EdgeOrigin);
        Assert.Equal($"{EdgeOrigin}/", ok.AbsoluteUri);

        Assert.Throws<ArgumentException>(() =>
            EdgeEnrollmentHttpClient.ValidateBaseUrl($"{HttpScheme}://localhost:8080"));
        Assert.Throws<ArgumentException>(() =>
            EdgeEnrollmentHttpClient.ValidateBaseUrl($"{HttpsScheme}://user:pass@localhost:8443"));
        Assert.Throws<ArgumentException>(() =>
            EdgeEnrollmentHttpClient.ValidateBaseUrl($"{EdgeOrigin}/api?x=1"));
        Assert.Throws<ArgumentException>(() =>
            EdgeEnrollmentHttpClient.ValidateBaseUrl($"{EdgeOrigin}\r\nX-Inject: 1"));
        Assert.Throws<ArgumentException>(() =>
            EdgeEnrollmentHttpClient.ValidateBaseUrl($"{EdgeOrigin}\r\n"));
        Assert.Throws<ArgumentException>(() =>
            EdgeEnrollmentHttpClient.ValidateBaseUrl($"{HttpsScheme}:///no-host"));

        Uri loopback = EdgeEnrollmentHttpClient.ValidateBaseUrl(
            $"{HttpScheme}://127.0.0.1:8787", allowLoopbackHttp: true);
        Assert.Equal($"{HttpScheme}://127.0.0.1:8787/", loopback.AbsoluteUri);
    }

    [Fact]
    public async Task SendEnrollAsync_SendsAccessJwtAndParsesCreatedResponse()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        const long nowMs = 1_750_000_000_000L;
        EdgeEnrollmentRequest enrollReq = EdgeEnrollmentCodec.CreateEs256EnrollRequest(
            key, nowMs, new string('a', 32));

        var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.Created)
        {
            Content = new StringContent(
                $"{{\"ok\":true,\"deviceId\":\"{enrollReq.DeviceId}\",\"alg\":\"ES256\",\"enrolledAtMs\":{nowMs}}}",
                Encoding.UTF8,
                "application/json"),
        });
        using var client = new HttpClient(handler);

        EdgeEnrollHttpOutcome outcome = await EdgeEnrollmentHttpClient.SendEnrollAsync(
            client, EdgeOrigin, "eyJhbGciOiJFUzI1NiJ9.e30.sig", enrollReq, "Surface Laptop");

        Assert.True(outcome.IsSuccess);
        Assert.Equal(201, outcome.StatusCode);
        Assert.Equal(enrollReq.DeviceId, outcome.DeviceId);
        Assert.Equal("ES256", outcome.Alg);
        Assert.NotNull(handler.LastRequest);
        Assert.Equal($"{EdgeOrigin}/v1/enroll", handler.LastRequest!.RequestUri!.AbsoluteUri);
        Assert.Equal(
            "eyJhbGciOiJFUzI1NiJ9.e30.sig",
            handler.LastRequest.Headers.GetValues(EdgeEnrollmentHttpClient.HeaderAccessJwt).Single());
        Assert.Contains("\"label\":\"Surface Laptop\"", handler.LastBody);
    }

    [Fact]
    public void BuildSignedDeviceRequest_AttachesAllPopHeadersAndVerifies()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        byte[] body = Encoding.UTF8.GetBytes("{\"target\":\"peer1\"}");
        const long nowMs = 1_750_000_000_000L;

        EdgeDeviceRequestHeaders signed = EdgeDeviceAuthSigner.SignEs256(
            key, "POST", "/v1/wake", body, nowMs, new string('b', 32));
        using HttpRequestMessage req = EdgeEnrollmentHttpClient.BuildSignedDeviceRequest(
            EdgeOrigin, "POST", "/v1/wake", body, signed);

        Assert.Equal(HttpMethod.Post, req.Method);
        Assert.Equal($"{EdgeOrigin}/v1/wake", req.RequestUri!.AbsoluteUri);
        Assert.Equal(signed.DeviceId, req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderDeviceId).Single());
        Assert.Equal(signed.SignatureB64Url, req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderSignature).Single());

        EdgeDeviceAuthVerifyResult verify = EdgeDeviceAuthSigner.Verify(
            signed, "POST", "/v1/wake", body, spki, nowMs);
        Assert.True(verify.IsValid);
    }

    [Fact]
    public void ParseEnrollResponse_HandlesErrorStatusesAndRetryAfter()
    {
        EdgeEnrollHttpOutcome limited = EdgeEnrollmentHttpClient.ParseEnrollResponse(
            429, "{\"ok\":false,\"error\":\"rate_limited\"}", "45");
        Assert.False(limited.IsSuccess);
        Assert.Equal(429, limited.StatusCode);
        Assert.Equal("rate_limited", limited.ErrorCode);
        Assert.Equal(45, limited.RetryAfterSec);

        EdgeEnrollHttpOutcome pqcMissing = EdgeEnrollmentHttpClient.ParseEnrollResponse(
            501, "{\"ok\":false,\"error\":\"pqc_verifier_unavailable\"}");
        Assert.False(pqcMissing.IsSuccess);
        Assert.Equal("pqc_verifier_unavailable", pqcMissing.ErrorCode);

        EdgeEnrollHttpOutcome nonJson = EdgeEnrollmentHttpClient.ParseEnrollResponse(403, "forbidden");
        Assert.False(nonJson.IsSuccess);
        Assert.Equal("forbidden", nonJson.ErrorCode);

        EdgeEnrollHttpOutcome negRetry = EdgeEnrollmentHttpClient.ParseEnrollResponse(
            429, "{\"ok\":false,\"error\":\"rate_limited\",\"retryAfterSec\":-5}", "12");
        Assert.Equal(12, negRetry.RetryAfterSec);
    }

    [Fact]
    public async Task SendEnrollAsync_RejectsTrailingControlCharsInJwtAndOversizedResponseBody()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        EdgeEnrollmentRequest enrollReq = EdgeEnrollmentCodec.CreateEs256EnrollRequest(
            key, 1_750_000_000_000L, new string('c', 32));

        Assert.Throws<ArgumentException>(() => EdgeEnrollmentHttpClient.BuildEnrollHttpRequest(
            EdgeOrigin, "eyJhbGciOiJFUzI1NiJ9.e30.sig\r\n", enrollReq));

        var bigHandler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(new byte[EdgeEnrollmentHttpClient.MaxResponseBodyBytes + 1]),
        });
        using var client = new HttpClient(bigHandler);
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            EdgeEnrollmentHttpClient.SendEnrollAsync(client, EdgeOrigin, "eyJhbGciOiJFUzI1NiJ9.e30.sig", enrollReq));

        using HttpClient defaultClient = EdgeEnrollmentHttpClient.CreateDefaultHttpClient(TimeSpan.FromSeconds(5));
        Assert.Equal(TimeSpan.FromSeconds(5), defaultClient.Timeout);
    }
}
