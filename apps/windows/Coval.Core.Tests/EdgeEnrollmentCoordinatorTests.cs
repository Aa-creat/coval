using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeEnrollmentCoordinatorTests
{
    private const string BaseUrl = "https://coval-edge.example.com";
    private const long FixedNowMs = 1_798_000_000_000L;

    private sealed class InspectingHandler(Func<HttpRequestMessage, byte[], HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            byte[] body = request.Content is null
                ? Array.Empty<byte>()
                : await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            return responder(request, body);
        }
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode status, string json)
        => new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task EnrollEs256Async_ProducesVerifiablePopPayloadAndSendsAccessJwtHeader()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string expectedDeviceId = EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(key.ExportSubjectPublicKeyInfo());
        string? observedJwt = null;
        EdgeEnrollmentVerifyResult? verifyResult = null;
        string? observedLabel = null;

        var handler = new InspectingHandler((req, body) =>
        {
            Assert.Equal(HttpMethod.Post, req.Method);
            Assert.Equal("/v1/enroll", req.RequestUri?.AbsolutePath);
            observedJwt = req.Headers.GetValues(EdgeAccountDirectoryClient.AccessJwtHeaderName).Single();

            using JsonDocument doc = JsonDocument.Parse(body);
            JsonElement root = doc.RootElement;
            observedLabel = root.GetProperty("label").GetString();
            var parsed = new EdgeEnrollmentRequest(
                root.GetProperty("deviceId").GetString()!,
                root.GetProperty("alg").GetString()!,
                root.GetProperty("devicePubKeyB64").GetString()!,
                root.GetProperty("timestampMs").GetInt64(),
                root.GetProperty("nonceHex").GetString()!,
                root.GetProperty("popSignatureB64Url").GetString()!);
            verifyResult = EdgeEnrollmentCodec.VerifyEnrollRequest(parsed, FixedNowMs);

            return JsonResponse(
                HttpStatusCode.Created,
                $"{{\"ok\":true,\"deviceId\":\"{expectedDeviceId}\",\"alg\":\"ES256\",\"enrolledAtMs\":{FixedNowMs}}}");
        });

        using var http = new HttpClient(handler);
        using var client = new EdgeAccountDirectoryClient(http);
        var coordinator = new EdgeEnrollmentCoordinator(client, () => FixedNowMs);

        EdgeEnrollOutcome outcome = await coordinator.EnrollEs256Async(
            BaseUrl,
            "cf-access-jwt-token-123",
            key,
            deviceLabel: "  Workstation  ");

        Assert.True(outcome.Ok);
        Assert.Equal(201, outcome.StatusCode);
        Assert.Equal(expectedDeviceId, outcome.DeviceId);
        Assert.Equal("cf-access-jwt-token-123", observedJwt);
        Assert.Equal("Workstation", observedLabel);
        Assert.NotNull(verifyResult);
        Assert.True(verifyResult!.IsValid);
    }

    [Fact]
    public async Task SyncDevicesAsync_SignsPopHeadersWithoutAccessJwt()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        string deviceId = EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(spki);

        var handler = new InspectingHandler((req, body) =>
        {
            Assert.Equal(HttpMethod.Get, req.Method);
            Assert.Equal("/v1/devices", req.RequestUri?.AbsolutePath);
            Assert.False(req.Headers.Contains(EdgeAccountDirectoryClient.AccessJwtHeaderName));

            var headers = new EdgeDeviceRequestHeaders(
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderDeviceId).Single(),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderKeyAlg).Single(),
                long.Parse(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderTimestamp).Single()),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderNonce).Single(),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderSignature).Single());

            EdgeDeviceAuthVerifyResult verified = EdgeDeviceAuthSigner.Verify(
                headers, "GET", "/v1/devices", body, spki, FixedNowMs);
            Assert.True(verified.IsValid);

            return JsonResponse(
                HttpStatusCode.OK,
                $"{{\"ok\":true,\"subject\":\"user@example.com\",\"devices\":[{{\"deviceId\":\"{deviceId}\",\"alg\":\"ES256\",\"spkiBase64\":\"{Convert.ToBase64String(spki)}\",\"subject\":\"user@example.com\",\"enrolledAtMs\":{FixedNowMs}}}]}}");
        });

        using var http = new HttpClient(handler);
        using var client = new EdgeAccountDirectoryClient(http);
        var coordinator = new EdgeEnrollmentCoordinator(client, () => FixedNowMs);

        EdgeDeviceListOutcome outcome = await coordinator.SyncDevicesAsync(BaseUrl, key);

        Assert.True(outcome.Ok);
        Assert.Single(outcome.Devices);
        Assert.Equal(deviceId, outcome.Devices[0].DeviceId);
    }

    [Fact]
    public async Task RevokeDeviceAsync_SignsPopHeadersAndInvokesLocalCallbackOnlyOnServerSuccess()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        string targetId = new('b', 64);
        int callCount = 0;

        var handler = new InspectingHandler((req, body) =>
        {
            callCount++;
            Assert.Equal(HttpMethod.Post, req.Method);
            Assert.Equal("/v1/devices/revoke", req.RequestUri?.AbsolutePath);
            Assert.False(req.Headers.Contains(EdgeAccountDirectoryClient.AccessJwtHeaderName));

            var headers = new EdgeDeviceRequestHeaders(
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderDeviceId).Single(),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderKeyAlg).Single(),
                long.Parse(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderTimestamp).Single()),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderNonce).Single(),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderSignature).Single());

            EdgeDeviceAuthVerifyResult verified = EdgeDeviceAuthSigner.Verify(
                headers, "POST", "/v1/devices/revoke", body, spki, FixedNowMs);
            Assert.True(verified.IsValid);

            using JsonDocument doc = JsonDocument.Parse(body);
            Assert.Equal(targetId, doc.RootElement.GetProperty("deviceId").GetString());
            Assert.Equal(callCount == 1 ? "lost_device" : "retry", doc.RootElement.GetProperty("reason").GetString());

            return callCount == 1
                ? JsonResponse(HttpStatusCode.OK, $"{{\"ok\":true,\"record\":{{\"deviceId\":\"  {targetId.ToUpperInvariant()}  \",\"alg\":\"ES256\",\"spkiBase64\":\"AAAA\",\"subject\":\"u\",\"enrolledAtMs\":1,\"revokedAtMs\":{FixedNowMs}}}}}")
                : JsonResponse(HttpStatusCode.Forbidden, "{\"ok\":false,\"error\":\"forbidden\"}");
        });

        using var http = new HttpClient(handler);
        using var client = new EdgeAccountDirectoryClient(http);
        var coordinator = new EdgeEnrollmentCoordinator(client, () => FixedNowMs);

        List<string> locallyRevoked = [];
        EdgeRevokeOutcome ok = await coordinator.RevokeDeviceAsync(
            BaseUrl, key, targetId, reason: "lost_device", onLocalRevoked: id => locallyRevoked.Add(id));
        Assert.True(ok.Ok);
        Assert.Equal([targetId], locallyRevoked);

        EdgeRevokeOutcome fail = await coordinator.RevokeDeviceAsync(
            BaseUrl, key, targetId, reason: "retry", onLocalRevoked: id => locallyRevoked.Add(id));
        Assert.False(fail.Ok);
        Assert.Single(locallyRevoked);
    }
}
