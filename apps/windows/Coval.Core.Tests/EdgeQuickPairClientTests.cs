using System.Net;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeQuickPairClientTests
{
    private const string TargetDeviceId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string SampleRequestId = "0123456789abcdef0123456789abcdef";
    private static readonly string SamplePubKey = new('A', 43);
    private static readonly string SampleKemCt = new('B', 64);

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
    public async Task CreatePendingAcceptAndStatus_EndToEndWithEs256PopAndHybridKem()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = ecdsa.ExportSubjectPublicKeyInfo();
        EdgeRequestPopSigner signer = (method, path, body) =>
            EdgeDeviceAuthSigner.SignEs256(ecdsa, method, path, body, 1735600000000L);

        var verifiedPaths = new List<string>();
        string? capturedCreateBody = null;
        string? capturedAcceptBody = null;

        using var http = new HttpClient(new StubHttpHandler((req, body) =>
        {
            string absPath = req.RequestUri!.AbsolutePath;
            var hdrs = new EdgeDeviceRequestHeaders(
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderDeviceId).Single(),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderKeyAlg).Single(),
                long.Parse(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderTimestamp).Single(), System.Globalization.CultureInfo.InvariantCulture),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderNonce).Single(),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderSignature).Single());
            var check = EdgeDeviceAuthSigner.Verify(hdrs, req.Method.Method, absPath, body, spki, nowMs: hdrs.TimestampMs);
            Assert.True(check.IsValid);
            verifiedPaths.Add(absPath);

            return absPath switch
            {
                EdgeQuickPairClient.RequestPath => CaptureAndRespond(body, s => capturedCreateBody = s, HttpStatusCode.Created,
                    $$"""{"ok":true,"request":{"requestId":"{{SampleRequestId}}","callerDeviceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","targetDeviceId":"{{TargetDeviceId}}","alg":"X25519MLKEM768","status":"pending","createdAtMs":1735600000000,"expiresAtMs":1735600180000,"callerLabel":"My Desktop","callerEphemeralPubKeyB64":"{{SamplePubKey}}" } }"""),
                EdgeQuickPairClient.PendingPath => JsonResp(HttpStatusCode.OK,
                    $$"""{"ok":true,"requests":[{"requestId":"{{SampleRequestId}}","callerDeviceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","targetDeviceId":"{{TargetDeviceId}}","alg":"X25519MLKEM768","status":"pending","createdAtMs":1735600000000,"expiresAtMs":1735600180000,"callerLabel":"My Desktop","callerEphemeralPubKeyB64":"{{SamplePubKey}}"}]}"""),
                EdgeQuickPairClient.AcceptPath => CaptureAndRespond(body, s => capturedAcceptBody = s, HttpStatusCode.OK,
                    $$"""{"ok":true,"status":"accepted","request":{"requestId":"{{SampleRequestId}}","callerDeviceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","targetDeviceId":"{{TargetDeviceId}}","alg":"X25519MLKEM768","status":"accepted","createdAtMs":1735600000000,"expiresAtMs":1735600180000,"responderEphemeralPubKeyB64":"{{SamplePubKey}}","kemCiphertextB64":"{{SampleKemCt}}" } }"""),
                EdgeQuickPairClient.StatusPath => JsonResp(HttpStatusCode.OK,
                    $$"""{"ok":true,"status":"accepted","request":{"requestId":"{{SampleRequestId}}","callerDeviceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","targetDeviceId":"{{TargetDeviceId}}","alg":"X25519MLKEM768","status":"accepted","createdAtMs":1735600000000,"expiresAtMs":1735600180000,"responderEphemeralPubKeyB64":"{{SamplePubKey}}","kemCiphertextB64":"{{SampleKemCt}}" } }"""),
                EdgeQuickPairClient.CancelPath => JsonResp(HttpStatusCode.OK, """{"ok":true,"status":"cancelled"}"""),
                EdgeQuickPairClient.RejectPath => JsonResp(HttpStatusCode.OK, """{"ok":true,"status":"rejected"}"""),
                _ => new HttpResponseMessage(HttpStatusCode.NotFound),
            };
        }));

        using var client = new EdgeQuickPairClient(http, defaultPopSigner: signer);

        var created = await client.CreateRequestAsync(
            "https://edge.example.test", SampleRequestId, TargetDeviceId, SamplePubKey,
            alg: EdgeQuickPairClient.AlgX25519MlKem768, ttlMs: 120_000, callerLabel: "My Desktop");
        Assert.True(created.Ok);
        Assert.Equal(SampleRequestId, created.RequestId);
        Assert.Contains("\"callerEphemeralPubKeyB64\":", capturedCreateBody, StringComparison.Ordinal);
        Assert.Contains("\"ttlMs\":120000", capturedCreateBody, StringComparison.Ordinal);
        Assert.Contains("\"callerLabel\":\"My Desktop\"", capturedCreateBody, StringComparison.Ordinal);

        var pending = await client.ListPendingAsync("https://edge.example.test");
        Assert.True(pending.Ok);
        Assert.Single(pending.Requests);
        Assert.Equal("My Desktop", pending.Requests[0].CallerLabel);

        var accepted = await client.AcceptRequestAsync(
            "https://edge.example.test", SampleRequestId, SamplePubKey,
            alg: EdgeQuickPairClient.AlgX25519MlKem768, kemCiphertextB64: SampleKemCt);
        Assert.True(accepted.Ok);
        Assert.Equal("accepted", accepted.Status);
        Assert.Contains(SampleKemCt, capturedAcceptBody, StringComparison.Ordinal);

        var status = await client.GetStatusAsync("https://edge.example.test", SampleRequestId);
        Assert.True(status.Ok);
        Assert.Equal(SampleKemCt, status.Request?.KemCiphertextB64);

        var cancelled = await client.RejectOrCancelAsync("https://edge.example.test", SampleRequestId, "cancel");
        Assert.True(cancelled.Ok);
        Assert.Equal("cancelled", cancelled.Status);

        var rejected = await client.RejectOrCancelAsync("https://edge.example.test", SampleRequestId, "reject");
        Assert.True(rejected.Ok);
        Assert.Equal("rejected", rejected.Status);

        Assert.Equal(6, verifiedPaths.Count);
        Assert.Contains(EdgeQuickPairClient.CancelPath, verifiedPaths);
        Assert.Contains(EdgeQuickPairClient.RejectPath, verifiedPaths);
    }

    [Fact]
    public async Task RejectsInvalidInputsOriginKemMismatchAndOversizedResponses()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        EdgeRequestPopSigner signer = (m, p, b) => EdgeDeviceAuthSigner.SignEs256(ecdsa, m, p, b, 1735600000000L);
        using var http = new HttpClient(new StubHttpHandler((_, _) => JsonResp(HttpStatusCode.OK, "not-json")));
        using var client = new EdgeQuickPairClient(http, defaultPopSigner: signer);

        await Assert.ThrowsAsync<ArgumentException>(() => client.ListPendingAsync("http://edge.example.test"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.ListPendingAsync("https://user:pass@edge.example.test"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.ListPendingAsync("https://edge.example.test/prefix"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.CreateRequestAsync("https://edge.example.test", "not-hex-id", TargetDeviceId, SamplePubKey));
        await Assert.ThrowsAsync<ArgumentException>(() => client.CreateRequestAsync("https://edge.example.test", SampleRequestId, TargetDeviceId, SamplePubKey + "=="));
        await Assert.ThrowsAsync<ArgumentException>(() => client.CreateRequestAsync("https://edge.example.test", SampleRequestId, TargetDeviceId, SamplePubKey, alg: "RSA"));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.CreateRequestAsync("https://edge.example.test", SampleRequestId, TargetDeviceId, SamplePubKey, ttlMs: 9_999));
        await Assert.ThrowsAsync<ArgumentException>(() => client.AcceptRequestAsync("https://edge.example.test", SampleRequestId, SamplePubKey, alg: EdgeQuickPairClient.AlgX25519, kemCiphertextB64: SampleKemCt));
        await Assert.ThrowsAsync<ArgumentException>(() => client.RejectOrCancelAsync("https://edge.example.test", SampleRequestId, "delete"));

        var malformed = await client.ListPendingAsync("https://edge.example.test");
        Assert.False(malformed.Ok);
        Assert.Equal("invalid_json_response", malformed.Error);

        using var oversizedHttp = new HttpClient(new StubHttpHandler((_, _) =>
            JsonResp(HttpStatusCode.OK, new string('A', EdgeEnrollmentHttpClient.MaxResponseBodyBytes + 32))));
        using var oversizedClient = new EdgeQuickPairClient(oversizedHttp, defaultPopSigner: signer);
        await Assert.ThrowsAsync<InvalidDataException>(() => oversizedClient.ListPendingAsync("https://edge.example.test"));
    }

    private static HttpResponseMessage CaptureAndRespond(byte[] body, Action<string> capture, HttpStatusCode status, string json)
    {
        capture(Encoding.UTF8.GetString(body));
        return JsonResp(status, json);
    }

    private static HttpResponseMessage JsonResp(HttpStatusCode status, string json) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
}
