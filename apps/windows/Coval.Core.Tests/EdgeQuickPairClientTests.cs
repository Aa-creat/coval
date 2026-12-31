using System.Net;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeQuickPairClientTests
{
    private const string TargetDeviceId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string FakePubKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string FakeKemCt = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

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
    public async Task QuickPairFlow_CreatePendingAcceptStatusReject_VerifiesPopAndPqcKem()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = ecdsa.ExportSubjectPublicKeyInfo();
        EdgeRequestPopSigner signer = (method, path, body) =>
            EdgeDeviceAuthSigner.SignEs256(ecdsa, method, path, body, 1735600000000L);

        var verifiedPaths = new List<string>();
        string? capturedAcceptBody = null;

        using var http = new HttpClient(new StubHttpHandler((req, body) =>
        {
            string canonicalPath = req.RequestUri!.AbsolutePath;
            var hdrs = new EdgeDeviceRequestHeaders(
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderDeviceId).Single(),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderKeyAlg).Single(),
                long.Parse(req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderTimestamp).Single(), System.Globalization.CultureInfo.InvariantCulture),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderNonce).Single(),
                req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderSignature).Single());
            var check = EdgeDeviceAuthSigner.Verify(hdrs, req.Method.Method, canonicalPath, body, spki, nowMs: hdrs.TimestampMs);
            Assert.True(check.IsValid);
            verifiedPaths.Add($"{req.Method.Method} {req.RequestUri.PathAndQuery}");

            return canonicalPath switch
            {
                EdgeQuickPairClient.RequestPath => JsonResp(HttpStatusCode.Created, """{"ok":true,"requestId":"req-12345678","expiresAtMs":1735600180000}"""),
                EdgeQuickPairClient.PendingPath => JsonResp(HttpStatusCode.OK, """{"ok":true,"requests":[{"requestId":"req-12345678","initiatorDeviceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","targetDeviceId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","alg":"X25519MLKEM768","status":"pending","createdAtMs":1735600000000,"expiresAtMs":1735600180000,"initiatorLabel":"Laptop"}]}"""),
                EdgeQuickPairClient.AcceptPath => AcceptResp(body, out capturedAcceptBody),
                EdgeQuickPairClient.StatusPath => JsonResp(HttpStatusCode.OK, """{"ok":true,"status":"accepted","request":{"requestId":"req-12345678","initiatorDeviceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","targetDeviceId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","alg":"X25519MLKEM768","status":"accepted","createdAtMs":1735600000000,"expiresAtMs":1735600180000,"responderEphemeralPubKeyB64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","kemCiphertextB64":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}}"""),
                EdgeQuickPairClient.RejectPath => JsonResp(HttpStatusCode.OK, """{"ok":true,"status":"cancelled"}"""),
                _ => new HttpResponseMessage(HttpStatusCode.NotFound),
            };
        }));

        using var client = new EdgeQuickPairClient(http, defaultPopSigner: signer);

        var created = await client.CreateRequestAsync(
            "https://edge.example.test",
            TargetDeviceId,
            FakePubKey,
            EdgeQuickPairClient.AlgX25519MlKem768,
            ttlSec: 120,
            initiatorLabel: "Laptop");
        Assert.True(created.Ok);
        Assert.Equal("req-12345678", created.RequestId);

        var pending = await client.ListPendingAsync("https://edge.example.test");
        Assert.True(pending.Ok);
        Assert.Single(pending.Requests);
        Assert.Equal(EdgeQuickPairClient.AlgX25519MlKem768, pending.Requests[0].Alg);

        var accepted = await client.AcceptRequestAsync(
            "https://edge.example.test",
            "req-12345678",
            FakePubKey,
            EdgeQuickPairClient.AlgX25519MlKem768,
            kemCiphertextB64: FakeKemCt);
        Assert.True(accepted.Ok);
        Assert.Equal("accepted", accepted.Status);
        Assert.Contains("\"kemCiphertextB64\":", capturedAcceptBody, StringComparison.Ordinal);

        var status = await client.GetStatusAsync("https://edge.example.test", "req-12345678");
        Assert.True(status.Ok);
        Assert.Equal("accepted", status.Status);
        Assert.Equal(FakeKemCt, status.Request?.KemCiphertextB64);

        var cancelled = await client.RejectOrCancelAsync("https://edge.example.test", "req-12345678", "cancel");
        Assert.True(cancelled.Ok);
        Assert.Equal("cancelled", cancelled.Status);

        Assert.Contains("GET /v1/pair/status?requestId=req-12345678", verifiedPaths);
    }

    [Fact]
    public async Task RejectsInvalidInputsAndNonHttps()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        EdgeRequestPopSigner signer = (method, path, body) =>
            EdgeDeviceAuthSigner.SignEs256(ecdsa, method, path, body, 1735600000000L);
        using var http = new HttpClient(new StubHttpHandler((_, _) => JsonResp(HttpStatusCode.OK, """{"ok":true}""")));
        using var client = new EdgeQuickPairClient(http, defaultPopSigner: signer);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.ListPendingAsync("http://edge.example.test"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.CreateRequestAsync("https://edge.example.test", TargetDeviceId, FakePubKey, "RSA-2048"));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            client.CreateRequestAsync("https://edge.example.test", TargetDeviceId, FakePubKey, ttlSec: 999));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.RejectOrCancelAsync("https://edge.example.test", "req-12345678", "approve"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.GetStatusAsync("https://edge.example.test", "../evil"));
    }

    private static HttpResponseMessage AcceptResp(byte[] body, out string? captured)
    {
        captured = Encoding.UTF8.GetString(body);
        return JsonResp(HttpStatusCode.OK, """{"ok":true,"status":"accepted"}""");
    }

    private static HttpResponseMessage JsonResp(HttpStatusCode code, string json) =>
        new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
}
