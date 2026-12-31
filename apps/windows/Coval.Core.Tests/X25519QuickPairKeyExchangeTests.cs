using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class X25519QuickPairKeyExchangeTests
{
    private static readonly string CallerId = new('a', 64);
    private static readonly string TargetId = new('b', 64);
    private const string ReqId = "0123456789abcdef0123456789abcdef";

    [Fact]
    public void X25519Primitive_MatchesRfc7748Section61TestVectors()
    {
        byte[] s1 = Convert.FromHexString("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        byte[] u1 = Convert.FromHexString("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        Assert.Equal(
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            Convert.ToHexString(X25519Primitive.ScalarMult(s1, u1)).ToLowerInvariant());

        byte[] s2 = Convert.FromHexString("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        byte[] u2 = Convert.FromHexString("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        Assert.Equal(
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            Convert.ToHexString(X25519Primitive.ScalarMult(s2, u2)).ToLowerInvariant());

        byte[] alicePriv = Convert.FromHexString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        byte[] bobPriv = Convert.FromHexString("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        byte[] alicePub = X25519Primitive.DerivePublicKey(alicePriv);
        byte[] bobPub = X25519Primitive.DerivePublicKey(bobPriv);

        Assert.Equal(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            Convert.ToHexString(alicePub).ToLowerInvariant());
        Assert.Equal(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            Convert.ToHexString(bobPub).ToLowerInvariant());

        string sharedAb = Convert.ToHexString(X25519Primitive.ScalarMult(alicePriv, bobPub)).ToLowerInvariant();
        string sharedBa = Convert.ToHexString(X25519Primitive.ScalarMult(bobPriv, alicePub)).ToLowerInvariant();
        Assert.Equal("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", sharedAb);
        Assert.Equal(sharedAb, sharedBa);
    }

    [Fact]
    public void X25519Primitive_RejectsLowOrderAllZeroPoint()
    {
        byte[] priv = X25519Primitive.GeneratePrivateKey();
        byte[] zeroPoint = new byte[32];
        Assert.Throws<CryptographicException>(() => X25519Primitive.ScalarMult(priv, zeroPoint));
    }

    [Fact]
    public void X25519QuickPairKeyExchange_ClassicalRoundTrip_ProducesIdenticalSecret_AndConsumesOfferOnce()
    {
        using var initiator = new X25519QuickPairKeyExchange();
        using var responder = new X25519QuickPairKeyExchange();

        QuickPairInitiatorOffer offer = initiator.CreateOffer(QuickPairKeyDerivation.AlgX25519);
        QuickPairResponderAnswer answer = responder.Respond(
            ReqId,
            QuickPairKeyDerivation.AlgX25519,
            CallerId,
            TargetId,
            offer.CallerEphemeralPubKeyB64);

        Assert.Null(answer.KemCiphertextB64);
        string initiatorSecret = initiator.CompleteInitiator(
            ReqId,
            QuickPairKeyDerivation.AlgX25519,
            CallerId,
            TargetId,
            answer.ResponderEphemeralPubKeyB64,
            answer.KemCiphertextB64);

        Assert.Equal(64, initiatorSecret.Length);
        Assert.Equal(answer.PairSecretHex, initiatorSecret);

        // Offer is single-use and zeroized after CompleteInitiator.
        Assert.Throws<InvalidOperationException>(() =>
            initiator.CompleteInitiator(
                ReqId,
                QuickPairKeyDerivation.AlgX25519,
                CallerId,
                TargetId,
                answer.ResponderEphemeralPubKeyB64,
                null));
    }

    private sealed class DeterministicStubPqcKem : IQuickPairPqcKem
    {
        public QuickPairPqcKeyPair GenerateKeyPair()
            => new(SHA256.HashData(Encoding.UTF8.GetBytes("pqc-pub-key")),
                   SHA256.HashData(Encoding.UTF8.GetBytes("pqc-priv-key")));

        public QuickPairPqcEncapsulation Encapsulate(ReadOnlySpan<byte> peerPublicKey)
        {
            byte[] ct = SHA256.HashData(peerPublicKey);
            byte[] ss = SHA256.HashData([.. peerPublicKey, .. ct]);
            return new QuickPairPqcEncapsulation(ct, ss);
        }

        public byte[] Decapsulate(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> ciphertext)
        {
            byte[] expectedPub = SHA256.HashData(Encoding.UTF8.GetBytes("pqc-pub-key"));
            return SHA256.HashData([.. expectedPub, .. ciphertext]);
        }
    }

    [Fact]
    public void X25519QuickPairKeyExchange_HybridRoundTrip_ProducesIdenticalSecret_AndFailsClosedWithoutPqc()
    {
        using var noPqc = new X25519QuickPairKeyExchange();
        Assert.Throws<NotSupportedException>(() => noPqc.CreateOffer(QuickPairKeyDerivation.AlgX25519MlKem768));

        var stubKem = new DeterministicStubPqcKem();
        using var initiator = new X25519QuickPairKeyExchange(stubKem);
        using var responder = new X25519QuickPairKeyExchange(stubKem);

        QuickPairInitiatorOffer offer = initiator.CreateOffer(QuickPairKeyDerivation.AlgX25519MlKem768);
        QuickPairResponderAnswer answer = responder.Respond(
            ReqId,
            QuickPairKeyDerivation.AlgX25519MlKem768,
            CallerId,
            TargetId,
            offer.CallerEphemeralPubKeyB64);

        Assert.False(string.IsNullOrWhiteSpace(answer.KemCiphertextB64));
        string initiatorSecret = initiator.CompleteInitiator(
            ReqId,
            QuickPairKeyDerivation.AlgX25519MlKem768,
            CallerId,
            TargetId,
            answer.ResponderEphemeralPubKeyB64,
            answer.KemCiphertextB64);

        Assert.Equal(answer.PairSecretHex, initiatorSecret);
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(fn(request));
    }

    [Fact]
    public async Task X25519QuickPairKeyExchange_EndToEndWithQuickPairOrchestrator()
    {
        using var initiatorKex = new X25519QuickPairKeyExchange();
        using var responderKex = new X25519QuickPairKeyExchange();

        string? storedCallerPub = null;
        string? storedResponderPub = null;
        string? responderSecret = null;
        string? initiatorSecret = null;

        EdgeRequestPopSigner pop = (_, _, _) => new EdgeDeviceRequestHeaders(
            CallerId, "ES256", 1798000000000L, "00112233445566778899aabbccddeeff", "stubsig");

        var responderHandler = new StubHandler(req =>
        {
            Assert.Equal("/v1/pair/accept", req.RequestUri!.AbsolutePath);
            string body = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            using JsonDocument doc = JsonDocument.Parse(body);
            storedResponderPub = doc.RootElement.GetProperty("responderEphemeralPubKeyB64").GetString();
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"ok\":true,\"status\":\"accepted\"}", Encoding.UTF8, "application/json")
            };
        });
        using var responderHttp = new HttpClient(responderHandler);
        using var responderClient = new EdgeQuickPairClient(responderHttp, defaultPopSigner: pop);
        var responderOrch = new QuickPairOrchestrator(responderClient, responderKex);

        var initiatorHandler = new StubHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath == "/v1/pair/request")
            {
                string body = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                using JsonDocument doc = JsonDocument.Parse(body);
                storedCallerPub = doc.RootElement.GetProperty("callerEphemeralPubKeyB64").GetString();
                var pending = new EdgeQuickPairItem(
                    ReqId, CallerId, TargetId, EdgeQuickPairClient.AlgX25519, "pending", 1, 2,
                    CallerEphemeralPubKeyB64: storedCallerPub);
                var acceptRes = responderOrch.AcceptPendingAsync(
                    "https://coval-edge.example.com",
                    TargetId,
                    pending,
                    onTrustEstablished: (_, s, _) => responderSecret = s).GetAwaiter().GetResult();
                Assert.Equal(QuickPairOrchestrationState.Accepted, acceptRes.State);
                return new HttpResponseMessage(HttpStatusCode.Created)
                {
                    Content = new StringContent($"{{\"ok\":true,\"requestId\":\"{ReqId}\"}}", Encoding.UTF8, "application/json")
                };
            }

            if (req.RequestUri!.AbsolutePath == "/v1/pair/status")
            {
                Assert.False(string.IsNullOrWhiteSpace(storedResponderPub));
                string statusJson =
                    $"{{\"ok\":true,\"status\":\"accepted\",\"request\":{{\"requestId\":\"{ReqId}\",\"callerDeviceId\":\"{CallerId}\",\"targetDeviceId\":\"{TargetId}\",\"alg\":\"X25519\",\"status\":\"accepted\",\"responderEphemeralPubKeyB64\":\"{storedResponderPub}\",\"createdAtMs\":1,\"expiresAtMs\":2}}}}";
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(statusJson, Encoding.UTF8, "application/json")
                };
            }

            throw new InvalidOperationException($"Unexpected path: {req.RequestUri.AbsolutePath}");
        });

        using var initiatorHttp = new HttpClient(initiatorHandler);
        using var initiatorClient = new EdgeQuickPairClient(initiatorHttp, defaultPopSigner: pop);
        var initiatorOrch = new QuickPairOrchestrator(
            initiatorClient,
            initiatorKex,
            delay: (_, _) => Task.CompletedTask,
            requestIdGenerator: () => ReqId);

        QuickPairOrchestrationResult initRes = await initiatorOrch.InitiateAndPollAsync(
            "https://coval-edge.example.com",
            CallerId,
            TargetId,
            alg: EdgeQuickPairClient.AlgX25519,
            pollInterval: TimeSpan.Zero,
            maxPollAttempts: 3,
            onTrustEstablished: (_, s, _) => initiatorSecret = s);

        Assert.Equal(QuickPairOrchestrationState.Accepted, initRes.State);
        Assert.NotNull(responderSecret);
        Assert.NotNull(initiatorSecret);
        Assert.Equal(64, initiatorSecret!.Length);
        Assert.Equal(responderSecret, initiatorSecret);
        Assert.Equal(responderSecret, initRes.PairSecretHex);
    }
}
