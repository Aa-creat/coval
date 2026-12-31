using System.Net;
using System.Text;
using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class QuickPairOrchestratorTests
{
    private const string BaseUrl = "https://coval-edge.example.com";
    private static readonly string LocalId = new('a', 64);
    private static readonly string PeerId = new('b', 64);
    private const string ReqId = "0123456789abcdef0123456789abcdef";
    private static readonly string CallerPub = new('A', 43);
    private static readonly string ResponderPub = new('B', 43);
    private static readonly string KemCt = new('C', 64);
    private static readonly string DerivedSecret = new('9', 64);

    private static EdgeRequestPopSigner StubPopSigner => (_, _, _) => new Dictionary<string, string>
    {
        ["X-Coval-Device-Id"] = LocalId,
        ["X-Coval-Alg"] = "ES256",
        ["X-Coval-Timestamp"] = "1798000000000",
        ["X-Coval-Nonce"] = "00112233445566778899aabbccddeeff",
        ["X-Coval-Signature"] = "stubsig"
    };

    private sealed class FakeKeyExchange : IQuickPairKeyExchange
    {
        public string? LastKemCt { get; private set; }
        public string? LastResponderPub { get; private set; }

        public QuickPairInitiatorOffer CreateOffer(string alg) => new(CallerPub);

        public string CompleteInitiator(
            string requestId,
            string alg,
            string localDeviceId,
            string peerDeviceId,
            string responderEphemeralPubKeyB64,
            string? kemCiphertextB64)
        {
            LastResponderPub = responderEphemeralPubKeyB64;
            LastKemCt = kemCiphertextB64;
            return DerivedSecret;
        }

        public QuickPairResponderAnswer Respond(
            string requestId,
            string alg,
            string callerDeviceId,
            string localDeviceId,
            string callerEphemeralPubKeyB64)
            => new(ResponderPub, alg == EdgeQuickPairClient.AlgX25519MlKem768 ? KemCt : null, DerivedSecret);
    }

    private sealed class QueueHttpHandler(params Func<HttpRequestMessage, HttpResponseMessage>[] handlers) : HttpMessageHandler
    {
        private readonly Queue<Func<HttpRequestMessage, HttpResponseMessage>> _queue = new(handlers);
        public List<string> SeenPaths { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            SeenPaths.Add($"{request.Method.Method} {request.RequestUri?.PathAndQuery}");
            if (_queue.Count == 0)
                throw new InvalidOperationException($"Unexpected request: {request.Method} {request.RequestUri}");
            return Task.FromResult(_queue.Dequeue()(request));
        }
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode status, string json)
        => new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task InitiateAndPollAsync_TransitionsPendingToAccepted_WithHybridKemAndPersistsTrust()
    {
        var handler = new QueueHttpHandler(
            _ => JsonResponse(HttpStatusCode.Created, $"{{\"ok\":true,\"requestId\":\"{ReqId}\",\"expiresAtMs\":1798000180000}}"),
            _ => JsonResponse(HttpStatusCode.OK, $"{{\"ok\":true,\"status\":\"pending\",\"request\":{{\"requestId\":\"{ReqId}\",\"callerDeviceId\":\"{LocalId}\",\"targetDeviceId\":\"{PeerId}\",\"alg\":\"X25519MLKEM768\",\"status\":\"pending\",\"createdAtMs\":1,\"expiresAtMs\":2}}}}"),
            _ => JsonResponse(HttpStatusCode.OK, $"{{\"ok\":true,\"status\":\"accepted\",\"request\":{{\"requestId\":\"{ReqId}\",\"callerDeviceId\":\"{LocalId}\",\"targetDeviceId\":\"{PeerId}\",\"alg\":\"X25519MLKEM768\",\"status\":\"accepted\",\"responderEphemeralPubKeyB64\":\"{ResponderPub}\",\"kemCiphertextB64\":\"{KemCt}\",\"createdAtMs\":1,\"expiresAtMs\":2}}}}"));

        using var http = new HttpClient(handler);
        using var client = new EdgeQuickPairClient(http, defaultPopSigner: StubPopSigner);
        var kex = new FakeKeyExchange();
        var orchestrator = new QuickPairOrchestrator(
            client,
            kex,
            delay: (_, _) => Task.CompletedTask,
            requestIdGenerator: () => ReqId);

        (string peer, string secret, string alg)? trusted = null;
        QuickPairOrchestrationResult result = await orchestrator.InitiateAndPollAsync(
            BaseUrl,
            LocalId,
            PeerId,
            alg: EdgeQuickPairClient.AlgX25519MlKem768,
            pollInterval: TimeSpan.Zero,
            maxPollAttempts: 5,
            onTrustEstablished: (p, s, a) => trusted = (p, s, a));

        Assert.Equal(QuickPairOrchestrationState.Accepted, result.State);
        Assert.Equal(DerivedSecret, result.PairSecretHex);
        Assert.Equal(ResponderPub, kex.LastResponderPub);
        Assert.Equal(KemCt, kex.LastKemCt);
        Assert.Equal((PeerId, DerivedSecret, EdgeQuickPairClient.AlgX25519MlKem768), trusted);
    }

    [Fact]
    public async Task InitiateAndPollAsync_RejectedOrExpired_NeverPersistsTrust()
    {
        var rejectHandler = new QueueHttpHandler(
            _ => JsonResponse(HttpStatusCode.Created, $"{{\"ok\":true,\"requestId\":\"{ReqId}\"}}"),
            _ => JsonResponse(HttpStatusCode.OK, "{\"ok\":true,\"status\":\"rejected\"}"));

        using var http1 = new HttpClient(rejectHandler);
        using var client1 = new EdgeQuickPairClient(http1, defaultPopSigner: StubPopSigner);
        var orch1 = new QuickPairOrchestrator(client1, new FakeKeyExchange(), (_, _) => Task.CompletedTask, () => ReqId);

        bool trustedCalled = false;
        QuickPairOrchestrationResult res1 = await orch1.InitiateAndPollAsync(
            BaseUrl, LocalId, PeerId, pollInterval: TimeSpan.Zero, onTrustEstablished: (_, _, _) => trustedCalled = true);
        Assert.Equal(QuickPairOrchestrationState.Rejected, res1.State);
        Assert.False(trustedCalled);

        var expireHandler = new QueueHttpHandler(
            _ => JsonResponse(HttpStatusCode.Created, $"{{\"ok\":true,\"requestId\":\"{ReqId}\"}}"),
            _ => JsonResponse(HttpStatusCode.NotFound, "{\"ok\":false,\"error\":\"pair_request_not_found\"}"));

        using var http2 = new HttpClient(expireHandler);
        using var client2 = new EdgeQuickPairClient(http2, defaultPopSigner: StubPopSigner);
        var orch2 = new QuickPairOrchestrator(client2, new FakeKeyExchange(), (_, _) => Task.CompletedTask, () => ReqId);

        QuickPairOrchestrationResult res2 = await orch2.InitiateAndPollAsync(
            BaseUrl, LocalId, PeerId, pollInterval: TimeSpan.Zero, onTrustEstablished: (_, _, _) => trustedCalled = true);
        Assert.Equal(QuickPairOrchestrationState.Expired, res2.State);
        Assert.False(trustedCalled);
    }

    [Fact]
    public async Task InitiateAndPollAsync_CancellationSendsBestEffortCancel_AndNeverPersistsTrust()
    {
        using var cts = new CancellationTokenSource();
        var handler = new QueueHttpHandler(
            _ => JsonResponse(HttpStatusCode.Created, $"{{\"ok\":true,\"requestId\":\"{ReqId}\"}}"),
            _ => JsonResponse(HttpStatusCode.OK, "{\"ok\":true,\"status\":\"pending\"}"),
            _ => JsonResponse(HttpStatusCode.OK, "{\"ok\":true,\"status\":\"cancelled\"}"));

        using var http = new HttpClient(handler);
        using var client = new EdgeQuickPairClient(http, defaultPopSigner: StubPopSigner);
        var orch = new QuickPairOrchestrator(
            client,
            new FakeKeyExchange(),
            delay: (_, _) =>
            {
                cts.Cancel();
                return Task.FromCanceled(cts.Token);
            },
            requestIdGenerator: () => ReqId);

        bool trustedCalled = false;
        QuickPairOrchestrationResult result = await orch.InitiateAndPollAsync(
            BaseUrl, LocalId, PeerId, pollInterval: TimeSpan.Zero, onTrustEstablished: (_, _, _) => trustedCalled = true, ct: cts.Token);

        Assert.Equal(QuickPairOrchestrationState.Cancelled, result.State);
        Assert.False(trustedCalled);
        Assert.Contains("POST /v1/pair/cancel", handler.SeenPaths);
    }

    [Fact]
    public async Task AcceptPendingAsync_PersistsTrustOnlyOnServerOk_AndRejectsSelfPair()
    {
        var item = new EdgeQuickPairItem(
            ReqId, PeerId, LocalId, EdgeQuickPairClient.AlgX25519MlKem768, "pending", 1, 2,
            CallerEphemeralPubKeyB64: CallerPub);

        var handler = new QueueHttpHandler(
            _ => JsonResponse(HttpStatusCode.OK, "{\"ok\":true,\"status\":\"accepted\"}"),
            _ => JsonResponse(HttpStatusCode.Conflict, "{\"ok\":false,\"error\":\"pair_request_not_pending\"}"));

        using var http = new HttpClient(handler);
        using var client = new EdgeQuickPairClient(http, defaultPopSigner: StubPopSigner);
        var orch = new QuickPairOrchestrator(client, new FakeKeyExchange());

        int trustCount = 0;
        QuickPairOrchestrationResult ok = await orch.AcceptPendingAsync(
            BaseUrl, LocalId, item, onTrustEstablished: (_, _, _) => trustCount++);
        Assert.Equal(QuickPairOrchestrationState.Accepted, ok.State);
        Assert.Equal(1, trustCount);

        QuickPairOrchestrationResult conflict = await orch.AcceptPendingAsync(
            BaseUrl, LocalId, item, onTrustEstablished: (_, _, _) => trustCount++);
        Assert.Equal(QuickPairOrchestrationState.Failed, conflict.State);
        Assert.Equal(1, trustCount);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            orch.InitiateAndPollAsync(BaseUrl, LocalId, LocalId));
    }
}
