using System.Net;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class SameAccountQuickPairServiceTests
{
    private const string BaseUrl = "https://coval-edge.example.com";
    private static readonly string LocalId = new('a', 64);
    private static readonly string PairedId = new('b', 64);
    private static readonly string UnpairedId = new('c', 64);
    private static readonly string RevokedId = new('d', 64);
    private const string ReqId = "0123456789abcdef0123456789abcdef";
    private static readonly string CallerPub = new('A', 43);
    private static readonly string ResponderPub = new('B', 43);
    private static readonly string DerivedSecret = new('7', 64);

    private sealed class FakeKeyExchange : IQuickPairKeyExchange
    {
        public QuickPairInitiatorOffer CreateOffer(string alg) => new(CallerPub);

        public string CompleteInitiator(
            string requestId,
            string alg,
            string localDeviceId,
            string peerDeviceId,
            string responderEphemeralPubKeyB64,
            string? kemCiphertextB64) => DerivedSecret;

        public QuickPairResponderAnswer Respond(
            string requestId,
            string alg,
            string callerDeviceId,
            string localDeviceId,
            string callerEphemeralPubKeyB64) => new(ResponderPub, null, DerivedSecret);
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add(request);
            return Task.FromResult(handler(request));
        }
    }

    private static HttpResponseMessage JsonResp(HttpStatusCode code, string json)
        => new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task RefreshDirectoryAndReconcileAsync_PurgesRevokedAndNeverAutoPairsUnpaired()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string devicesJson =
            $"{{\"ok\":true,\"subject\":\"user@example.com\",\"devices\":[" +
            $"{{\"deviceId\":\"{LocalId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k0\",\"subject\":\"user@example.com\",\"enrolledAtMs\":1}}," +
            $"{{\"deviceId\":\"{PairedId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k1\",\"subject\":\"user@example.com\",\"enrolledAtMs\":2}}," +
            $"{{\"deviceId\":\"{UnpairedId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k2\",\"subject\":\"user@example.com\",\"enrolledAtMs\":3,\"label\":\"Phone\"}}," +
            $"{{\"deviceId\":\"{RevokedId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k3\",\"subject\":\"user@example.com\",\"enrolledAtMs\":4,\"revokedAtMs\":5,\"revokeReason\":\"lost\"}}" +
            $"]}}";

        var dirHandler = new StubHttpHandler(_ => JsonResp(HttpStatusCode.OK, devicesJson));
        using var dirHttp = new HttpClient(dirHandler);
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        var qpHandler = new StubHttpHandler(_ => throw new InvalidOperationException("No quick-pair call expected."));
        using var qpHttp = new HttpClient(qpHandler);
        using var qpClient = new EdgeQuickPairClient(qpHttp);
        var orchestrator = new QuickPairOrchestrator(qpClient, new FakeKeyExchange());

        var service = new SameAccountQuickPairService(enrollment, orchestrator);

        var purged = new List<string>();
        SameAccountDirectorySnapshot snap = await service.RefreshDirectoryAndReconcileAsync(
            BaseUrl,
            LocalId,
            ecdsa,
            localTrustedDeviceIds: [PairedId, RevokedId],
            onPurgeLocalTrust: id => purged.Add(id));

        Assert.True(snap.Ok);
        Assert.NotNull(snap.Reconciliation);
        Assert.Equal([RevokedId], purged);
        Assert.Equal([UnpairedId], snap.Reconciliation!.QuickPairCandidateDeviceIds);
        Assert.Single(dirHandler.Requests);
        Assert.True(dirHandler.Requests[0].Headers.Contains("X-Coval-Signature"));
    }

    [Fact]
    public async Task StartQuickPairAndApprove_AttachEs256PopHeaders_AndPersistTrustOnAcceptance()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var dirHandler = new StubHttpHandler(_ => JsonResp(HttpStatusCode.OK, "{\"ok\":true}"));
        using var dirHttp = new HttpClient(dirHandler);
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        var qpHandler = new StubHttpHandler(req => req.RequestUri!.AbsolutePath switch
        {
            "/v1/pair/request" => JsonResp(HttpStatusCode.Created, $"{{\"ok\":true,\"requestId\":\"{ReqId}\"}}"),
            "/v1/pair/status" => JsonResp(
                HttpStatusCode.OK,
                $"{{\"ok\":true,\"status\":\"accepted\",\"request\":{{\"requestId\":\"{ReqId}\",\"callerDeviceId\":\"{LocalId}\",\"targetDeviceId\":\"{UnpairedId}\",\"alg\":\"X25519\",\"status\":\"accepted\",\"responderEphemeralPubKeyB64\":\"{ResponderPub}\",\"createdAtMs\":1,\"expiresAtMs\":2}}}}"),
            "/v1/pair/accept" => JsonResp(HttpStatusCode.OK, "{\"ok\":true,\"status\":\"accepted\"}"),
            _ => throw new InvalidOperationException($"Unexpected path: {req.RequestUri.AbsolutePath}"),
        });
        using var qpHttp = new HttpClient(qpHandler);
        using var qpClient = new EdgeQuickPairClient(qpHttp);
        var orchestrator = new QuickPairOrchestrator(
            qpClient,
            new FakeKeyExchange(),
            delay: (_, _) => Task.CompletedTask,
            requestIdGenerator: () => ReqId);

        var service = new SameAccountQuickPairService(enrollment, orchestrator);

        string? trustedPeer = null;
        string? trustedSecret = null;
        QuickPairOrchestrationResult initRes = await service.StartQuickPairAsync(
            BaseUrl,
            LocalId,
            ecdsa,
            UnpairedId,
            pollInterval: TimeSpan.Zero,
            maxPollAttempts: 3,
            onTrustEstablished: (p, s, _) =>
            {
                trustedPeer = p;
                trustedSecret = s;
            });

        Assert.Equal(QuickPairOrchestrationState.Accepted, initRes.State);
        Assert.Equal(UnpairedId, trustedPeer);
        Assert.Equal(DerivedSecret, trustedSecret);
        Assert.All(qpHandler.Requests, req => Assert.True(req.Headers.Contains("X-Coval-Signature")));

        var incoming = new EdgeQuickPairItem(
            ReqId, UnpairedId, LocalId, EdgeQuickPairClient.AlgX25519, "pending", 1, 2,
            CallerEphemeralPubKeyB64: CallerPub);
        string? approvedPeer = null;
        QuickPairOrchestrationResult acceptRes = await service.ApproveIncomingRequestAsync(
            BaseUrl,
            LocalId,
            ecdsa,
            incoming,
            onTrustEstablished: (p, _, _) => approvedPeer = p);

        Assert.Equal(QuickPairOrchestrationState.Accepted, acceptRes.State);
        Assert.Equal(UnpairedId, approvedPeer);
    }

    [Fact]
    public async Task RevokeDeviceAndPurgeLocalTrustAsync_PurgesOnlyWhenServerConfirms()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        int callCount = 0;
        var dirHandler = new StubHttpHandler(_ =>
        {
            callCount++;
            return callCount == 1
                ? JsonResp(HttpStatusCode.InternalServerError, "{\"ok\":false,\"error\":\"internal\"}")
                : JsonResp(
                    HttpStatusCode.OK,
                    $"{{\"ok\":true,\"record\":{{\"deviceId\":\"{PairedId.ToUpperInvariant()}\",\"alg\":\"ES256\",\"spkiBase64\":\"k1\",\"subject\":\"u\",\"enrolledAtMs\":1,\"revokedAtMs\":2}}}}");
        });
        using var dirHttp = new HttpClient(dirHandler);
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        var qpHandler = new StubHttpHandler(_ => JsonResp(HttpStatusCode.OK, "{\"ok\":true}"));
        using var qpHttp = new HttpClient(qpHandler);
        using var qpClient = new EdgeQuickPairClient(qpHttp);
        var orchestrator = new QuickPairOrchestrator(qpClient, new FakeKeyExchange());

        var service = new SameAccountQuickPairService(enrollment, orchestrator);

        var purged = new List<string>();
        EdgeRevokeOutcome failed = await service.RevokeDeviceAndPurgeLocalTrustAsync(
            BaseUrl, ecdsa, PairedId, "test", id => purged.Add(id));
        Assert.False(failed.Ok);
        Assert.Empty(purged);

        EdgeRevokeOutcome succeeded = await service.RevokeDeviceAndPurgeLocalTrustAsync(
            BaseUrl, ecdsa, PairedId, "test", id => purged.Add(id));
        Assert.True(succeeded.Ok);
        Assert.Equal([PairedId], purged);
    }

    [Fact]
    public async Task RefreshDirectoryAndReconcileAsync_RejectsInvalidLocalIdBeforeHttp_AndPreservesErrorWithoutPurge()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var dirHandler = new StubHttpHandler(_ =>
        {
            var resp = JsonResp(HttpStatusCode.TooManyRequests, "{\"ok\":false,\"error\":\"rate_limited\",\"retryAfterSec\":15}");
            resp.Headers.Add("Retry-After", "15");
            return resp;
        });
        using var dirHttp = new HttpClient(dirHandler);
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        var qpHandler = new StubHttpHandler(_ => JsonResp(HttpStatusCode.OK, "{\"ok\":true}"));
        using var qpHttp = new HttpClient(qpHandler);
        using var qpClient = new EdgeQuickPairClient(qpHttp);
        var orchestrator = new QuickPairOrchestrator(qpClient, new FakeKeyExchange());

        var service = new SameAccountQuickPairService(enrollment, orchestrator);

        await Assert.ThrowsAsync<ArgumentException>(() => service.RefreshDirectoryAndReconcileAsync(
            BaseUrl, "not-a-valid-hex-id", ecdsa, [PairedId]));
        Assert.Empty(dirHandler.Requests);

        var purged = new List<string>();
        SameAccountDirectorySnapshot failed = await service.RefreshDirectoryAndReconcileAsync(
            BaseUrl, LocalId, ecdsa, [PairedId], onPurgeLocalTrust: id => purged.Add(id));

        Assert.False(failed.Ok);
        Assert.Equal(429, failed.StatusCode);
        Assert.Null(failed.Reconciliation);
        Assert.Equal("rate_limited", failed.Error);
        Assert.Equal(15, failed.RetryAfterSec);
        Assert.Empty(purged);
    }

    [Fact]
    public async Task ListAndRejectIncomingRequests_ForwardWithEs256PopHeaders()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var dirHandler = new StubHttpHandler(_ => JsonResp(HttpStatusCode.OK, "{\"ok\":true}"));
        using var dirHttp = new HttpClient(dirHandler);
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        var qpHandler = new StubHttpHandler(req => req.RequestUri!.AbsolutePath switch
        {
            "/v1/pair/pending" => JsonResp(
                HttpStatusCode.OK,
                $"{{\"ok\":true,\"requests\":[{{\"requestId\":\"{ReqId}\",\"callerDeviceId\":\"{UnpairedId}\",\"targetDeviceId\":\"{LocalId}\",\"alg\":\"X25519\",\"status\":\"pending\",\"callerEphemeralPubKeyB64\":\"{CallerPub}\",\"createdAtMs\":1,\"expiresAtMs\":2}}]}}"),
            "/v1/pair/reject" => JsonResp(HttpStatusCode.OK, "{\"ok\":true,\"status\":\"rejected\"}"),
            _ => throw new InvalidOperationException($"Unexpected path: {req.RequestUri.AbsolutePath}"),
        });
        using var qpHttp = new HttpClient(qpHandler);
        using var qpClient = new EdgeQuickPairClient(qpHttp);
        var orchestrator = new QuickPairOrchestrator(qpClient, new FakeKeyExchange());

        var service = new SameAccountQuickPairService(enrollment, orchestrator);

        EdgeQuickPairPendingOutcome pending = await service.ListIncomingRequestsAsync(BaseUrl, ecdsa);
        Assert.True(pending.Ok);
        Assert.Single(pending.Requests);
        Assert.Equal(ReqId, pending.Requests[0].RequestId);

        EdgeQuickPairStatusOutcome rejected = await service.RejectIncomingRequestAsync(BaseUrl, ecdsa, ReqId);
        Assert.True(rejected.Ok);
        Assert.Equal("rejected", rejected.Status);

        Assert.Equal(2, qpHandler.Requests.Count);
        Assert.All(qpHandler.Requests, req => Assert.True(req.Headers.Contains("X-Coval-Signature")));
    }
}
