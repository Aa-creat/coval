using System.Net;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class QuickPairConsentSessionTests
{
    private const string BaseUrl = "https://coval-edge.example.com";
    private static readonly string LocalId = new('a', 64);
    private static readonly string PeerId = new('b', 64);
    private static readonly string OtherId = new('c', 64);
    private static readonly string RevokedId = new('d', 64);
    private const string ReqId = "0123456789abcdef0123456789abcdef";
    private static readonly string CallerPub = new('A', 43);
    private static readonly string ResponderPub = new('B', 43);
    private static readonly string KemCt = new('C', 64);
    private static readonly string DerivedSecret = new('7', 64);

    private sealed class FakeKeyExchange : IQuickPairKeyExchange
    {
        public string? LastOfferAlg { get; private set; }

        public QuickPairInitiatorOffer CreateOffer(string alg)
        {
            LastOfferAlg = alg;
            return new QuickPairInitiatorOffer(CallerPub);
        }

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
            string callerEphemeralPubKeyB64) => new(
                ResponderPub,
                string.Equals(alg, QuickPairKeyDerivation.AlgX25519MlKem768, StringComparison.Ordinal) ? KemCt : null,
                DerivedSecret);
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(handler(request));
    }

    private static HttpResponseMessage JsonResp(HttpStatusCode code, string json)
        => new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task RefreshAsync_ProjectsDirectoryAndPendingPromptsIntoConsentSnapshot()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string devicesJson =
            $"{{\"ok\":true,\"subject\":\"user@example.com\",\"devices\":[" +
            $"{{\"deviceId\":\"{LocalId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k1\",\"label\":\"This PC\",\"subject\":\"user@example.com\",\"enrolledAtMs\":1,\"revokedAtMs\":null}}," +
            $"{{\"deviceId\":\"{PeerId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k2\",\"label\":\"Pixel 9\",\"subject\":\"user@example.com\",\"enrolledAtMs\":2,\"revokedAtMs\":null}}," +
            $"{{\"deviceId\":\"{RevokedId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k3\",\"label\":\"Old Phone\",\"subject\":\"user@example.com\",\"enrolledAtMs\":3,\"revokedAtMs\":99}}" +
            $"]}}";

        string pendingJson =
            $"{{\"ok\":true,\"requests\":[{{\"requestId\":\"{ReqId}\",\"callerDeviceId\":\"{PeerId}\",\"targetDeviceId\":\"{LocalId}\"," +
            $"\"alg\":\"X25519MLKEM768\",\"status\":\"pending\",\"createdAtMs\":100,\"expiresAtMs\":60000," +
            $"\"callerLabel\":\"Pixel 9\",\"callerEphemeralPubKeyB64\":\"{CallerPub}\"}}]}}";

        using var dirHttp = new HttpClient(new StubHttpHandler(_ => JsonResp(HttpStatusCode.OK, devicesJson)));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);
        using var qpHttp = new HttpClient(new StubHttpHandler(_ => JsonResp(HttpStatusCode.OK, pendingJson)));
        using var qpClient = new EdgeQuickPairClient(qpHttp);

        var trustStore = new TrustStore();
        var service = new SameAccountQuickPairService(enrollment, new QuickPairOrchestrator(qpClient, new FakeKeyExchange()));
        var bridge = new QuickPairTrustStoreBridge(service, trustStore);
        var session = new QuickPairConsentSession(service, bridge, trustStore, () => 1_000L);

        QuickPairSessionRefreshResult result = await session.RefreshAsync(BaseUrl, LocalId, ecdsa);
        Assert.True(result.Directory.Ok);
        Assert.NotNull(result.ConsentSnapshot);
        Assert.Empty(result.ConsentSnapshot!.PairedDevices);
        Assert.Single(result.ConsentSnapshot.QuickPairCandidates);
        Assert.Equal(PeerId, result.ConsentSnapshot.QuickPairCandidates[0].DeviceId);
        Assert.Single(result.ConsentSnapshot.RevokedDevices);
        Assert.Single(result.ConsentSnapshot.IncomingPrompts);
        Assert.True(result.ConsentSnapshot.IncomingPrompts[0].IsHybridPqc);
    }

    [Fact]
    public async Task RefreshAsync_ReturnsNullConsentSnapshotWhenPendingFetchFails()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string devicesJson =
            $"{{\"ok\":true,\"subject\":\"user@example.com\",\"devices\":[" +
            $"{{\"deviceId\":\"{LocalId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k1\",\"label\":\"This PC\",\"subject\":\"user@example.com\",\"enrolledAtMs\":1,\"revokedAtMs\":null}}" +
            $"]}}";

        using var dirHttp = new HttpClient(new StubHttpHandler(_ => JsonResp(HttpStatusCode.OK, devicesJson)));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);
        using var qpHttp = new HttpClient(new StubHttpHandler(_ => JsonResp(HttpStatusCode.ServiceUnavailable, "{\"error\":\"service_unavailable\"}")));
        using var qpClient = new EdgeQuickPairClient(qpHttp);

        var trustStore = new TrustStore();
        var service = new SameAccountQuickPairService(enrollment, new QuickPairOrchestrator(qpClient, new FakeKeyExchange()));
        var bridge = new QuickPairTrustStoreBridge(service, trustStore);
        var session = new QuickPairConsentSession(service, bridge, trustStore);

        QuickPairSessionRefreshResult result = await session.RefreshAsync(BaseUrl, LocalId, ecdsa);
        Assert.True(result.Directory.Ok);
        Assert.NotNull(result.Pending);
        Assert.False(result.Pending!.Ok);
        Assert.Null(result.ConsentSnapshot);
    }

    [Fact]
    public async Task InitiateQuickPairAsync_NegotiatesHybridPqc_AndFailsClosedWhenRequiredButUnsupported()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        int requestCalls = 0;

        using var dirHttp = new HttpClient(new StubHttpHandler(_ => throw new InvalidOperationException("Unexpected")));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);
        using var qpHttp = new HttpClient(new StubHttpHandler(req =>
        {
            requestCalls++;
            string path = req.RequestUri!.AbsolutePath;
            if (req.Method == HttpMethod.Post && path == "/v1/pair/request")
            {
                return JsonResp(HttpStatusCode.Created, $"{{\"ok\":true,\"requestId\":\"{ReqId}\",\"status\":\"pending\"}}");
            }
            if (req.Method == HttpMethod.Get && path == "/v1/pair/status")
            {
                return JsonResp(
                    HttpStatusCode.OK,
                    $"{{\"ok\":true,\"status\":\"accepted\",\"request\":{{\"requestId\":\"{ReqId}\",\"callerDeviceId\":\"{LocalId}\"," +
                    $"\"targetDeviceId\":\"{PeerId}\",\"alg\":\"X25519MLKEM768\",\"status\":\"accepted\",\"createdAtMs\":10,\"expiresAtMs\":999999," +
                    $"\"callerEphemeralPubKeyB64\":\"{CallerPub}\",\"responderEphemeralPubKeyB64\":\"{ResponderPub}\",\"kemCiphertextB64\":\"{KemCt}\"}}}}");
            }
            throw new InvalidOperationException($"Unexpected: {req.Method} {path}");
        }));
        using var qpClient = new EdgeQuickPairClient(qpHttp);

        var kex = new FakeKeyExchange();
        var trustStore = new TrustStore();
        var orchestrator = new QuickPairOrchestrator(qpClient, kex, requestIdGenerator: () => ReqId);
        var service = new SameAccountQuickPairService(enrollment, orchestrator);
        var bridge = new QuickPairTrustStoreBridge(service, trustStore, monoNowMs: () => 500L);
        var session = new QuickPairConsentSession(service, bridge, trustStore);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            session.InitiateQuickPairAsync(
                BaseUrl,
                LocalId,
                ecdsa,
                PeerId,
                localSupportsPqc: true,
                peerSupportedAlgs: [QuickPairKeyDerivation.AlgX25519],
                requirePqc: true));
        Assert.Equal(0, requestCalls);

        QuickPairOrchestrationResult outcome = await session.InitiateQuickPairAsync(
            BaseUrl,
            LocalId,
            ecdsa,
            PeerId,
            targetDisplayName: "Pixel 9",
            localSupportsPqc: true,
            peerSupportedAlgs: [QuickPairKeyDerivation.AlgX25519, QuickPairKeyDerivation.AlgX25519MlKem768],
            pollInterval: TimeSpan.Zero,
            maxPollAttempts: 2);

        Assert.Equal(QuickPairOrchestrationState.Accepted, outcome.State);
        Assert.Equal(QuickPairKeyDerivation.AlgX25519MlKem768, kex.LastOfferAlg);
        Assert.True(trustStore.IsTrusted(PeerId));
    }

    [Fact]
    public async Task ApproveRejectAndRevoke_EnforcePolicyConsistencyDisplayNameAndRevocationBeforeNetwork()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        int acceptCalls = 0;
        using var dirHttp = new HttpClient(new StubHttpHandler(_ =>
            JsonResp(HttpStatusCode.OK, $"{{\"ok\":true,\"deviceId\":\"{PeerId}\",\"revokedAtMs\":9999}}")));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        using var qpHttp = new HttpClient(new StubHttpHandler(req =>
        {
            string path = req.RequestUri!.AbsolutePath;
            if (path == "/v1/pair/accept")
            {
                acceptCalls++;
                return JsonResp(HttpStatusCode.OK, $"{{\"ok\":true,\"requestId\":\"{ReqId}\",\"status\":\"accepted\"}}");
            }
            if (path == "/v1/pair/reject")
            {
                return JsonResp(HttpStatusCode.OK, $"{{\"ok\":true,\"requestId\":\"{ReqId}\",\"status\":\"rejected\"}}");
            }
            throw new InvalidOperationException($"Unexpected: {path}");
        }));
        using var qpClient = new EdgeQuickPairClient(qpHttp);

        var trustStore = new TrustStore();
        trustStore.Revoke(PeerId);
        var service = new SameAccountQuickPairService(enrollment, new QuickPairOrchestrator(qpClient, new FakeKeyExchange()));
        var bridge = new QuickPairTrustStoreBridge(service, trustStore, monoNowMs: () => 900L);
        var session = new QuickPairConsentSession(service, bridge, trustStore);

        var prompt = new QuickPairIncomingPrompt(
            RequestId: ReqId,
            CallerDeviceId: PeerId,
            CallerDisplayName: "Pixel 9 Directory Name",
            Alg: EdgeQuickPairClient.AlgX25519,
            IsHybridPqc: false,
            RemainingMs: 30_000L,
            RequiresRePairConfirmation: true,
            RawItem: new EdgeQuickPairItem(
                RequestId: ReqId,
                CallerDeviceId: PeerId,
                TargetDeviceId: LocalId,
                Alg: EdgeQuickPairClient.AlgX25519,
                CallerEphemeralPubKeyB64: CallerPub,
                CreatedAtMs: 10L,
                ExpiresAtMs: 60_000L,
                Status: "pending",
                CallerLabel: null));

        await Assert.ThrowsAsync<ArgumentException>(() =>
            session.ApproveIncomingAsync(BaseUrl, LocalId, ecdsa, prompt with { CallerDeviceId = OtherId }, allowRePairPreviouslyRevoked: true));
        Assert.Equal(0, acceptCalls);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            session.ApproveIncomingAsync(
                BaseUrl,
                LocalId,
                ecdsa,
                prompt,
                allowRePairPreviouslyRevoked: true,
                localSupportsPqc: true,
                requirePqc: true));
        Assert.Equal(0, acceptCalls);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            session.ApproveIncomingAsync(BaseUrl, LocalId, ecdsa, prompt, allowRePairPreviouslyRevoked: false));
        Assert.Equal(0, acceptCalls);

        QuickPairOrchestrationResult rePaired = await session.ApproveIncomingAsync(
            BaseUrl, LocalId, ecdsa, prompt, allowRePairPreviouslyRevoked: true);
        Assert.Equal(QuickPairOrchestrationState.Accepted, rePaired.State);
        Assert.Equal(1, acceptCalls);
        Assert.True(trustStore.IsTrusted(PeerId));
        Assert.False(trustStore.IsRevoked(PeerId));
        TrustedPeerRecord saved = Assert.Single(trustStore.ListTrusted());
        Assert.Equal("Pixel 9 Directory Name", saved.DisplayName);

        EdgeQuickPairStatusOutcome rejected = await session.RejectIncomingAsync(BaseUrl, ecdsa, ReqId);
        Assert.True(rejected.Ok);

        EdgeRevokeOutcome revoked = await session.RevokeDeviceAsync(BaseUrl, ecdsa, PeerId, "lost");
        Assert.True(revoked.Ok);
        Assert.False(trustStore.IsTrusted(PeerId));
        Assert.True(trustStore.IsRevoked(PeerId));
    }
}
