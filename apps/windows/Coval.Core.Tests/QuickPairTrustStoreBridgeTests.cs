using System.Net;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class QuickPairTrustStoreBridgeTests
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
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(handler(request));
    }

    private sealed class RecordingPersistence : ITrustStorePersistence
    {
        public List<string> TrustedSaves { get; } = [];
        public List<string> RevokedSaves { get; } = [];
        public List<string> CallOrder { get; } = [];
        public Exception? ThrowOnSaveTrusted { get; set; }
        public Exception? ThrowOnSaveRevoked { get; set; }

        public void SaveTrusted(string serializedTrusted)
        {
            CallOrder.Add("trusted");
            if (ThrowOnSaveTrusted is not null) throw ThrowOnSaveTrusted;
            TrustedSaves.Add(serializedTrusted);
        }

        public void SaveRevoked(string serializedRevoked)
        {
            CallOrder.Add("revoked");
            if (ThrowOnSaveRevoked is not null) throw ThrowOnSaveRevoked;
            RevokedSaves.Add(serializedRevoked);
        }
    }

    private static HttpResponseMessage JsonResp(HttpStatusCode code, string json)
        => new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task RefreshDirectoryAndSyncTrustAsync_PurgesRevokedAndPersistsRevokedFirstWithoutAutoPairing()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string devicesJson =
            $"{{\"ok\":true,\"subject\":\"user@example.com\",\"devices\":[" +
            $"{{\"deviceId\":\"{LocalId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k0\",\"subject\":\"user@example.com\",\"enrolledAtMs\":1}}," +
            $"{{\"deviceId\":\"{PairedId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k1\",\"subject\":\"user@example.com\",\"enrolledAtMs\":2}}," +
            $"{{\"deviceId\":\"{UnpairedId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k2\",\"subject\":\"user@example.com\",\"enrolledAtMs\":3,\"label\":\"Phone\"}}," +
            $"{{\"deviceId\":\"{RevokedId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k3\",\"subject\":\"user@example.com\",\"enrolledAtMs\":4,\"revokedAtMs\":5}}" +
            $"]}}";

        using var dirHttp = new HttpClient(new StubHttpHandler(_ => JsonResp(HttpStatusCode.OK, devicesJson)));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        using var qpHttp = new HttpClient(new StubHttpHandler(_ => throw new InvalidOperationException("Unexpected")));
        using var qpClient = new EdgeQuickPairClient(qpHttp);
        var orchestrator = new QuickPairOrchestrator(qpClient, new FakeKeyExchange());

        var trustStore = new TrustStore();
        trustStore.Trust(PairedId, "Paired Peer", 100L);
        trustStore.Trust(RevokedId, "Lost Phone", 100L);
        var persistence = new RecordingPersistence();

        var bridge = new QuickPairTrustStoreBridge(
            new SameAccountQuickPairService(enrollment, orchestrator),
            trustStore,
            persistence,
            () => 500L);

        SameAccountDirectorySnapshot snap = await bridge.RefreshDirectoryAndSyncTrustAsync(BaseUrl, LocalId, ecdsa);

        Assert.True(snap.Ok);
        Assert.True(trustStore.IsTrusted(PairedId));
        Assert.False(trustStore.IsTrusted(UnpairedId));
        Assert.False(trustStore.IsTrusted(RevokedId));
        Assert.True(trustStore.IsRevoked(RevokedId));
        Assert.Equal(["revoked", "trusted"], persistence.CallOrder);
        Assert.Single(persistence.TrustedSaves);
        Assert.Single(persistence.RevokedSaves);
        Assert.Contains(PairedId, persistence.TrustedSaves[0]);
        Assert.DoesNotContain(RevokedId, persistence.TrustedSaves[0]);
        Assert.Equal(RevokedId, persistence.RevokedSaves[0]);
    }

    [Fact]
    public async Task ApproveIncomingRequestAndPersistTrustAsync_CommitsPairSecretAndSanitizesLabel()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var dirHttp = new HttpClient(new StubHttpHandler(_ => throw new InvalidOperationException("Unexpected")));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        using var qpHttp = new HttpClient(new StubHttpHandler(_ =>
            JsonResp(HttpStatusCode.OK, $"{{\"ok\":true,\"requestId\":\"{ReqId}\",\"state\":\"accepted\"}}")));
        using var qpClient = new EdgeQuickPairClient(qpHttp);
        var orchestrator = new QuickPairOrchestrator(qpClient, new FakeKeyExchange());

        var trustStore = new TrustStore();
        var persistence = new RecordingPersistence();
        var bridge = new QuickPairTrustStoreBridge(
            new SameAccountQuickPairService(enrollment, orchestrator),
            trustStore,
            persistence,
            () => 1234L);

        var pending = new EdgeQuickPairItem(
            RequestId: ReqId,
            CallerDeviceId: UnpairedId,
            TargetDeviceId: LocalId,
            Alg: EdgeQuickPairClient.AlgX25519,
            CallerEphemeralPubKeyB64: CallerPub,
            CreatedAtMs: 1000L,
            ExpiresAtMs: 60_000L,
            Status: "pending",
            CallerLabel: "Pixel|Pro\n9");

        QuickPairOrchestrationResult result = await bridge.ApproveIncomingRequestAndPersistTrustAsync(
            BaseUrl,
            LocalId,
            ecdsa,
            pending);

        Assert.Equal(QuickPairOrchestrationState.Accepted, result.State);
        Assert.True(trustStore.IsTrusted(UnpairedId));
        Assert.True(trustStore.TryGetPairSecret(UnpairedId, out byte[] secret));
        Assert.Equal(DerivedSecret, Convert.ToHexStringLower(secret));
        Assert.Single(persistence.TrustedSaves);
        Assert.Empty(persistence.RevokedSaves);
        Assert.Contains($"{UnpairedId}|Pixel Pro 9|{DerivedSecret}", persistence.TrustedSaves[0]);
    }

    [Fact]
    public async Task ApproveIncomingRequestAndPersistTrustAsync_FailsClosedBeforeNetworkForRevokedPeer()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var dirHttp = new HttpClient(new StubHttpHandler(_ => throw new InvalidOperationException("Unexpected")));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        int qpCalls = 0;
        using var qpHttp = new HttpClient(new StubHttpHandler(_ =>
        {
            qpCalls++;
            return JsonResp(HttpStatusCode.OK, $"{{\"ok\":true,\"requestId\":\"{ReqId}\",\"state\":\"accepted\"}}");
        }));
        using var qpClient = new EdgeQuickPairClient(qpHttp);
        var orchestrator = new QuickPairOrchestrator(qpClient, new FakeKeyExchange());

        var trustStore = new TrustStore();
        trustStore.Revoke(RevokedId);
        var persistence = new RecordingPersistence();
        var bridge = new QuickPairTrustStoreBridge(
            new SameAccountQuickPairService(enrollment, orchestrator),
            trustStore,
            persistence,
            () => 2000L);

        var pending = new EdgeQuickPairItem(
            RequestId: ReqId,
            CallerDeviceId: RevokedId.ToUpperInvariant(),
            TargetDeviceId: LocalId,
            Alg: EdgeQuickPairClient.AlgX25519,
            CallerEphemeralPubKeyB64: CallerPub,
            CreatedAtMs: 1000L,
            ExpiresAtMs: 60_000L,
            Status: "pending",
            CallerLabel: "Recovered Phone");

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            bridge.ApproveIncomingRequestAndPersistTrustAsync(
                BaseUrl,
                LocalId,
                ecdsa,
                pending,
                allowRePairPreviouslyRevoked: false));
        Assert.Equal(0, qpCalls);
        Assert.True(trustStore.IsRevoked(RevokedId));
        Assert.Empty(persistence.TrustedSaves);

        QuickPairOrchestrationResult allowed = await bridge.ApproveIncomingRequestAndPersistTrustAsync(
            BaseUrl,
            LocalId,
            ecdsa,
            pending,
            allowRePairPreviouslyRevoked: true);

        Assert.Equal(1, qpCalls);
        Assert.Equal(QuickPairOrchestrationState.Accepted, allowed.State);
        Assert.True(trustStore.IsTrusted(RevokedId));
        Assert.False(trustStore.IsRevoked(RevokedId));
        Assert.Equal(["trusted", "revoked"], persistence.CallOrder);
        Assert.Single(persistence.TrustedSaves);
        Assert.Single(persistence.RevokedSaves);
    }

    [Fact]
    public async Task StartQuickPairAndPersistTrustAsync_FailsClosedBeforeNetworkAndPersistsOnAccepted()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var dirHttp = new HttpClient(new StubHttpHandler(_ => throw new InvalidOperationException("Unexpected")));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        int qpCalls = 0;
        string? lastRequestId = null;
        using var qpHttp = new HttpClient(new StubHttpHandler(req =>
        {
            qpCalls++;
            string path = req.RequestUri!.AbsolutePath;
            if (path.EndsWith("/request", StringComparison.Ordinal))
            {
                string body = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                using var doc = System.Text.Json.JsonDocument.Parse(body);
                lastRequestId = doc.RootElement.GetProperty("requestId").GetString()!;
                return JsonResp(HttpStatusCode.Created, $"{{\"ok\":true,\"requestId\":\"{lastRequestId}\",\"expiresAtMs\":60000}}");
            }
            if (path.EndsWith("/status", StringComparison.Ordinal))
            {
                return JsonResp(
                    HttpStatusCode.OK,
                    $"{{\"ok\":true,\"status\":\"accepted\",\"request\":{{\"requestId\":\"{lastRequestId}\",\"callerDeviceId\":\"{LocalId}\",\"targetDeviceId\":\"{UnpairedId}\",\"alg\":\"X25519\",\"status\":\"accepted\",\"callerEphemeralPubKeyB64\":\"{CallerPub}\",\"responderEphemeralPubKeyB64\":\"{ResponderPub}\",\"createdAtMs\":1000,\"expiresAtMs\":60000}}}}");
            }
            throw new InvalidOperationException($"Unexpected path: {path}");
        }));
        using var qpClient = new EdgeQuickPairClient(qpHttp);
        var orchestrator = new QuickPairOrchestrator(qpClient, new FakeKeyExchange());

        var trustStore = new TrustStore();
        trustStore.Revoke(RevokedId);
        var persistence = new RecordingPersistence();
        var bridge = new QuickPairTrustStoreBridge(
            new SameAccountQuickPairService(enrollment, orchestrator),
            trustStore,
            persistence,
            () => 3000L);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            bridge.StartQuickPairAndPersistTrustAsync(
                BaseUrl,
                LocalId,
                ecdsa,
                RevokedId.ToUpperInvariant(),
                targetDisplayName: "Revoked Tablet",
                pollInterval: TimeSpan.Zero,
                maxPollAttempts: 2,
                allowRePairPreviouslyRevoked: false));
        Assert.Equal(0, qpCalls);
        Assert.True(trustStore.IsRevoked(RevokedId));

        QuickPairOrchestrationResult result = await bridge.StartQuickPairAndPersistTrustAsync(
            BaseUrl,
            LocalId,
            ecdsa,
            UnpairedId,
            targetDisplayName: "New|Tablet",
            pollInterval: TimeSpan.Zero,
            maxPollAttempts: 2);

        Assert.Equal(QuickPairOrchestrationState.Accepted, result.State);
        Assert.Equal(2, qpCalls);
        Assert.True(trustStore.IsTrusted(UnpairedId));
        Assert.True(trustStore.TryGetPairSecret(UnpairedId, out byte[] secret));
        Assert.Equal(DerivedSecret, Convert.ToHexStringLower(secret));
        Assert.Single(persistence.TrustedSaves);
        Assert.Contains($"{UnpairedId}|New Tablet|{DerivedSecret}", persistence.TrustedSaves[0]);
    }

    [Fact]
    public async Task ApproveIncomingRequestAndPersistTrustAsync_PersistenceFailureLeavesTrustStoreUnchanged()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var dirHttp = new HttpClient(new StubHttpHandler(_ => throw new InvalidOperationException("Unexpected")));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        using var qpHttp = new HttpClient(new StubHttpHandler(_ =>
            JsonResp(HttpStatusCode.OK, $"{{\"ok\":true,\"requestId\":\"{ReqId}\",\"state\":\"accepted\"}}")));
        using var qpClient = new EdgeQuickPairClient(qpHttp);
        var orchestrator = new QuickPairOrchestrator(qpClient, new FakeKeyExchange());

        var trustStore = new TrustStore();
        trustStore.Revoke(RevokedId);
        var persistence = new RecordingPersistence
        {
            ThrowOnSaveRevoked = new IOException("disk full"),
        };
        var bridge = new QuickPairTrustStoreBridge(
            new SameAccountQuickPairService(enrollment, orchestrator),
            trustStore,
            persistence,
            () => 4000L);

        var pending = new EdgeQuickPairItem(
            RequestId: ReqId,
            CallerDeviceId: RevokedId,
            TargetDeviceId: LocalId,
            Alg: EdgeQuickPairClient.AlgX25519,
            CallerEphemeralPubKeyB64: CallerPub,
            CreatedAtMs: 1000L,
            ExpiresAtMs: 60_000L,
            Status: "pending",
            CallerLabel: "Recovered Phone");

        await Assert.ThrowsAsync<IOException>(() =>
            bridge.ApproveIncomingRequestAndPersistTrustAsync(
                BaseUrl,
                LocalId,
                ecdsa,
                pending,
                allowRePairPreviouslyRevoked: true));

        Assert.False(trustStore.IsTrusted(RevokedId));
        Assert.True(trustStore.IsRevoked(RevokedId));
    }

    [Fact]
    public async Task RevokeDeviceAndPersistPurgeAsync_OnlyPurgesAfterServerConfirmationAndWritesRevokedFirst()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        int callCount = 0;
        using var dirHttp = new HttpClient(new StubHttpHandler(_ =>
        {
            callCount++;
            return callCount == 1
                ? JsonResp(HttpStatusCode.ServiceUnavailable, "{\"error\":\"unavailable\"}")
                : JsonResp(HttpStatusCode.OK, $"{{\"ok\":true,\"deviceId\":\"{PairedId}\",\"revokedAtMs\":9999}}");
        }));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        using var qpHttp = new HttpClient(new StubHttpHandler(_ => throw new InvalidOperationException("Unexpected")));
        using var qpClient = new EdgeQuickPairClient(qpHttp);
        var orchestrator = new QuickPairOrchestrator(qpClient, new FakeKeyExchange());

        var trustStore = new TrustStore();
        trustStore.Trust(PairedId, "Work Laptop", 100L);
        var persistence = new RecordingPersistence();
        var bridge = new QuickPairTrustStoreBridge(
            new SameAccountQuickPairService(enrollment, orchestrator),
            trustStore,
            persistence);

        EdgeRevokeOutcome failed = await bridge.RevokeDeviceAndPersistPurgeAsync(BaseUrl, ecdsa, PairedId, "lost");
        Assert.False(failed.Ok);
        Assert.True(trustStore.IsTrusted(PairedId));
        Assert.Empty(persistence.TrustedSaves);

        EdgeRevokeOutcome succeeded = await bridge.RevokeDeviceAndPersistPurgeAsync(BaseUrl, ecdsa, PairedId, "lost");
        Assert.True(succeeded.Ok);
        Assert.False(trustStore.IsTrusted(PairedId));
        Assert.True(trustStore.IsRevoked(PairedId));
        Assert.Equal(["revoked", "trusted"], persistence.CallOrder);
        Assert.Single(persistence.TrustedSaves);
        Assert.Single(persistence.RevokedSaves);
    }
}
