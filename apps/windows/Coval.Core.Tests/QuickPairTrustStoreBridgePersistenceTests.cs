using System.Net;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class QuickPairTrustStoreBridgePersistenceTests : IDisposable
{
    private const string BaseUrl = "https://coval-edge.example.com";
    private static readonly string LocalId = new('a', 64);
    private static readonly string PairedId = new('b', 64);
    private static readonly string RevokedId = new('d', 64);
    private const string ReqId = "0123456789abcdef0123456789abcdef";
    private static readonly string CallerPub = new('A', 43);
    private static readonly string ResponderPub = new('B', 43);
    private static readonly string DerivedSecret = new('7', 64);
    private readonly string _tempDir;

    public QuickPairTrustStoreBridgePersistenceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"coval-bridge-persist-{Guid.NewGuid():N}");
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }
    }

    private sealed class FakeKeyExchange : IQuickPairKeyExchange
    {
        public QuickPairInitiatorOffer CreateOffer(string alg) => new(CallerPub);
        public string CompleteInitiator(string requestId, string alg, string localDeviceId, string peerDeviceId, string responderEphemeralPubKeyB64, string? kemCiphertextB64) => DerivedSecret;
        public QuickPairResponderAnswer Respond(string requestId, string alg, string callerDeviceId, string localDeviceId, string callerEphemeralPubKeyB64) => new(ResponderPub, null, DerivedSecret);
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(handler(request));
    }

    private sealed class FailingPersistence(bool failRevoked = false, bool failTrusted = false) : ITrustStorePersistence
    {
        public bool RevokedSaved { get; private set; }
        public bool TrustedSaved { get; private set; }

        public void SaveTrusted(string serializedTrusted)
        {
            if (failTrusted) throw new IOException("disk full on trusted");
            TrustedSaved = true;
        }

        public void SaveRevoked(string serializedRevoked)
        {
            if (failRevoked) throw new IOException("disk full on revoked");
            RevokedSaved = true;
        }
    }

    private static HttpResponseMessage JsonResp(HttpStatusCode code, string json)
        => new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task RefreshDirectoryAndSyncTrustAsync_WhenPersistenceThrows_PreservesInMemoryTrust()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string devicesJson =
            $"{{\"ok\":true,\"subject\":\"user@example.com\",\"devices\":[" +
            $"{{\"deviceId\":\"{RevokedId}\",\"alg\":\"ES256\",\"spkiBase64\":\"k3\",\"subject\":\"user@example.com\",\"enrolledAtMs\":4,\"revokedAtMs\":5}}" +
            $"]}}";

        using var dirHttp = new HttpClient(new StubHttpHandler(_ => JsonResp(HttpStatusCode.OK, devicesJson)));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);
        using var qpHttp = new HttpClient(new StubHttpHandler(_ => throw new InvalidOperationException("Unexpected")));
        using var qpClient = new EdgeQuickPairClient(qpHttp);

        var trustStore = new TrustStore();
        trustStore.Trust(RevokedId, "Lost Phone", 100L, DerivedSecret);
        var bridge = new QuickPairTrustStoreBridge(
            new SameAccountQuickPairService(enrollment, new QuickPairOrchestrator(qpClient, new FakeKeyExchange())),
            trustStore,
            new FailingPersistence(failRevoked: true));

        await Assert.ThrowsAsync<IOException>(() =>
            bridge.RefreshDirectoryAndSyncTrustAsync(BaseUrl, LocalId, ecdsa));

        Assert.True(trustStore.IsTrusted(RevokedId));
        Assert.False(trustStore.IsRevoked(RevokedId));
    }

    [Fact]
    public async Task RevokeDeviceAndPersistPurgeAsync_WhenPersistenceThrows_PreservesInMemoryTrust()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var dirHttp = new HttpClient(new StubHttpHandler(_ =>
            JsonResp(HttpStatusCode.OK, $"{{\"ok\":true,\"deviceId\":\"{PairedId}\",\"revokedAtMs\":9999}}")));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);
        using var qpHttp = new HttpClient(new StubHttpHandler(_ => throw new InvalidOperationException("Unexpected")));
        using var qpClient = new EdgeQuickPairClient(qpHttp);

        var trustStore = new TrustStore();
        trustStore.Trust(PairedId, "Work Laptop", 100L, DerivedSecret);
        var bridge = new QuickPairTrustStoreBridge(
            new SameAccountQuickPairService(enrollment, new QuickPairOrchestrator(qpClient, new FakeKeyExchange())),
            trustStore,
            new FailingPersistence(failRevoked: true));

        await Assert.ThrowsAsync<IOException>(() =>
            bridge.RevokeDeviceAndPersistPurgeAsync(BaseUrl, ecdsa, PairedId, "lost"));

        Assert.True(trustStore.IsTrusted(PairedId));
        Assert.False(trustStore.IsRevoked(PairedId));
    }

    [Fact]
    public async Task RevokeDeviceAndPersistPurgeAsync_WhenSaveRevokedSucceedsAndSaveTrustedThrows_PreservesInMemoryTrust()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var dirHttp = new HttpClient(new StubHttpHandler(_ =>
            JsonResp(HttpStatusCode.OK, $"{{\"ok\":true,\"deviceId\":\"{PairedId}\",\"revokedAtMs\":9999}}")));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);
        using var qpHttp = new HttpClient(new StubHttpHandler(_ => throw new InvalidOperationException("Unexpected")));
        using var qpClient = new EdgeQuickPairClient(qpHttp);

        var trustStore = new TrustStore();
        trustStore.Trust(PairedId, "Work Laptop", 100L, DerivedSecret);
        var persistence = new FailingPersistence(failRevoked: false, failTrusted: true);
        var bridge = new QuickPairTrustStoreBridge(
            new SameAccountQuickPairService(enrollment, new QuickPairOrchestrator(qpClient, new FakeKeyExchange())),
            trustStore,
            persistence);

        await Assert.ThrowsAsync<IOException>(() =>
            bridge.RevokeDeviceAndPersistPurgeAsync(BaseUrl, ecdsa, PairedId, "lost"));

        Assert.True(persistence.RevokedSaved);
        Assert.False(persistence.TrustedSaved);
        Assert.True(trustStore.IsTrusted(PairedId));
        Assert.False(trustStore.IsRevoked(PairedId));
    }

    [Fact]
    public async Task BridgeWithFileTrustStorePersistence_RoundTripsCommitRevokeAndRePairAcrossReloads()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var dirHttp = new HttpClient(new StubHttpHandler(_ =>
            JsonResp(HttpStatusCode.OK, $"{{\"ok\":true,\"deviceId\":\"{PairedId}\",\"revokedAtMs\":9999}}")));
        using var dirClient = new EdgeAccountDirectoryClient(dirHttp);
        var enrollment = new EdgeEnrollmentCoordinator(dirClient, () => 1_798_000_000_000L);

        using var qpHttp = new HttpClient(new StubHttpHandler(_ =>
            JsonResp(HttpStatusCode.OK, $"{{\"ok\":true,\"requestId\":\"{ReqId}\",\"state\":\"accepted\"}}")));
        using var qpClient = new EdgeQuickPairClient(qpHttp);

        var filePersistence = new FileTrustStorePersistence(_tempDir);
        var liveStore = new TrustStore();
        var bridge = new QuickPairTrustStoreBridge(
            new SameAccountQuickPairService(enrollment, new QuickPairOrchestrator(qpClient, new FakeKeyExchange())),
            liveStore,
            filePersistence,
            () => 1000L);

        var pending = new EdgeQuickPairItem(
            RequestId: ReqId,
            CallerDeviceId: PairedId,
            TargetDeviceId: LocalId,
            Alg: EdgeQuickPairClient.AlgX25519,
            CallerEphemeralPubKeyB64: CallerPub,
            CreatedAtMs: 100L,
            ExpiresAtMs: 60_000L,
            Status: "pending",
            CallerLabel: "Pixel 9");

        QuickPairOrchestrationResult accepted = await bridge.ApproveIncomingRequestAndPersistTrustAsync(
            BaseUrl, LocalId, ecdsa, pending);
        Assert.Equal(QuickPairOrchestrationState.Accepted, accepted.State);

        var afterCommit = new TrustStore();
        filePersistence.LoadInto(afterCommit, loadedAtMonoMs: 2000L);
        Assert.True(afterCommit.IsTrusted(PairedId));
        Assert.True(afterCommit.TryGetPairSecret(PairedId, out byte[] secretBytes));
        Assert.Equal(DerivedSecret, Convert.ToHexStringLower(secretBytes));

        EdgeRevokeOutcome revoked = await bridge.RevokeDeviceAndPersistPurgeAsync(BaseUrl, ecdsa, PairedId, "lost");
        Assert.True(revoked.Ok);

        var afterRevoke = new TrustStore();
        filePersistence.LoadInto(afterRevoke, loadedAtMonoMs: 3000L);
        Assert.False(afterRevoke.IsTrusted(PairedId));
        Assert.True(afterRevoke.IsRevoked(PairedId));

        QuickPairOrchestrationResult rePaired = await bridge.ApproveIncomingRequestAndPersistTrustAsync(
            BaseUrl, LocalId, ecdsa, pending, allowRePairPreviouslyRevoked: true);
        Assert.Equal(QuickPairOrchestrationState.Accepted, rePaired.State);

        var afterRePair = new TrustStore();
        filePersistence.LoadInto(afterRePair, loadedAtMonoMs: 4000L);
        Assert.True(afterRePair.IsTrusted(PairedId));
        Assert.False(afterRePair.IsRevoked(PairedId));
    }
}
