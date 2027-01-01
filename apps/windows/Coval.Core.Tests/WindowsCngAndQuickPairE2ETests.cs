using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Coval.Platform.Windows;
using Xunit;

namespace Coval.Core.Tests;

public sealed class WindowsCngAndQuickPairE2ETests
{
    [Fact]
    public void NonExportableCngIdentityKey_SignsEnrollmentAndDevicePopRequests()
    {
        if (!OperatingSystem.IsWindows())
            return;

        string tempDir = Path.Combine(Path.GetTempPath(), $"coval-cng-pop-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string? containerName = null;
        try
        {
            using DeviceIdentity identity = WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(tempDir, "coval-win-pop-test");
            string metaPath = Path.Combine(tempDir, "identity.cng");
            Assert.True(File.Exists(metaPath));
            containerName = File.ReadAllText(metaPath).Trim();

            using ECDsa? key = identity.Certificate.GetECDsaPrivateKey();
            Assert.NotNull(key);

            byte[] spkiDer = identity.Certificate.PublicKey.ExportSubjectPublicKeyInfo();
            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

            // 1. Verify /v1/enroll PoP payload signed by the non-exportable CNG key
            EdgeEnrollmentRequest enrollReq = EdgeEnrollmentCodec.CreateEs256EnrollRequest(key!, nowMs);
            Assert.Equal(identity.DeviceId, enrollReq.DeviceId);
            Assert.Equal("ES256", enrollReq.Alg);
            string expectedSpkiB64u = Convert.ToBase64String(spkiDer).Replace('+', '-').Replace('/', '_').TrimEnd('=');
            Assert.Equal(expectedSpkiB64u, enrollReq.DevicePubKeyB64);

            EdgeEnrollmentVerifyResult enrollVerify = EdgeEnrollmentCodec.VerifyEnrollRequest(enrollReq, nowMs);
            Assert.True(enrollVerify.IsValid, enrollVerify.ErrorCode);

            // 2. Verify /v1/relay/{roomId} and /v1/devices PoP headers signed by the non-exportable CNG key
            string roomId = new string('a', 64);
            EdgeDeviceRequestHeaders relayHeaders = EdgeDeviceAuthSigner.SignEs256(
                key!,
                "GET",
                $"/v1/relay/{roomId}",
                [],
                nowMs);
            Assert.Equal(identity.DeviceId, relayHeaders.DeviceId);
            EdgeDeviceAuthVerifyResult relayVerify = EdgeDeviceAuthSigner.Verify(
                relayHeaders,
                "GET",
                $"/v1/relay/{roomId}",
                [],
                spkiDer,
                nowMs);
            Assert.True(relayVerify.IsValid, relayVerify.ErrorCode);
        }
        finally
        {
            if (!string.IsNullOrWhiteSpace(containerName))
            {
                try
                {
                    if (CngKey.Exists(containerName, CngProvider.MicrosoftSoftwareKeyStorageProvider))
                    {
                        using CngKey k = CngKey.Open(containerName, CngProvider.MicrosoftSoftwareKeyStorageProvider);
                        k.Delete();
                    }
                }
                catch { }
            }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task QuickPairConsentSession_EndToEnd_UnilateralUnpair_AndRemoteRePairProducesNewSecret()
    {
        using var aliceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var bobKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string aliceId = Convert.ToHexStringLower(SHA256.HashData(aliceKey.ExportSubjectPublicKeyInfo()));
        string bobId = Convert.ToHexStringLower(SHA256.HashData(bobKey.ExportSubjectPublicKeyInfo()));

        const string baseUrl = "https://edge.coval.example";
        var aliceStore = new TrustStore();
        var bobStore = new TrustStore();
        var alicePersist = new InMemoryTrustStorePersistence();
        var bobPersist = new InMemoryTrustStorePersistence();

        long nowMs = 1_800_000_000_000L;
        var backend = new FakeSameAccountEdgeBackend(
            aliceId,
            "Alice-PC",
            bobId,
            "Bob-Phone",
            () => nowMs);

        using var aliceHttp = new HttpClient(backend);
        using var bobHttp = new HttpClient(backend);

        using var aliceDirClient = new EdgeAccountDirectoryClient(aliceHttp);
        using var bobDirClient = new EdgeAccountDirectoryClient(bobHttp);
        using var aliceQpClient = new EdgeQuickPairClient(aliceHttp);
        using var bobQpClient = new EdgeQuickPairClient(bobHttp);

        var aliceEnroll = new EdgeEnrollmentCoordinator(aliceDirClient, () => nowMs);
        var bobEnroll = new EdgeEnrollmentCoordinator(bobDirClient, () => nowMs);

        using var aliceKex = PqcRuntimeProviderRegistry.Default.CreateQuickPairKeyExchange();
        using var bobKex = PqcRuntimeProviderRegistry.Default.CreateQuickPairKeyExchange();

        var aliceService = new SameAccountQuickPairService(aliceEnroll, new QuickPairOrchestrator(aliceQpClient, aliceKex));
        var bobService = new SameAccountQuickPairService(bobEnroll, new QuickPairOrchestrator(bobQpClient, bobKex));

        var aliceBridge = new QuickPairTrustStoreBridge(aliceService, aliceStore, alicePersist);
        var bobBridge = new QuickPairTrustStoreBridge(bobService, bobStore, bobPersist);

        var aliceSession = new QuickPairConsentSession(aliceService, aliceBridge, aliceStore, () => nowMs);
        var bobSession = new QuickPairConsentSession(bobService, bobBridge, bobStore, () => nowMs);

        // Step 1: Initial directory refresh — zero auto-pairing
        QuickPairSessionRefreshResult initAlice = await aliceSession.RefreshAsync(baseUrl, aliceId, aliceKey, nowMs, TestContext.Current.CancellationToken);
        Assert.NotNull(initAlice.ConsentSnapshot);
        QuickPairUiModel initUi = QuickPairUiPresenter.Project(initAlice.ConsentSnapshot!);
        Assert.Empty(initUi.PairedCards);
        QuickPairDeviceCardModel bobCard = Assert.Single(initUi.CandidateCards);
        Assert.Equal(QuickPairDeviceAction.InitiateQuickPair, bobCard.PrimaryAction);
        Assert.False(aliceStore.IsTrusted(bobId));

        // Step 2: Alice initiates Quick Pair and Bob approves
        Task<QuickPairOrchestrationResult> alicePair1Task = aliceSession.InitiateQuickPairAsync(
            baseUrl, aliceId, aliceKey, bobId, "Bob-Phone",
            pollInterval: TimeSpan.FromMilliseconds(10), maxPollAttempts: 30,
            callerLabel: "Alice-PC", ct: TestContext.Current.CancellationToken);

        QuickPairIncomingPrompt bobPrompt1 = await WaitForPromptAsync(bobSession, baseUrl, bobId, bobKey, nowMs);
        Assert.False(bobPrompt1.RequiresRePairConfirmation);
        QuickPairOrchestrationResult bobRes1 = await bobSession.ApproveIncomingAsync(
            baseUrl, bobId, bobKey, bobPrompt1, ct: TestContext.Current.CancellationToken);
        QuickPairOrchestrationResult aliceRes1 = await alicePair1Task;

        Assert.Equal(QuickPairOrchestrationState.Accepted, aliceRes1.State);
        Assert.Equal(QuickPairOrchestrationState.Accepted, bobRes1.State);
        Assert.Equal(aliceRes1.PairSecretHex, bobRes1.PairSecretHex);
        Assert.True(aliceStore.IsTrusted(bobId));
        Assert.True(bobStore.IsTrusted(aliceId));
        Assert.NotNull(alicePersist.LastTrusted);
        Assert.NotNull(bobPersist.LastTrusted);
        string firstSecret = aliceRes1.PairSecretHex!;

        // Step 3: Bob unilaterally unpairs Alice (local revoke) — device stays in same-account directory
        bobStore.Revoke(aliceId);
        Assert.False(bobStore.IsTrusted(aliceId));
        Assert.True(bobStore.IsRevoked(aliceId));

        QuickPairSessionRefreshResult bobAfterUnpair = await bobSession.RefreshAsync(baseUrl, bobId, bobKey, nowMs, TestContext.Current.CancellationToken);
        QuickPairUiModel bobUi = QuickPairUiPresenter.Project(bobAfterUnpair.ConsentSnapshot!);
        QuickPairDeviceCardModel aliceCard = Assert.Single(bobUi.CandidateCards);
        Assert.Equal(QuickPairDeviceAction.RePairAfterUnpair, aliceCard.PrimaryAction);
        Assert.True(aliceCard.IsLocallyRevoked);

        // Step 4: Alice initiates remote re-pair; Bob sees RequiresRePairConfirmation and approves -> brand-new secret
        Task<QuickPairOrchestrationResult> alicePair2Task = aliceSession.InitiateQuickPairAsync(
            baseUrl, aliceId, aliceKey, bobId, "Bob-Phone",
            pollInterval: TimeSpan.FromMilliseconds(10), maxPollAttempts: 30,
            callerLabel: "Alice-PC", ct: TestContext.Current.CancellationToken);

        QuickPairIncomingPrompt bobPrompt2 = await WaitForPromptAsync(bobSession, baseUrl, bobId, bobKey, nowMs);
        Assert.True(bobPrompt2.RequiresRePairConfirmation);
        QuickPairConsentDialogModel dialogModel = QuickPairUiPresenter.ToDialogModel(bobPrompt2);
        Assert.Equal(QuickPairUiPresenter.DialogConfirmRePair, dialogModel.ConfirmLabel);

        QuickPairOrchestrationResult bobRes2 = await bobSession.ApproveIncomingAsync(
            baseUrl, bobId, bobKey, bobPrompt2,
            allowRePairPreviouslyRevoked: true,
            ct: TestContext.Current.CancellationToken);
        QuickPairOrchestrationResult aliceRes2 = await alicePair2Task;

        Assert.Equal(QuickPairOrchestrationState.Accepted, aliceRes2.State);
        Assert.Equal(QuickPairOrchestrationState.Accepted, bobRes2.State);
        Assert.Equal(aliceRes2.PairSecretHex, bobRes2.PairSecretHex);
        Assert.NotEqual(firstSecret, aliceRes2.PairSecretHex);
        Assert.True(bobStore.IsTrusted(aliceId));
        Assert.False(bobStore.IsRevoked(aliceId));
    }

    private static async Task<QuickPairIncomingPrompt> WaitForPromptAsync(
        QuickPairConsentSession session,
        string baseUrl,
        string deviceId,
        ECDsa key,
        long nowMs)
    {
        for (int i = 0; i < 30; i++)
        {
            QuickPairSessionRefreshResult r = await session.RefreshAsync(baseUrl, deviceId, key, nowMs);
            if (r.ConsentSnapshot is { IncomingPrompts.Count: > 0 })
                return r.ConsentSnapshot.IncomingPrompts[0];
            await Task.Delay(15);
        }
        throw new TimeoutException("Expected incoming quick-pair prompt did not arrive.");
    }

    private sealed class InMemoryTrustStorePersistence : ITrustStorePersistence
    {
        public string? LastTrusted { get; private set; }
        public string? LastRevoked { get; private set; }
        public void SaveTrusted(string serializedTrusted) => LastTrusted = serializedTrusted;
        public void SaveRevoked(string serializedRevoked) => LastRevoked = serializedRevoked;
    }

    private sealed class FakeSameAccountEdgeBackend(
        string aliceId,
        string aliceLabel,
        string bobId,
        string bobLabel,
        Func<long> clockMs) : HttpMessageHandler
    {
        private readonly object _gate = new();
        private readonly Dictionary<string, EdgeQuickPairItem> _requests = new(StringComparer.Ordinal);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string callerId = request.Headers.TryGetValues(EdgeDeviceRequestHeaders.HeaderDeviceId, out IEnumerable<string>? vals)
                ? vals.First()
                : string.Empty;
            string path = request.RequestUri!.AbsolutePath;
            string body = request.Content is not null ? await request.Content.ReadAsStringAsync(cancellationToken) : string.Empty;

            if (path == EdgeAccountDirectoryClient.DevicesPath)
            {
                string json = $$"""
                {
                  "ok": true,
                  "subject": "user@example.com",
                  "devices": [
                    { "deviceId": "{{aliceId}}", "alg": "ES256", "spkiBase64": "AAAA", "subject": "user@example.com", "enrolledAtMs": 1700000000000, "label": "{{aliceLabel}}" },
                    { "deviceId": "{{bobId}}", "alg": "ES256", "spkiBase64": "BBBB", "subject": "user@example.com", "enrolledAtMs": 1700000000001, "label": "{{bobLabel}}" }
                  ]
                }
                """;
                return JsonResp(json);
            }

            if (path == EdgeQuickPairClient.RequestPath)
            {
                using JsonDocument doc = JsonDocument.Parse(body);
                string reqId = doc.RootElement.GetProperty("requestId").GetString()!;
                string targetId = doc.RootElement.GetProperty("targetDeviceId").GetString()!;
                string pubB64 = doc.RootElement.GetProperty("callerEphemeralPubKeyB64").GetString()!;
                string alg = doc.RootElement.GetProperty("alg").GetString()!;
                string? label = doc.RootElement.TryGetProperty("callerLabel", out JsonElement l) ? l.GetString() : null;
                long now = clockMs();
                var item = new EdgeQuickPairItem(reqId, callerId, targetId, alg, "pending", now, now + 180_000, label, pubB64);
                lock (_gate) { _requests[reqId] = item; }
                return JsonResp($$"""{"ok":true,"requestId":"{{reqId}}","expiresAtMs":{{item.ExpiresAtMs}}}""");
            }

            if (path == EdgeQuickPairClient.PendingPath)
            {
                List<EdgeQuickPairItem> pending;
                lock (_gate)
                {
                    pending = _requests.Values.Where(r => r.Status == "pending" && r.TargetDeviceId == callerId).ToList();
                }
                var sb = new StringBuilder("""{"ok":true,"requests":[""");
                for (int i = 0; i < pending.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    sb.Append(SerializeItem(pending[i]));
                }
                sb.Append("]}");
                return JsonResp(sb.ToString());
            }

            if (path == EdgeQuickPairClient.AcceptPath)
            {
                using JsonDocument doc = JsonDocument.Parse(body);
                string reqId = doc.RootElement.GetProperty("requestId").GetString()!;
                string respPub = doc.RootElement.GetProperty("responderEphemeralPubKeyB64").GetString()!;
                string? kemCt = doc.RootElement.TryGetProperty("kemCiphertextB64", out JsonElement k) ? k.GetString() : null;
                EdgeQuickPairItem updated;
                lock (_gate)
                {
                    updated = _requests[reqId] with { Status = "accepted", ResponderEphemeralPubKeyB64 = respPub, KemCiphertextB64 = kemCt };
                    _requests[reqId] = updated;
                }
                return JsonResp($$"""{"ok":true,"status":"accepted","request":{{SerializeItem(updated)}}}""");
            }

            if (path == EdgeQuickPairClient.StatusPath)
            {
                string reqId = request.RequestUri.Query.Split("requestId=")[1];
                EdgeQuickPairItem item;
                lock (_gate) { item = _requests[reqId]; }
                return JsonResp($$"""{"ok":true,"status":"{{item.Status}}","request":{{SerializeItem(item)}}}""");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        private static string SerializeItem(EdgeQuickPairItem item) =>
            JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["requestId"] = item.RequestId,
                ["callerDeviceId"] = item.CallerDeviceId,
                ["targetDeviceId"] = item.TargetDeviceId,
                ["alg"] = item.Alg,
                ["status"] = item.Status,
                ["createdAtMs"] = item.CreatedAtMs,
                ["expiresAtMs"] = item.ExpiresAtMs,
                ["callerLabel"] = item.CallerLabel,
                ["callerEphemeralPubKeyB64"] = item.CallerEphemeralPubKeyB64,
                ["responderEphemeralPubKeyB64"] = item.ResponderEphemeralPubKeyB64,
                ["kemCiphertextB64"] = item.KemCiphertextB64
            });

        private static HttpResponseMessage JsonResp(string json) =>
            new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
