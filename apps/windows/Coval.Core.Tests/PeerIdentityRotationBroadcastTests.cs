using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Coval.Core.Doorbell;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Xunit;

namespace Coval.Core.Tests;

public sealed class PeerIdentityRotationBroadcastTests
{
    private static readonly string TestBaseUrl = Uri.UriSchemeHttps + Uri.SchemeDelimiter + "edge.coval.test";

    [Fact]
    public async Task RotateEs256_Success_SignsPeerIdentityRotatePayload_AndMigratesRemotePeerTrustStore()
    {
        using ECDsa oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] oldSpki = oldKey.ExportSubjectPublicKeyInfo();
        string oldDeviceId = IdentityKeyAlgorithms.ComputeDeviceId(oldSpki);
        const long fixedNowMs = 1_780_000_000_000L;
        string? newDeviceId = null;

        var handler = new DelegateHandler(async (req, ct) =>
        {
            string body = await req.Content!.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(body);
            string parsedOldId = doc.RootElement.GetProperty("oldDeviceId").GetString()!;
            string parsedNewId = doc.RootElement.GetProperty("newDeviceId").GetString()!;
            string parsedNewAlg = doc.RootElement.GetProperty("newAlg").GetString()!;
            newDeviceId = parsedNewId;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    $$"""{"ok":true,"oldDeviceId":"{{parsedOldId}}","newDeviceId":"{{parsedNewId}}","alg":"{{parsedNewAlg}}"}""",
                    Encoding.UTF8,
                    "application/json"),
            };
        });
        using var http = new HttpClient(handler);
        var orchestrator = new EdgeDeviceKeyRotationOrchestrator(new EdgeAccountDirectoryClient(http), () => fixedNowMs);

        bool committed = false;
        bool callbackSawCommitted = false;
        IdentityRotationPayload? emitted = null;

        EdgeRotateDeviceOutcome outcome = await orchestrator.RotateEs256Async(
            baseUrl: TestBaseUrl,
            oldKey: oldKey,
            stageNewKey: () => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            commitStagedKey: () => committed = true,
            rollbackStagedKey: () => { },
            onPeerRotationSigned: payload =>
            {
                callbackSawCommitted = committed;
                emitted = payload;
            });

        Assert.True(outcome.Ok);
        Assert.True(callbackSawCommitted);
        Assert.NotNull(emitted);
        Assert.Equal(oldDeviceId, emitted!.OldDeviceId);
        Assert.Equal(newDeviceId, emitted.NewDeviceId);

        var remoteTrust = new TrustStore();
        string pairSecret = new string('f', 64);
        remoteTrust.Trust(oldDeviceId, "WinHost", 100, pairSecret);
        var peerHandler = new PeerCryptoControlHandler(remoteTrust);
        var env = new ControlEnvelope(
            5,
            "idrot-100-abcd1234",
            null,
            200,
            PeerCryptoControlHandler.IdentityRotateEnvelopeType,
            JsonSerializer.SerializeToElement(emitted, CovalJsonContext.Default.IdentityRotationPayload));

        IdentityRotateControlOutcome peerOutcome = peerHandler.HandleIdentityRotateEnvelope(
            env,
            oldDeviceId,
            oldSpki,
            fixedNowMs + 500,
            250,
            (type, ack, mono, replyTo) => new ControlEnvelope(
                5, "ack-100-abcd1234", replyTo, mono, type,
                JsonSerializer.SerializeToElement(ack, CovalJsonContext.Default.IdentityRotateAckPayload)));

        Assert.True(peerOutcome.Result.Applied);
        Assert.True(peerOutcome.Result.PreservedPairSecret);
        Assert.False(remoteTrust.IsTrusted(oldDeviceId));
        Assert.True(remoteTrust.IsTrusted(newDeviceId!));
        Assert.True(remoteTrust.TryGetPairSecret(newDeviceId!, out byte[] migratedSecret));
        Assert.Equal(pairSecret, Convert.ToHexString(migratedSecret).ToLowerInvariant());
    }

    [Fact]
    public async Task RotateEs256_PeerSigningOrBroadcastThrows_StillCommitsLocalKey()
    {
        using ECDsa oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var handler = new DelegateHandler(async (req, ct) =>
        {
            string body = await req.Content!.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(body);
            string parsedOldId = doc.RootElement.GetProperty("oldDeviceId").GetString()!;
            string parsedNewId = doc.RootElement.GetProperty("newDeviceId").GetString()!;
            string parsedNewAlg = doc.RootElement.GetProperty("newAlg").GetString()!;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    $$"""{"ok":true,"oldDeviceId":"{{parsedOldId}}","newDeviceId":"{{parsedNewId}}","alg":"{{parsedNewAlg}}"}""",
                    Encoding.UTF8,
                    "application/json"),
            };
        });
        using var http = new HttpClient(handler);

        // Case 1: peer rotation signing throws after Edge accepts -> still commits local key, skips callback.
        int clockCalls = 0;
        var signingFailOrchestrator = new EdgeDeviceKeyRotationOrchestrator(
            new EdgeAccountDirectoryClient(http),
            () => ++clockCalls >= 3
                ? throw new InvalidOperationException("simulated peer signing failure")
                : 1_780_000_000_000L);
        bool signingFailCommitted = false;
        int signingFailCallbackCount = 0;
        EdgeRotateDeviceOutcome signingFailOutcome = await signingFailOrchestrator.RotateEs256Async(
            baseUrl: TestBaseUrl,
            oldKey: oldKey,
            stageNewKey: () => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            commitStagedKey: () => signingFailCommitted = true,
            rollbackStagedKey: () => { },
            onPeerRotationSigned: _ => signingFailCallbackCount++);

        Assert.True(signingFailOutcome.Ok);
        Assert.True(signingFailCommitted);
        Assert.Equal(0, signingFailCallbackCount);

        // Case 2: broadcast callback throws after local commit -> still returns Ok.
        var orchestrator = new EdgeDeviceKeyRotationOrchestrator(new EdgeAccountDirectoryClient(http));
        bool committed = false;
        bool callbackInvoked = false;
        EdgeRotateDeviceOutcome outcome = await orchestrator.RotateEs256Async(
            baseUrl: TestBaseUrl,
            oldKey: oldKey,
            stageNewKey: () => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            commitStagedKey: () => committed = true,
            rollbackStagedKey: () => { },
            onPeerRotationSigned: _ =>
            {
                callbackInvoked = true;
                throw new InvalidOperationException("simulated broadcast failure");
            });

        Assert.True(outcome.Ok);
        Assert.True(committed);
        Assert.True(callbackInvoked);
    }

    [Fact]
    public async Task RotateEs256_EdgeRejectOrCommitThrow_NeverInvokesPeerRotationCallback()
    {
        using ECDsa oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        int callbackCount = 0;

        var rejectHandler = new DelegateHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)
        {
            Content = new StringContent("{\"error\":\"unauthorized\"}", Encoding.UTF8, "application/json"),
        }));
        using var rejectHttp = new HttpClient(rejectHandler);
        var rejectOrchestrator = new EdgeDeviceKeyRotationOrchestrator(new EdgeAccountDirectoryClient(rejectHttp));

        EdgeRotateDeviceOutcome rejected = await rejectOrchestrator.RotateEs256Async(
            baseUrl: TestBaseUrl,
            oldKey: oldKey,
            stageNewKey: () => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            commitStagedKey: () => { },
            rollbackStagedKey: () => { },
            onPeerRotationSigned: _ => callbackCount++);

        Assert.False(rejected.Ok);
        Assert.Equal(0, callbackCount);

        var okHandler = new DelegateHandler(async (req, ct) =>
        {
            string body = await req.Content!.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(body);
            string parsedOldId = doc.RootElement.GetProperty("oldDeviceId").GetString()!;
            string parsedNewId = doc.RootElement.GetProperty("newDeviceId").GetString()!;
            string parsedNewAlg = doc.RootElement.GetProperty("newAlg").GetString()!;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    $$"""{"ok":true,"oldDeviceId":"{{parsedOldId}}","newDeviceId":"{{parsedNewId}}","alg":"{{parsedNewAlg}}"}""",
                    Encoding.UTF8,
                    "application/json"),
            };
        });
        using var okHttp = new HttpClient(okHandler);
        var okOrchestrator = new EdgeDeviceKeyRotationOrchestrator(new EdgeAccountDirectoryClient(okHttp));

        await Assert.ThrowsAsync<IOException>(() => okOrchestrator.RotateEs256Async(
            baseUrl: TestBaseUrl,
            oldKey: oldKey,
            stageNewKey: () => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            commitStagedKey: () => throw new IOException("simulated disk failure"),
            rollbackStagedKey: () => { },
            onPeerRotationSigned: _ => callbackCount++));

        Assert.Equal(0, callbackCount);
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request, cancellationToken);
    }
}
