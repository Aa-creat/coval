using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgePqcAlgorithmAgileClientTests
{
    private const long FixedNowMs = 1_800_000_000_000L;
    private const string EdgeBaseUrl = "https://edge.coval.example";

    [Fact]
    public void EdgeEnrollmentCodec_CreateEnrollRequest_SupportsMlDsa65AndMlDsa87_AndRejectsMismatchedDeviceId()
    {
        using var ml65 = new SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.MlDsa65, "ml65-enroll");
        using var ml87 = new SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.MlDsa87, "ml87-enroll");

        EdgeEnrollmentRequest req65 = EdgeEnrollmentCodec.CreateEnrollRequest(ml65, FixedNowMs);
        EdgeEnrollmentRequest req87 = EdgeEnrollmentCodec.CreateEnrollRequest(ml87, FixedNowMs);

        Assert.Equal("ML-DSA-65", req65.Alg);
        Assert.Equal(ml65.DeviceId, req65.DeviceId);
        Assert.Equal("ML-DSA-87", req87.Alg);
        Assert.Equal(ml87.DeviceId, req87.DeviceId);

        EdgeEnrollmentVerifyResult v65 = EdgeEnrollmentCodec.VerifyEnrollRequest(
            req65, FixedNowMs, customVerifier: SyntheticPqcIdentityProvider.Verify);
        EdgeEnrollmentVerifyResult v87 = EdgeEnrollmentCodec.VerifyEnrollRequest(
            req87, FixedNowMs, customVerifier: SyntheticPqcIdentityProvider.Verify);

        Assert.True(v65.IsValid);
        Assert.True(v87.IsValid);

        using var badProvider = new MismatchedDeviceIdProvider(ml65);
        Assert.Throws<ArgumentException>(() => EdgeEnrollmentCodec.CreateEnrollRequest(badProvider, FixedNowMs));

        using var emptySigProvider = new EmptySignatureProvider(ml65);
        Assert.Throws<CryptographicException>(() => EdgeEnrollmentCodec.CreateEnrollRequest(emptySigProvider, FixedNowMs));
    }

    [Fact]
    public void EdgeDeviceAuthSigner_Sign_SupportsPqcAndVerifiesWithCustomVerifier()
    {
        using var ml65 = new SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.MlDsa65, "ml65-pop");
        byte[] body = Encoding.UTF8.GetBytes("{\"target\":\"abc\"}");

        EdgeDeviceRequestHeaders headers = EdgeDeviceAuthSigner.Sign(
            ml65, "POST", "/v1/devices/rotate", body, FixedNowMs);

        Assert.Equal("ML-DSA-65", headers.Alg);
        Assert.Equal(ml65.DeviceId, headers.DeviceId);

        EdgeDeviceAuthVerifyResult ok = EdgeDeviceAuthSigner.Verify(
            headers, "POST", "/v1/devices/rotate", body, ml65.ExportSubjectPublicKeyInfo(),
            FixedNowMs, pqcVerifier: SyntheticPqcIdentityProvider.Verify);
        Assert.True(ok.IsValid);

        EdgeDeviceAuthVerifyResult tampered = EdgeDeviceAuthSigner.Verify(
            headers, "POST", "/v1/devices/rotate", Encoding.UTF8.GetBytes("{\"target\":\"xyz\"}"),
            ml65.ExportSubjectPublicKeyInfo(), FixedNowMs, pqcVerifier: SyntheticPqcIdentityProvider.Verify);
        Assert.False(tampered.IsValid);
        Assert.Equal("invalid_signature", tampered.ErrorCode);

        using var badProvider = new MismatchedDeviceIdProvider(ml65);
        Assert.Throws<ArgumentException>(() =>
            EdgeDeviceAuthSigner.Sign(badProvider, "GET", "/v1/devices", ReadOnlySpan<byte>.Empty, FixedNowMs));

        using var emptySigProvider = new EmptySignatureProvider(ml65);
        Assert.Throws<CryptographicException>(() =>
            EdgeDeviceAuthSigner.Sign(emptySigProvider, "GET", "/v1/devices", ReadOnlySpan<byte>.Empty, FixedNowMs));
    }

    [Fact]
    public void NativeNetMlDsa_EndToEndEnrollAndPop_WhenSupportedOnHost()
    {
        if (!NetMlDsaIdentityKeyProvider.IsSupported)
        {
            return;
        }

        using var ml65 = NetMlDsaIdentityKeyProvider.CreateEphemeral(IdentityKeyAlgorithm.MlDsa65);
        EdgeEnrollmentRequest enrollReq = EdgeEnrollmentCodec.CreateEnrollRequest(ml65, FixedNowMs);
        EdgeEnrollmentVerifyResult enrollRes = EdgeEnrollmentCodec.VerifyEnrollRequest(
            enrollReq,
            FixedNowMs,
            customVerifier: static (alg, spki, msg, sig) =>
                IdentityKeyAlgorithms.TryParseWireName(alg, out IdentityKeyAlgorithm parsed) &&
                NetMlDsaIdentityKeyProvider.VerifyWithSpki(parsed, spki, msg, sig));
        Assert.True(enrollRes.IsValid);

        byte[] body = Encoding.UTF8.GetBytes("{\"ok\":true}");
        EdgeDeviceRequestHeaders pop = EdgeDeviceAuthSigner.Sign(ml65, "POST", "/v1/wake", body, FixedNowMs);
        EdgeDeviceAuthVerifyResult popRes = EdgeDeviceAuthSigner.Verify(
            pop, "POST", "/v1/wake", body, ml65.ExportSubjectPublicKeyInfo(), FixedNowMs,
            pqcVerifier: static (alg, spki, msg, sig) =>
                IdentityKeyAlgorithms.TryParseWireName(alg, out IdentityKeyAlgorithm parsed) &&
                NetMlDsaIdentityKeyProvider.VerifyWithSpki(parsed, spki, msg, sig));
        Assert.True(popRes.IsValid);
    }

    [Fact]
    public async Task EdgeBrowserEnrollClient_CompleteAsync_EnrollsMlDsa65WithVerifiedPop()
    {
        using var ml65 = new SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.MlDsa65, "ml65-browser");
        string? capturedBody = null;
        var handler = new StubHttpHandler(async (req, ct) =>
        {
            Assert.Equal(HttpMethod.Post, req.Method);
            Assert.Equal("/v1/auth/enroll/complete", req.RequestUri?.AbsolutePath);
            capturedBody = await req.Content!.ReadAsStringAsync(ct);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    $$"""{"ok":true,"deviceId":"{{ml65.DeviceId}}","alg":"ML-DSA-65","enrolledAtMs":{{FixedNowMs}}}""",
                    Encoding.UTF8,
                    "application/json"),
            };
        });

        using var http = new HttpClient(handler);
        using var client = new EdgeBrowserEnrollClient(http, ownsHttp: false, clockMs: () => FixedNowMs);

        string verifier = new string('v', 43);
        EdgeEnrollOutcome outcome = await client.CompleteAsync(
            baseUrl: EdgeBaseUrl,
            authorizationCode: "code-pqc-123",
            codeVerifier: verifier,
            redirectUri: EdgeAccessAuthFlow.AndroidAppLinkRedirectUri,
            deviceIdentity: ml65,
            deviceLabel: "Win11-PQC");

        Assert.True(outcome.Ok);
        Assert.Equal("ML-DSA-65", outcome.Alg);
        Assert.Equal(ml65.DeviceId, outcome.DeviceId);
        Assert.NotNull(capturedBody);

        using JsonDocument doc = JsonDocument.Parse(capturedBody!);
        JsonElement root = doc.RootElement;
        Assert.Equal("ML-DSA-65", root.GetProperty("alg").GetString());
        Assert.Equal("Win11-PQC", root.GetProperty("label").GetString());

        var enrollReq = new EdgeEnrollmentRequest(
            DeviceId: root.GetProperty("deviceId").GetString()!,
            Alg: root.GetProperty("alg").GetString()!,
            DevicePubKeyB64: root.GetProperty("devicePubKeyB64").GetString()!,
            TimestampMs: root.GetProperty("timestampMs").GetInt64(),
            NonceHex: root.GetProperty("nonceHex").GetString()!,
            PopSignatureB64Url: root.GetProperty("popSignatureB64Url").GetString()!);

        EdgeEnrollmentVerifyResult verify = EdgeEnrollmentCodec.VerifyEnrollRequest(
            enrollReq, FixedNowMs, customVerifier: SyntheticPqcIdentityProvider.Verify);
        Assert.True(verify.IsValid);
    }

    [Fact]
    public async Task EdgeDeviceKeyRotationOrchestrator_RotateAsync_Es256ToMlDsa65_And_MlDsa65ToMlDsa87()
    {
        using var es256 = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var ml65 = new SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.MlDsa65, "rot-ml65");
        using var ml87 = new SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.MlDsa87, "rot-ml87");

        string? capturedPopAlg = null;
        string? capturedBody = null;
        var handler = new StubHttpHandler(async (req, ct) =>
        {
            capturedPopAlg = req.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderKeyAlg).Single();
            capturedBody = await req.Content!.ReadAsStringAsync(ct);
            using JsonDocument doc = JsonDocument.Parse(capturedBody);
            string oldId = doc.RootElement.GetProperty("oldDeviceId").GetString()!;
            string newId = doc.RootElement.GetProperty("newDeviceId").GetString()!;
            string newAlg = doc.RootElement.GetProperty("newAlg").GetString()!;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    $$"""{"ok":true,"oldDeviceId":"{{oldId}}","newDeviceId":"{{newId}}","alg":"{{newAlg}}","rotatedAtMs":{{FixedNowMs}}}""",
                    Encoding.UTF8,
                    "application/json"),
            };
        });

        using var http = new HttpClient(handler);
        using var dirClient = new EdgeAccountDirectoryClient(http, ownsHttp: false);
        var orchestrator = new EdgeDeviceKeyRotationOrchestrator(dirClient, () => FixedNowMs);

        // Step 1: ES256 -> ML-DSA-65
        bool committed1 = false;
        IdentityRotationPayload? broadcast1 = null;
        EdgeRotateDeviceOutcome out1 = await orchestrator.RotateAsync(
            baseUrl: EdgeBaseUrl,
            oldKey: es256,
            stageNewKey: () => ml65,
            commitStagedKey: () => committed1 = true,
            rollbackStagedKey: () => throw new InvalidOperationException("Should not rollback"),
            label: "Win11-PQC",
            reason: "pqc_upgrade",
            onPeerRotationSigned: p => broadcast1 = p,
            disposeStagedKey: false);

        Assert.True(out1.Ok);
        Assert.True(committed1);
        Assert.Equal("ES256", capturedPopAlg);
        Assert.Equal("ML-DSA-65", out1.Alg);
        Assert.NotNull(broadcast1);
        Assert.Equal("ML-DSA-65", broadcast1!.NewAlg);
        Assert.True(IdentityRotationCodec.Verify(
            broadcast1,
            es256.ExportSubjectPublicKeyInfo(),
            FixedNowMs,
            customVerifier: (alg, spki, msg, sig) => SyntheticPqcIdentityProvider.Verify(alg, spki.ToArray(), msg.ToArray(), sig.ToArray())).IsValid);

        // Step 2: ML-DSA-65 -> ML-DSA-87 (outer PoP signed with ML-DSA-65!)
        bool committed2 = false;
        IdentityRotationPayload? broadcast2 = null;
        EdgeRotateDeviceOutcome out2 = await orchestrator.RotateAsync(
            baseUrl: EdgeBaseUrl,
            oldKey: ml65,
            stageNewKey: () => ml87,
            commitStagedKey: () => committed2 = true,
            rollbackStagedKey: () => throw new InvalidOperationException("Should not rollback"),
            label: "Win11-PQC-L5",
            reason: "pqc_level_upgrade",
            onPeerRotationSigned: p => broadcast2 = p,
            disposeStagedKey: false);

        Assert.True(out2.Ok);
        Assert.True(committed2);
        Assert.Equal("ML-DSA-65", capturedPopAlg);
        Assert.Equal("ML-DSA-87", out2.Alg);
        Assert.NotNull(broadcast2);
        Assert.Equal(ml65.DeviceId, broadcast2!.OldDeviceId);
        Assert.Equal(ml87.DeviceId, broadcast2.NewDeviceId);
        Assert.Equal("ML-DSA-87", broadcast2.NewAlg);
    }

    [Fact]
    public async Task EdgeDeviceKeyRotationOrchestrator_RotateAsync_RollsBackAndDisposesOnEdgeReject()
    {
        using var ml65 = new SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.MlDsa65, "old-ml65");
        var stagedMl87 = new SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.MlDsa87, "new-ml87");

        var handler = new StubHttpHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden)
        {
            Content = new StringContent("""{"ok":false,"error":"device_revoked"}""", Encoding.UTF8, "application/json"),
        }));

        using var http = new HttpClient(handler);
        using var dirClient = new EdgeAccountDirectoryClient(http, ownsHttp: false);
        var orchestrator = new EdgeDeviceKeyRotationOrchestrator(dirClient, () => FixedNowMs);

        bool rolledBack = false;
        bool committed = false;
        bool broadcastCalled = false;

        EdgeRotateDeviceOutcome outcome = await orchestrator.RotateAsync(
            baseUrl: EdgeBaseUrl,
            oldKey: ml65,
            stageNewKey: () => stagedMl87,
            commitStagedKey: () => committed = true,
            rollbackStagedKey: () => rolledBack = true,
            onPeerRotationSigned: _ => broadcastCalled = true,
            disposeStagedKey: true);

        Assert.False(outcome.Ok);
        Assert.Equal(403, outcome.StatusCode);
        Assert.True(rolledBack);
        Assert.False(committed);
        Assert.False(broadcastCalled);
        Assert.True(stagedMl87.IsDisposed);
    }

    private sealed class SyntheticPqcIdentityProvider : IIdentityKeyProvider
    {
        private readonly byte[] _spki;
        public IdentityKeyAlgorithm Algorithm { get; }
        public string WireAlgorithm => IdentityKeyAlgorithms.ToWireName(Algorithm);
        public string DeviceId { get; }
        public bool IsDisposed { get; private set; }

        public SyntheticPqcIdentityProvider(IdentityKeyAlgorithm algorithm, string seed)
        {
            Algorithm = algorithm;
            _spki = Encoding.UTF8.GetBytes($"synthetic-spki|{WireAlgorithm}|{seed}");
            DeviceId = IdentityKeyAlgorithms.ComputeDeviceId(_spki);
        }

        public byte[] ExportSubjectPublicKeyInfo() => (byte[])_spki.Clone();

        public byte[] SignData(ReadOnlySpan<byte> data) => ComputeTag(WireAlgorithm, _spki, data);

        public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) =>
            CryptographicOperations.FixedTimeEquals(ComputeTag(WireAlgorithm, _spki, data), signature);

        public static bool Verify(string alg, byte[] spki, byte[] msg, byte[] sig) =>
            CryptographicOperations.FixedTimeEquals(ComputeTag(alg, spki, msg), sig);

        private static byte[] ComputeTag(string alg, byte[] spki, ReadOnlySpan<byte> msg)
        {
            byte[] key = SHA256.HashData(Encoding.UTF8.GetBytes(alg).Concat(spki).ToArray());
            return HMACSHA256.HashData(key, msg);
        }

        public void Dispose() => IsDisposed = true;
    }

    private sealed class MismatchedDeviceIdProvider(IIdentityKeyProvider inner) : IIdentityKeyProvider
    {
        public IdentityKeyAlgorithm Algorithm => inner.Algorithm;
        public string WireAlgorithm => inner.WireAlgorithm;
        public string DeviceId => new string('0', 64);
        public byte[] ExportSubjectPublicKeyInfo() => inner.ExportSubjectPublicKeyInfo();
        public byte[] SignData(ReadOnlySpan<byte> data) => inner.SignData(data);
        public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) => inner.VerifyData(data, signature);
        public void Dispose() { }
    }

    private sealed class EmptySignatureProvider(IIdentityKeyProvider inner) : IIdentityKeyProvider
    {
        public IdentityKeyAlgorithm Algorithm => inner.Algorithm;
        public string WireAlgorithm => inner.WireAlgorithm;
        public string DeviceId => inner.DeviceId;
        public byte[] ExportSubjectPublicKeyInfo() => inner.ExportSubjectPublicKeyInfo();
        public byte[] SignData(ReadOnlySpan<byte> data) => Array.Empty<byte>();
        public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) => false;
        public void Dispose() { }
    }

    private sealed class StubHttpHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            responder(request, cancellationToken);
    }
}
