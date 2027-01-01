using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeDeviceRotationClientTests
{
    private const string BaseUrl = "https://coval-edge.example.com";

    private sealed class StubHttpHandler(Func<HttpRequestMessage, byte[], HttpResponseMessage> responder)
        : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            byte[] body = request.Content is null
                ? []
                : await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            return responder(request, body);
        }
    }

    private sealed class FakePqcIdentityKeyProvider(IdentityKeyAlgorithm alg, byte[] spkiDer) : IIdentityKeyProvider
    {
        public IdentityKeyAlgorithm Algorithm { get; } = alg;
        public string WireAlgorithm => IdentityKeyAlgorithms.ToWireName(Algorithm);
        public string DeviceId { get; } = IdentityKeyAlgorithms.ComputeDeviceId(spkiDer);
        public byte[] ExportSubjectPublicKeyInfo() => (byte[])spkiDer.Clone();

        public byte[] SignData(ReadOnlySpan<byte> data)
        {
            byte[] sig = new byte[IdentityKeyAlgorithms.MaxSignatureBytes(Algorithm)];
            byte[] digest = SHA256.HashData(data);
            digest.CopyTo(sig, 0);
            spkiDer.AsSpan(0, Math.Min(32, spkiDer.Length)).CopyTo(sig.AsSpan(32));
            return sig;
        }

        public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        {
            byte[] expected = SignData(data);
            return CryptographicOperations.FixedTimeEquals(expected, signature);
        }

        public void Dispose() { }
    }

    [Fact]
    public void GoldenVectors_MatchCanonicalTranscriptAndSha256()
    {
        string vectorPath = LocateRepoFile("spec/test-vectors/edge-device-rotation-vectors.json");
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(vectorPath));
        JsonElement vectors = doc.RootElement.GetProperty("vectors");
        Assert.Equal(3, vectors.GetArrayLength());

        foreach (JsonElement vec in vectors.EnumerateArray())
        {
            string oldId = vec.GetProperty("oldDeviceId").GetString()!;
            string newId = vec.GetProperty("newDeviceId").GetString()!;
            string newAlg = vec.GetProperty("newAlg").GetString()!;
            long ts = vec.GetProperty("timestampMs").GetInt64();
            string nonce = vec.GetProperty("nonceHex").GetString()!;
            string expectedTranscript = vec.GetProperty("expectedTranscript").GetString()!;
            string expectedHash = vec.GetProperty("expectedTranscriptSha256Hex").GetString()!;

            string actual = EdgeDeviceRotationCodec.BuildTranscript(oldId, newId, newAlg, ts, nonce);
            Assert.Equal(expectedTranscript, actual);
            string actualHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(actual))).ToLowerInvariant();
            Assert.Equal(expectedHash, actualHash);
        }
    }

    [Fact]
    public async Task RotateDeviceKeyAsync_Es256ToEs256_SendsVerifiedOuterPopAndDualProof()
    {
        using ECDsa oldEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var oldKey = new EcdsaP256IdentityKeyProvider(oldEcdsa, ownsKey: false);
        using var newKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        byte[] oldSpki = oldKey.ExportSubjectPublicKeyInfo();
        long nowMs = 1_767_225_600_000L;

        EdgeRotateDeviceRequest req = EdgeDeviceRotationCodec.CreateSignedRequest(
            oldKey,
            newKey,
            nowMs,
            nonceHex: "0123456789abcdef0123456789abcdef",
            label: "Windows Workstation",
            reason: "routine_rotation");

        Assert.True(EdgeDeviceRotationCodec.VerifyDualProof(req, oldSpki, "ES256"));

        EdgeRequestPopSigner outerSigner = (method, path, body) =>
            EdgeDeviceAuthSigner.SignEs256(oldEcdsa, method, path, body, nowMs);

        string? capturedPath = null;
        bool outerVerified = false;
        bool innerVerified = false;

        using var handler = new StubHttpHandler((httpReq, body) =>
        {
            capturedPath = httpReq.RequestUri?.AbsolutePath;
            Assert.False(httpReq.Headers.Contains(EdgeAccountDirectoryClient.AccessJwtHeaderName));
            var hdrs = new EdgeDeviceRequestHeaders(
                httpReq.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderDeviceId).Single(),
                httpReq.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderKeyAlg).Single(),
                long.Parse(httpReq.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderTimestamp).Single(), CultureInfo.InvariantCulture),
                httpReq.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderNonce).Single(),
                httpReq.Headers.GetValues(EdgeDeviceRequestHeaders.HeaderSignature).Single());
            outerVerified = EdgeDeviceAuthSigner.Verify(
                hdrs,
                "POST",
                EdgeAccountDirectoryClient.RotatePath,
                body,
                oldSpki,
                nowMs: hdrs.TimestampMs).IsValid;

            using JsonDocument wireDoc = JsonDocument.Parse(body);
            JsonElement root = wireDoc.RootElement;
            var wireReq = new EdgeRotateDeviceRequest(
                root.GetProperty("oldDeviceId").GetString()!,
                root.GetProperty("newDeviceId").GetString()!,
                root.GetProperty("newAlg").GetString()!,
                root.GetProperty("newDevicePubKeyB64").GetString()!,
                root.GetProperty("timestampMs").GetInt64(),
                root.GetProperty("nonceHex").GetString()!,
                root.GetProperty("oldPopSignatureB64Url").GetString()!,
                root.GetProperty("newPopSignatureB64Url").GetString()!,
                root.TryGetProperty("label", out JsonElement lbl) ? lbl.GetString() : null,
                root.TryGetProperty("reason", out JsonElement rsn) ? rsn.GetString() : null);
            innerVerified = EdgeDeviceRotationCodec.VerifyDualProof(wireReq, oldSpki, "ES256");

            string respJson = $$"""
            {
              "ok": true,
              "oldDeviceId": "{{oldKey.DeviceId}}",
              "newDeviceId": "{{newKey.DeviceId}}",
              "alg": "ES256",
              "rotatedAtMs": {{nowMs}},
              "record": {
                "deviceId": "{{newKey.DeviceId}}",
                "alg": "ES256",
                "spkiBase64": "{{req.NewDevicePubKeyB64}}",
                "subject": "user@example.com",
                "enrolledAtMs": {{nowMs}},
                "label": "Windows Workstation"
              }
            }
            """;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(respJson, Encoding.UTF8, "application/json"),
            };
        });

        using var http = new HttpClient(handler);
        using var client = new EdgeAccountDirectoryClient(http, ownsHttp: false, defaultPopSigner: outerSigner);
        EdgeRotateDeviceOutcome outcome = await client.RotateDeviceKeyAsync(BaseUrl, req, ct: TestContext.Current.CancellationToken);

        Assert.Equal(EdgeAccountDirectoryClient.RotatePath, capturedPath);
        Assert.True(outerVerified);
        Assert.True(innerVerified);
        Assert.True(outcome.Ok);
        Assert.Equal(200, outcome.StatusCode);
        Assert.Equal(oldKey.DeviceId, outcome.OldDeviceId);
        Assert.Equal(newKey.DeviceId, outcome.NewDeviceId);
        Assert.Equal("ES256", outcome.Alg);
        Assert.Equal("Windows Workstation", outcome.Record?.Label);
    }

    [Theory]
    [InlineData(IdentityKeyAlgorithm.MlDsa65, 1952)]
    [InlineData(IdentityKeyAlgorithm.MlDsa87, 2592)]
    public void CreateSignedRequest_Es256ToMlDsa_PassesDualProofAndDetectsTampering(
        IdentityKeyAlgorithm targetAlg,
        int spkiLen)
    {
        using var oldKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        byte[] fakeSpki = new byte[spkiLen];
        RandomNumberGenerator.Fill(fakeSpki);
        using var newPqcKey = new FakePqcIdentityKeyProvider(targetAlg, fakeSpki);

        EdgeRotateDeviceRequest req = EdgeDeviceRotationCodec.CreateSignedRequest(
            oldKey,
            newPqcKey,
            1_767_225_600_000L,
            label: "PQC Upgrade",
            reason: "pqc_migration");

        bool VerifyPqc(string alg, byte[] spki, byte[] data, byte[] sig) =>
            alg == newPqcKey.WireAlgorithm
            && spki.SequenceEqual(fakeSpki)
            && newPqcKey.VerifyData(data, sig);

        Assert.True(EdgeDeviceRotationCodec.VerifyDualProof(req, oldKey.ExportSubjectPublicKeyInfo(), "ES256", VerifyPqc));
        Assert.False(EdgeDeviceRotationCodec.VerifyDualProof(req, oldKey.ExportSubjectPublicKeyInfo(), "ES256", pqcVerifier: null));
        Assert.False(EdgeDeviceRotationCodec.VerifyDualProof(req, oldKey.ExportSubjectPublicKeyInfo(), "ES256", (_, _, _, _) => throw new InvalidOperationException("boom")));

        EdgeRotateDeviceRequest tamperedOld = req with { OldPopSignatureB64Url = Convert.ToBase64String(new byte[64]).TrimEnd('=').Replace('+', '-').Replace('/', '_') };
        Assert.False(EdgeDeviceRotationCodec.VerifyDualProof(tamperedOld, oldKey.ExportSubjectPublicKeyInfo(), "ES256", VerifyPqc));

        EdgeRotateDeviceRequest tamperedNew = req with { NewPopSignatureB64Url = Convert.ToBase64String(new byte[128]).TrimEnd('=').Replace('+', '-').Replace('/', '_') };
        Assert.False(EdgeDeviceRotationCodec.VerifyDualProof(tamperedNew, oldKey.ExportSubjectPublicKeyInfo(), "ES256", VerifyPqc));
    }

    [Fact]
    public async Task RotateDeviceKeyAsync_RejectsMissingPopAndSurfacesErrorStatuses()
    {
        using ECDsa oldEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var oldKey = new EcdsaP256IdentityKeyProvider(oldEcdsa, ownsKey: false);
        using var newKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        EdgeRotateDeviceRequest req = EdgeDeviceRotationCodec.CreateSignedRequest(oldKey, newKey, 1_767_225_600_000L);

        using var noAuthClient = new EdgeAccountDirectoryClient(new HttpClient(new StubHttpHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK))), ownsHttp: true);
        await Assert.ThrowsAsync<ArgumentException>(() => noAuthClient.RotateDeviceKeyAsync(BaseUrl, req, ct: TestContext.Current.CancellationToken));

        Assert.Throws<ArgumentException>(() => EdgeDeviceRotationCodec.CreateSignedRequest(oldKey, oldKey, 1_767_225_600_000L));
        Assert.Throws<ArgumentException>(() => EdgeDeviceRotationCodec.CreateSignedRequest(oldKey, newKey, 1_767_225_600_000L, label: "bad\nlabel"));
        Assert.Throws<ArgumentException>(() => EdgeDeviceRotationCodec.ValidateRequest(req with { NewDeviceId = new string('f', 64) }));

        using var handler = new StubHttpHandler((_, _) =>
        {
            var resp = new HttpResponseMessage((HttpStatusCode)429)
            {
                Content = new StringContent("""{"ok":false,"error":"rate_limited","retryAfterSec":42}""", Encoding.UTF8, "application/json"),
            };
            resp.Headers.TryAddWithoutValidation("Retry-After", "42");
            return resp;
        });
        EdgeRequestPopSigner signer = (m, p, b) => EdgeDeviceAuthSigner.SignEs256(oldEcdsa, m, p, b, 1_767_225_600_000L);
        using var client = new EdgeAccountDirectoryClient(new HttpClient(handler), ownsHttp: true, defaultPopSigner: signer);
        EdgeRotateDeviceOutcome outcome = await client.RotateDeviceKeyAsync(BaseUrl, req, ct: TestContext.Current.CancellationToken);
        Assert.False(outcome.Ok);
        Assert.Equal(429, outcome.StatusCode);
        Assert.Equal("rate_limited", outcome.Error);
        Assert.Equal(42, outcome.RetryAfterSec);

        // Outer PoP deviceId mismatch fails fast before sending HTTP request.
        using ECDsa wrongEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        int transportHits = 0;
        using var wrongPopHandler = new StubHttpHandler((_, _) => { transportHits++; return new HttpResponseMessage(HttpStatusCode.OK); });
        EdgeRequestPopSigner wrongSigner = (m, p, b) => EdgeDeviceAuthSigner.SignEs256(wrongEcdsa, m, p, b, 1_767_225_600_000L);
        using var wrongPopClient = new EdgeAccountDirectoryClient(new HttpClient(wrongPopHandler), ownsHttp: true, defaultPopSigner: wrongSigner);
        await Assert.ThrowsAsync<ArgumentException>(() => wrongPopClient.RotateDeviceKeyAsync(BaseUrl, req, ct: TestContext.Current.CancellationToken));
        Assert.Equal(0, transportHits);

        // Server 200 OK with mismatched newDeviceId fails closed.
        using var badEchoHandler = new StubHttpHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent($$"""{"ok":true,"oldDeviceId":"{{oldKey.DeviceId}}","newDeviceId":"{{new string('a', 64)}}","alg":"ES256"}""", Encoding.UTF8, "application/json"),
        });
        using var badEchoClient = new EdgeAccountDirectoryClient(new HttpClient(badEchoHandler), ownsHttp: true, defaultPopSigner: signer);
        EdgeRotateDeviceOutcome badEcho = await badEchoClient.RotateDeviceKeyAsync(BaseUrl, req, ct: TestContext.Current.CancellationToken);
        Assert.False(badEcho.Ok);
        Assert.Equal("response_new_device_id_mismatch", badEcho.Error);
    }

    private static string LocateRepoFile(string relativePath)
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        while (dir is not null)
        {
            string candidate = Path.Combine(dir.FullName, relativePath.Replace('/', Path.DirectorySeparatorChar));
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException($"Could not locate repo file: {relativePath}");
    }
}
