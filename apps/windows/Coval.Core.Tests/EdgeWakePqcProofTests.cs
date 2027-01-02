using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeWakePqcProofTests
{
    private const string TargetDeviceId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string NonceHex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    private sealed class CaptureHandler : HttpMessageHandler
    {
        public string? LastBody { get; private set; }
        public Uri? LastUri { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastUri = request.RequestUri;
            LastBody = request.Content is not null
                ? await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
                : null;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"status\":\"dispatched\",\"fcmDispatched\":true}", Encoding.UTF8, "application/json"),
            };
        }
    }

    [Fact]
    public void BuildWakeTranscript_LegacyOmitsAlg_AsymmetricAppendsAlg()
    {
        string legacy = EdgeDoorbellClient.BuildWakeTranscript(TargetDeviceId.ToUpperInvariant(), 1797998400000L, NonceHex.ToUpperInvariant());
        Assert.Equal($"coval-wake-v5|{TargetDeviceId}|1797998400000|{NonceHex}", legacy);

        string explicitHmac = EdgeDoorbellClient.BuildWakeTranscript(TargetDeviceId, 1797998400000L, NonceHex, "HMAC-SHA256");
        Assert.Equal(legacy, explicitHmac);

        string pqc = EdgeDoorbellClient.BuildWakeTranscript(TargetDeviceId, 1797998400000L, NonceHex, "ML-DSA-65");
        Assert.Equal($"{legacy}|ML-DSA-65", pqc);
    }

    [Fact]
    public async Task SendWakeAsync_WithEs256Identity_IncludesAlgAndSpkiAndVerifiableSignature()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var provider = new EcdsaP256IdentityKeyProvider(ecdsa, ownsKey: false);
        var handler = new CaptureHandler();
        using var http = new HttpClient(handler);
        using var client = new EdgeDoorbellClient(http);

        byte[] pairKey = new byte[32];
        RandomNumberGenerator.Fill(pairKey);

        EdgeWakeResult res = await client.SendWakeAsync(
            new Uri("https://localhost"),
            TargetDeviceId,
            provider,
            "ticket-es256",
            pairKey,
            "wake-now",
            bearerToken: "tok");

        Assert.True(res.Accepted);
        Assert.NotNull(handler.LastBody);
        using JsonDocument doc = JsonDocument.Parse(handler.LastBody!);
        JsonElement root = doc.RootElement;
        Assert.Equal("ES256", root.GetProperty("alg").GetString());
        string spkiB64 = root.GetProperty("callerPubKeyB64").GetString()!;
        Assert.Equal(provider.DeviceId, EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(Convert.FromBase64String(spkiB64)));

        long ts = root.GetProperty("timestampMs").GetInt64();
        string nonce = root.GetProperty("nonceHex").GetString()!;
        byte[] sig = Convert.FromHexString(root.GetProperty("callerProofHex").GetString()!);
        Assert.Equal(64, sig.Length);
        byte[] transcript = Encoding.UTF8.GetBytes(EdgeDoorbellClient.BuildWakeTranscript(TargetDeviceId, ts, nonce, "ES256"));
        Assert.True(provider.VerifyData(transcript, sig));
    }

    [Fact]
    public async Task SendWakeAsync_WithLegacyHmac_OmitsAlgAndCallerPubKeyB64()
    {
        var handler = new CaptureHandler();
        using var http = new HttpClient(handler);
        using var client = new EdgeDoorbellClient(http);

        byte[] pairKey = new byte[32];
        RandomNumberGenerator.Fill(pairKey);

        EdgeWakeResult res = await client.SendWakeAsync(
            new Uri("https://localhost"),
            TargetDeviceId,
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "ticket-hmac",
            pairKey,
            "wake-hmac",
            bearerToken: "tok");

        Assert.True(res.Accepted);
        using JsonDocument doc = JsonDocument.Parse(handler.LastBody!);
        Assert.False(doc.RootElement.TryGetProperty("alg", out _));
        Assert.False(doc.RootElement.TryGetProperty("callerPubKeyB64", out _));
    }

    [Fact]
    public void ComputeAsymmetricCallerProofHex_WithRealNet10MlDsa65And87_ProducesValidSignatures()
    {
        if (!NetMlDsaIdentityKeyProvider.IsSupported)
        {
            return;
        }

        foreach (IdentityKeyAlgorithm alg in new[] { IdentityKeyAlgorithm.MlDsa65, IdentityKeyAlgorithm.MlDsa87 })
        {
            using var provider = NetMlDsaIdentityKeyProvider.CreateEphemeral(alg);
            (string wireAlg, string pubB64, string proofHex) = EdgeDoorbellClient.ComputeAsymmetricCallerProofHex(
                provider, TargetDeviceId, 1797998400000L, NonceHex);

            Assert.Equal(provider.WireAlgorithm, wireAlg);
            Assert.Equal(provider.DeviceId, EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(Convert.FromBase64String(pubB64)));
            byte[] sig = Convert.FromHexString(proofHex);
            int expectedSigLen = alg == IdentityKeyAlgorithm.MlDsa65 ? 3309 : 4627;
            Assert.Equal(expectedSigLen, sig.Length);

            byte[] transcript = Encoding.UTF8.GetBytes(
                EdgeDoorbellClient.BuildWakeTranscript(TargetDeviceId, 1797998400000L, NonceHex, wireAlg));
            Assert.True(provider.VerifyData(transcript, sig));
        }
    }
}
