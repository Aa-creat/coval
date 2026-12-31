using System.Text;
using System.Text.Json;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class PqcGoldenVectorsTests
{
    private static string FindVectorsPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            string candidate = Path.Combine(dir.FullName, "spec", "test-vectors", "pqc-golden-vectors.json");
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException("Could not locate spec/test-vectors/pqc-golden-vectors.json.");
    }

    [Fact]
    public void HybridKemCombinerVectorsMatchExactly()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(FindVectorsPath()));
        JsonElement vectors = doc.RootElement.GetProperty("hybridKemCombiner");
        Assert.Equal(4, vectors.GetArrayLength());

        foreach (JsonElement v in vectors.EnumerateArray())
        {
            string suite = v.GetProperty("suite").GetString()!;
            byte[] classical = Convert.FromHexString(v.GetProperty("classicalSharedSecretHex").GetString()!);
            string pqcHex = v.GetProperty("pqcSharedSecretHex").GetString()!;
            byte[] pqc = pqcHex.Length == 0 ? [] : Convert.FromHexString(pqcHex);
            byte[] transcript = Encoding.UTF8.GetBytes(v.GetProperty("transcriptContextUtf8").GetString()!);
            int outLen = v.GetProperty("outputLength").GetInt32();

            byte[] combined = HybridKemCombiner.Combine(suite, classical, pqc, transcript, outLen);
            Assert.Equal(v.GetProperty("expectedCombinedHex").GetString(), Convert.ToHexStringLower(combined));
        }
    }

    [Fact]
    public void HybridKemNegotiatorVectorsMatchExactly()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(FindVectorsPath()));
        JsonElement vectors = doc.RootElement.GetProperty("hybridKemNegotiator");
        Assert.Equal(4, vectors.GetArrayLength());

        foreach (JsonElement v in vectors.EnumerateArray())
        {
            string[] local = v.GetProperty("localSupported").EnumerateArray().Select(e => e.GetString()!).ToArray();
            string[] remote = v.GetProperty("remoteSupported").EnumerateArray().Select(e => e.GetString()!).ToArray();
            JsonElement expectedEl = v.GetProperty("expected");
            string? expected = expectedEl.ValueKind == JsonValueKind.Null ? null : expectedEl.GetString();

            Assert.Equal(expected, HybridKemNegotiator.Negotiate(local, remote));
        }
    }

    [Fact]
    public void IdentityRotationGoldenVectorMatchesExactly()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(FindVectorsPath()));
        JsonElement v = doc.RootElement.GetProperty("identityRotation");

        byte[] oldSpki = Convert.FromHexString(v.GetProperty("oldSpkiHex").GetString()!);
        byte[] newSpki = Convert.FromHexString(v.GetProperty("newSpkiHex").GetString()!);

        string oldId = IdentityRotationCodec.ComputeDeviceId(oldSpki);
        string newId = IdentityRotationCodec.ComputeDeviceId(newSpki);
        string newSpkiB64 = IdentityRotationCodec.EncodeBase64Url(newSpki);

        Assert.Equal(v.GetProperty("expectedOldDeviceId").GetString(), oldId);
        Assert.Equal(v.GetProperty("expectedNewDeviceId").GetString(), newId);
        Assert.Equal(v.GetProperty("expectedNewSpkiBase64Url").GetString(), newSpkiB64);

        string oldAlg = v.GetProperty("oldAlg").GetString()!;
        string newAlg = v.GetProperty("newAlg").GetString()!;
        long issuedAtMs = v.GetProperty("issuedAtMs").GetInt64();
        string nonceHex = v.GetProperty("nonceHex").GetString()!;

        byte[] canonical = IdentityRotationCodec.BuildCanonicalMessage(
            oldId, newId, oldAlg, newAlg, newSpkiB64, issuedAtMs, nonceHex);
        Assert.Equal(v.GetProperty("expectedCanonicalMessageHex").GetString(), Convert.ToHexStringLower(canonical));

        // Verify JSON round-trip and custom PQC verifier invocation for ML-DSA-65 -> ML-DSA-87.
        var pqcPayload = new IdentityRotationPayload(
            OldDeviceId: oldId,
            NewDeviceId: newId,
            OldAlg: IdentityRotationCodec.AlgMlDsa65,
            NewAlg: IdentityRotationCodec.AlgMlDsa87,
            NewSpkiBase64Url: newSpkiB64,
            IssuedAtMs: issuedAtMs,
            NonceHex: nonceHex,
            EndorsementSigBase64Url: IdentityRotationCodec.EncodeBase64Url("old-sig"u8),
            NewKeyPopSigBase64Url: IdentityRotationCodec.EncodeBase64Url("new-sig"u8));

        IdentityRotationPayload? roundTripped = IdentityRotationCodec.FromJson(IdentityRotationCodec.ToJson(pqcPayload));
        Assert.NotNull(roundTripped);

        byte[] expectedPqcMsg = IdentityRotationCodec.BuildCanonicalMessage(
            oldId, newId, IdentityRotationCodec.AlgMlDsa65, IdentityRotationCodec.AlgMlDsa87, newSpkiB64, issuedAtMs, nonceHex);
        int verifyCalls = 0;
        bool sawOld = false;
        bool sawNew = false;
        IdentityRotationVerificationResult res = IdentityRotationCodec.Verify(
            roundTripped!,
            oldSpki,
            nowMs: issuedAtMs + 5_000,
            customVerifier: (alg, spki, msg, sig) =>
            {
                verifyCalls++;
                Assert.Equal(expectedPqcMsg, msg);
                if (alg == IdentityRotationCodec.AlgMlDsa65 && spki.SequenceEqual(oldSpki) && sig.SequenceEqual("old-sig"u8.ToArray()))
                {
                    sawOld = true;
                    return true;
                }
                if (alg == IdentityRotationCodec.AlgMlDsa87 && spki.SequenceEqual(newSpki) && sig.SequenceEqual("new-sig"u8.ToArray()))
                {
                    sawNew = true;
                    return true;
                }
                return false;
            });

        Assert.True(res.IsValid);
        Assert.Equal(2, verifyCalls);
        Assert.True(sawOld);
        Assert.True(sawNew);
        Assert.Equal(newId, res.NewDeviceId);
        Assert.Equal(IdentityRotationCodec.AlgMlDsa87, res.NewAlg);
    }
}
