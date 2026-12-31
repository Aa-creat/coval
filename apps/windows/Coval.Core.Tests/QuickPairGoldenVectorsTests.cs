using System.Text.Json;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class QuickPairGoldenVectorsTests
{
    private static string FindVectorsPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            string candidate = Path.Combine(dir.FullName, "spec", "test-vectors", "quick-pair-golden-vectors.json");
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException("Could not locate spec/test-vectors/quick-pair-golden-vectors.json.");
    }

    [Fact]
    public void ClassicalX25519VectorMatchesExactly()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(FindVectorsPath()));
        JsonElement v = doc.RootElement.GetProperty("classicalX25519");

        var input = new QuickPairTranscriptInput(
            RequestId: v.GetProperty("requestId").GetString()!,
            CallerDeviceId: v.GetProperty("callerDeviceId").GetString()!,
            TargetDeviceId: v.GetProperty("targetDeviceId").GetString()!,
            Alg: v.GetProperty("alg").GetString()!,
            CallerEphemeralPubKeyB64: v.GetProperty("callerEphemeralPubKeyB64").GetString()!,
            ResponderEphemeralPubKeyB64: v.GetProperty("responderEphemeralPubKeyB64").GetString()!,
            KemCiphertextB64: null);

        byte[] transcript = QuickPairKeyDerivation.BuildTranscriptBytes(input);
        Assert.Equal(v.GetProperty("expectedTranscriptHex").GetString(), Convert.ToHexStringLower(transcript));

        byte[] classicalSecret = Convert.FromHexString(v.GetProperty("classicalSharedSecretHex").GetString()!);
        string derivedHex = QuickPairKeyDerivation.DerivePairSecretHex(input, classicalSecret);
        Assert.Equal(v.GetProperty("expectedPairSecretHex").GetString(), derivedHex);
    }

    [Fact]
    public void HybridX25519MlKem768VectorMatchesExactly()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(FindVectorsPath()));
        JsonElement v = doc.RootElement.GetProperty("hybridX25519MlKem768");

        var input = new QuickPairTranscriptInput(
            RequestId: v.GetProperty("requestId").GetString()!,
            CallerDeviceId: v.GetProperty("callerDeviceId").GetString()!,
            TargetDeviceId: v.GetProperty("targetDeviceId").GetString()!,
            Alg: v.GetProperty("alg").GetString()!,
            CallerEphemeralPubKeyB64: v.GetProperty("callerEphemeralPubKeyB64").GetString()!,
            ResponderEphemeralPubKeyB64: v.GetProperty("responderEphemeralPubKeyB64").GetString()!,
            KemCiphertextB64: v.GetProperty("kemCiphertextB64").GetString()!);

        byte[] transcript = QuickPairKeyDerivation.BuildTranscriptBytes(input);
        Assert.Equal(v.GetProperty("expectedTranscriptHex").GetString(), Convert.ToHexStringLower(transcript));

        byte[] classicalSecret = Convert.FromHexString(v.GetProperty("classicalSharedSecretHex").GetString()!);
        byte[] pqcSecret = Convert.FromHexString(v.GetProperty("pqcSharedSecretHex").GetString()!);
        string derivedHex = QuickPairKeyDerivation.DerivePairSecretHex(input, classicalSecret, pqcSecret);
        Assert.Equal(v.GetProperty("expectedPairSecretHex").GetString(), derivedHex);
    }

    [Fact]
    public void AlgorithmPolicyGoldenCasesMatchExactly()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(FindVectorsPath()));
        JsonElement[] cases = doc.RootElement.GetProperty("algorithmPolicyCases").EnumerateArray().ToArray();
        Assert.NotEmpty(cases);
        foreach (JsonElement c in cases)
        {
            bool localSupportsPqc = c.GetProperty("localSupportsPqc").GetBoolean();
            bool requirePqc = c.GetProperty("requirePqc").GetBoolean();
            string[] peerAlgs = c.GetProperty("peerSupportedAlgs")
                .EnumerateArray()
                .Select(e => e.GetString()!)
                .ToArray();

            QuickPairAlgorithmSelection sel = QuickPairAlgorithmPolicy.SelectAlgorithm(
                localSupportsPqc, peerAlgs, requirePqc);

            Assert.Equal(c.GetProperty("expectedOk").GetBoolean(), sel.Ok);
            string? expectedAlg = c.GetProperty("expectedAlg").ValueKind == JsonValueKind.Null
                ? null
                : c.GetProperty("expectedAlg").GetString();
            string? expectedError = c.GetProperty("expectedError").ValueKind == JsonValueKind.Null
                ? null
                : c.GetProperty("expectedError").GetString();
            Assert.Equal(expectedAlg, sel.SelectedAlg);
            Assert.Equal(expectedError, sel.Error);
        }
    }
}
