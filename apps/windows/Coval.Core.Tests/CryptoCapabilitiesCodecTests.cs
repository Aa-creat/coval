using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class CryptoCapabilitiesCodecTests
{
    [Fact]
    public void SerializeAndParse_RoundTripsHybridPqcCapabilities()
    {
        var json = CryptoCapabilitiesCodec.Serialize(CryptoCapabilities.HybridPqcDefault);

        var ok = CryptoCapabilitiesCodec.TryParse(json, out var parsed, out var error);

        Assert.True(ok, error);
        Assert.NotNull(parsed);
        Assert.Equal(1, parsed!.ProtocolVersion);
        Assert.Equal(new[] { "ML-DSA-65", "ES256" }, parsed.IdentityAlgs);
        Assert.Equal(new[] { "X25519MLKEM768", "X25519", "P256" }, parsed.KemSuites);
    }

    [Fact]
    public void TryParse_EmptyJsonObject_FallsBackToLegacyDefault()
    {
        var ok = CryptoCapabilitiesCodec.TryParse("{}", out var parsed, out var error);

        Assert.True(ok, error);
        Assert.NotNull(parsed);
        Assert.Equal(1, parsed!.ProtocolVersion);
        Assert.Equal(new[] { "ES256" }, parsed.IdentityAlgs);
        Assert.Equal(new[] { "X25519", "P256" }, parsed.KemSuites);
    }

    [Fact]
    public void TryParse_FiltersUnknownFutureAlgorithmsAndDeduplicates()
    {
        const string json = """
        {
          "protocolVersion": 2,
          "identityAlgs": ["SLH-DSA-256", "ML-DSA-87", "ML-DSA-87", "ES256"],
          "kemSuites": ["FUTURE-KEM-1024", "P256MLKEM768", "X25519"]
        }
        """;

        var ok = CryptoCapabilitiesCodec.TryParse(json, out var parsed, out var error);

        Assert.True(ok, error);
        Assert.NotNull(parsed);
        Assert.Equal(2, parsed!.ProtocolVersion);
        Assert.Equal(new[] { "ML-DSA-87", "ES256" }, parsed.IdentityAlgs);
        Assert.Equal(new[] { "P256MLKEM768", "X25519" }, parsed.KemSuites);
    }

    [Fact]
    public void TryNegotiate_PrefersHybridPqcWhenBothSupportIt_AndDowngradesForLegacyPeer()
    {
        var hybridOk = CryptoCapabilitiesCodec.TryNegotiate(
            CryptoCapabilities.HybridPqcDefault,
            new CryptoCapabilities(2, new[] { "ES256", "ML-DSA-65" }, new[] { "P256", "X25519MLKEM768" }),
            out var hybridSuite,
            out var hybridErr);

        Assert.True(hybridOk, hybridErr);
        Assert.NotNull(hybridSuite);
        Assert.Equal(1, hybridSuite!.ProtocolVersion);
        Assert.Equal("ML-DSA-65", hybridSuite.IdentityAlg);
        Assert.Equal("X25519MLKEM768", hybridSuite.KemSuite);
        Assert.True(hybridSuite.IsHybridPqc);

        var legacyOk = CryptoCapabilitiesCodec.TryNegotiate(
            CryptoCapabilities.HybridPqcDefault,
            CryptoCapabilities.LegacyDefault,
            out var legacySuite,
            out var legacyErr);

        Assert.True(legacyOk, legacyErr);
        Assert.NotNull(legacySuite);
        Assert.Equal("ES256", legacySuite!.IdentityAlg);
        Assert.Equal("X25519", legacySuite.KemSuite);
        Assert.False(legacySuite.IsHybridPqc);
    }

    [Fact]
    public void TryNegotiate_ReturnsFalseWhenNoMutualAlgorithmExists()
    {
        var local = new CryptoCapabilities(1, new[] { "ML-DSA-87" }, new[] { "X25519MLKEM768" });
        var remote = CryptoCapabilities.LegacyDefault;

        var ok = CryptoCapabilitiesCodec.TryNegotiate(local, remote, out var suite, out var error);

        Assert.False(ok);
        Assert.Null(suite);
        Assert.Equal("no_common_identity_alg", error);
    }

    [Fact]
    public void TryParse_RejectsOversizedPayloadTrailingTokensAndExcessiveArrayLength()
    {
        var blankOversized = new string(' ', CryptoCapabilitiesCodec.MaxPayloadBytes + 1);
        Assert.False(CryptoCapabilitiesCodec.TryParse(blankOversized, out _, out var blankErr));
        Assert.Equal("empty_payload", blankErr);

        var oversized = "{\"pad\":\"" + new string('a', CryptoCapabilitiesCodec.MaxPayloadBytes) + "\"}";
        Assert.False(CryptoCapabilitiesCodec.TryParse(oversized, out _, out var sizeErr));
        Assert.Equal("payload_too_large", sizeErr);

        foreach (var trailing in new[] { "{}{}", "{} 123", "{} trailing" })
        {
            Assert.False(CryptoCapabilitiesCodec.TryParse(trailing, out _, out var trailErr));
            Assert.Equal("invalid_json", trailErr);
        }

        var items = string.Join(",", Enumerable.Repeat("\"ES256\"", CryptoCapabilitiesCodec.MaxAlgorithmsPerList + 1));
        var tooManyJson = $"{{\"identityAlgs\":[{items}],\"kemSuites\":[\"X25519\"]}}";
        Assert.False(CryptoCapabilitiesCodec.TryParse(tooManyJson, out _, out var boundsErr));
        Assert.Equal("algorithm_list_out_of_bounds", boundsErr);
    }
}
