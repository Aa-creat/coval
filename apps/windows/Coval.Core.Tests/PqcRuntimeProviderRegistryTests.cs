using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class PqcRuntimeProviderRegistryTests
{
    private sealed class StubMlKem768 : IQuickPairPqcKem
    {
        public QuickPairPqcKeyPair GenerateKeyPair()
        {
            byte[] pk = new byte[1184];
            byte[] sk = new byte[2400];
            pk[0] = 0x42;
            sk[0] = 0x24;
            return new QuickPairPqcKeyPair(pk, sk);
        }

        public QuickPairPqcEncapsulation Encapsulate(ReadOnlySpan<byte> peerPublicKey)
        {
            byte[] ct = new byte[1088];
            byte[] ss = new byte[32];
            ct[0] = 0x7A;
            for (int i = 0; i < ss.Length; i++) ss[i] = (byte)(i + 1);
            return new QuickPairPqcEncapsulation(ct, ss);
        }

        public byte[] Decapsulate(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> ciphertext)
        {
            byte[] ss = new byte[32];
            for (int i = 0; i < ss.Length; i++) ss[i] = (byte)(i + 1);
            return ss;
        }
    }

    [Fact]
    public void BuildLocalCapabilities_ReflectsProbedMlDsaAndMlKemSupport()
    {
        var fullPqc = new PqcRuntimeProviderRegistry(
            mlDsaProbe: () => true,
            mlKem768Probe: () => true,
            mlKemFactory: () => new StubMlKem768());
        CryptoCapabilities pqcCaps = fullPqc.BuildLocalCapabilities();
        Assert.Equal(
            new[] { CryptoCapabilitiesCodec.IdentityMlDsa87, CryptoCapabilitiesCodec.IdentityMlDsa65, CryptoCapabilitiesCodec.IdentityEs256 },
            pqcCaps.IdentityAlgs);
        Assert.Equal(
            new[]
            {
                CryptoCapabilitiesCodec.KemX25519MlKem768,
                CryptoCapabilitiesCodec.KemP256MlKem768,
                CryptoCapabilitiesCodec.KemX25519,
                CryptoCapabilitiesCodec.KemP256,
            },
            pqcCaps.KemSuites);

        var classicalOnly = new PqcRuntimeProviderRegistry(
            mlDsaProbe: () => false,
            mlKem768Probe: () => false);
        CryptoCapabilities legacyCaps = classicalOnly.BuildLocalCapabilities();
        Assert.Equal(new[] { CryptoCapabilitiesCodec.IdentityEs256 }, legacyCaps.IdentityAlgs);
        Assert.Equal(new[] { CryptoCapabilitiesCodec.KemX25519, CryptoCapabilitiesCodec.KemP256 }, legacyCaps.KemSuites);

        // Negotiating full PQC with classical-only gracefully falls back to ES256 + X25519.
        Assert.True(CryptoCapabilitiesCodec.TryNegotiate(pqcCaps, legacyCaps, out NegotiatedCryptoSuite? fallback, out _));
        Assert.NotNull(fallback);
        Assert.Equal(CryptoCapabilitiesCodec.IdentityEs256, fallback!.IdentityAlg);
        Assert.Equal(CryptoCapabilitiesCodec.KemX25519, fallback.KemSuite);
        Assert.False(fallback.IsHybridPqc);

        // Negotiating full PQC with full PQC selects ML-DSA-87 + X25519MLKEM768.
        Assert.True(CryptoCapabilitiesCodec.TryNegotiate(pqcCaps, pqcCaps, out NegotiatedCryptoSuite? hybrid, out _));
        Assert.NotNull(hybrid);
        Assert.Equal(CryptoCapabilitiesCodec.IdentityMlDsa87, hybrid!.IdentityAlg);
        Assert.Equal(CryptoCapabilitiesCodec.KemX25519MlKem768, hybrid.KemSuite);
        Assert.True(hybrid.IsHybridPqc);

        // Asymmetric probe: ML-DSA only (no ML-KEM-768).
        var dsaOnly = new PqcRuntimeProviderRegistry(
            mlDsaProbe: () => true,
            mlKem768Probe: () => false);
        PqcRuntimeSupport dsaOnlySupport = dsaOnly.ProbeSupport();
        Assert.True(dsaOnlySupport.MlDsaSupported);
        Assert.False(dsaOnlySupport.MlKem768Supported);
        Assert.True(dsaOnlySupport.AnyPqcSupported);
        CryptoCapabilities dsaOnlyCaps = dsaOnly.BuildLocalCapabilities();
        Assert.Equal(
            new[] { CryptoCapabilitiesCodec.IdentityMlDsa87, CryptoCapabilitiesCodec.IdentityMlDsa65, CryptoCapabilitiesCodec.IdentityEs256 },
            dsaOnlyCaps.IdentityAlgs);
        Assert.Equal(
            new[] { CryptoCapabilitiesCodec.KemX25519, CryptoCapabilitiesCodec.KemP256 },
            dsaOnlyCaps.KemSuites);

        // Asymmetric probe: ML-KEM-768 only (no ML-DSA).
        var kemOnly = new PqcRuntimeProviderRegistry(
            mlDsaProbe: () => false,
            mlKem768Probe: () => true,
            mlKemFactory: () => new StubMlKem768());
        PqcRuntimeSupport kemOnlySupport = kemOnly.ProbeSupport();
        Assert.False(kemOnlySupport.MlDsaSupported);
        Assert.True(kemOnlySupport.MlKem768Supported);
        Assert.True(kemOnlySupport.AnyPqcSupported);
        CryptoCapabilities kemOnlyCaps = kemOnly.BuildLocalCapabilities();
        Assert.Equal(new[] { CryptoCapabilitiesCodec.IdentityEs256 }, kemOnlyCaps.IdentityAlgs);
        Assert.Equal(
            new[]
            {
                CryptoCapabilitiesCodec.KemX25519MlKem768,
                CryptoCapabilitiesCodec.KemP256MlKem768,
                CryptoCapabilitiesCodec.KemX25519,
                CryptoCapabilitiesCodec.KemP256,
            },
            kemOnlyCaps.KemSuites);
    }

    [Fact]
    public void BuildQuickPairSupportedAlgorithms_MatchesMlKemProbe()
    {
        var withKem = new PqcRuntimeProviderRegistry(mlKem768Probe: () => true, mlKemFactory: () => new StubMlKem768());
        Assert.Equal(
            new[] { QuickPairKeyDerivation.AlgX25519MlKem768, QuickPairKeyDerivation.AlgX25519 },
            withKem.BuildQuickPairSupportedAlgorithms());

        var withoutKem = new PqcRuntimeProviderRegistry(mlKem768Probe: () => false);
        Assert.Equal(
            new[] { QuickPairKeyDerivation.AlgX25519 },
            withoutKem.BuildQuickPairSupportedAlgorithms());
    }

    [Fact]
    public void CreateIdentityProvider_FallsBackToEs256WhenAutoAndFailsClosedWhenExplicitPqcUnsupported()
    {
        var noPqc = new PqcRuntimeProviderRegistry(mlDsaProbe: () => false, mlKem768Probe: () => false);

        using IIdentityKeyProvider auto = noPqc.CreateIdentityProvider(requested: null, preferPqcWhenAuto: true);
        Assert.Equal(IdentityKeyAlgorithm.Es256, auto.Algorithm);

        using IIdentityKeyProvider explicitEs256 = noPqc.CreateIdentityProvider(IdentityKeyAlgorithm.Es256);
        Assert.Equal(IdentityKeyAlgorithm.Es256, explicitEs256.Algorithm);

        Assert.Throws<NotSupportedException>(() => noPqc.CreateIdentityProvider(IdentityKeyAlgorithm.MlDsa65));
        Assert.Throws<NotSupportedException>(() => noPqc.CreateIdentityProvider(IdentityKeyAlgorithm.MlDsa87));

        // Even when ML-DSA is supported, preferPqcWhenAuto: false must stay on ES256 without silent switch.
        var pqcAvailable = new PqcRuntimeProviderRegistry(mlDsaProbe: () => true, mlKem768Probe: () => false);
        using IIdentityKeyProvider autoKeepClassical = pqcAvailable.CreateIdentityProvider(requested: null, preferPqcWhenAuto: false);
        Assert.Equal(IdentityKeyAlgorithm.Es256, autoKeepClassical.Algorithm);
    }

    [Fact]
    public void CreateQuickPairKeyExchange_SupportsHybridWhenMlKemAvailableAndFailsClosedWhenUnavailable()
    {
        var noKem = new PqcRuntimeProviderRegistry(mlKem768Probe: () => false);
        Assert.Null(noKem.TryCreateQuickPairPqcKem());
        using X25519QuickPairKeyExchange classicalKex = noKem.CreateQuickPairKeyExchange();
        Assert.Throws<NotSupportedException>(() => classicalKex.CreateOffer(QuickPairKeyDerivation.AlgX25519MlKem768));

        var withKem = new PqcRuntimeProviderRegistry(mlKem768Probe: () => true, mlKemFactory: () => new StubMlKem768());
        Assert.NotNull(withKem.TryCreateQuickPairPqcKem());
        using X25519QuickPairKeyExchange initiator = withKem.CreateQuickPairKeyExchange();
        using X25519QuickPairKeyExchange responder = withKem.CreateQuickPairKeyExchange();

        string requestId = "0123456789abcdef0123456789abcdef";
        string aliceId = new('a', 64);
        string bobId = new('b', 64);
        QuickPairInitiatorOffer offer = initiator.CreateOffer(QuickPairKeyDerivation.AlgX25519MlKem768);
        QuickPairResponderAnswer answer = responder.Respond(
            requestId,
            QuickPairKeyDerivation.AlgX25519MlKem768,
            aliceId,
            bobId,
            offer.CallerEphemeralPubKeyB64);
        string initiatorSecret = initiator.CompleteInitiator(
            requestId,
            QuickPairKeyDerivation.AlgX25519MlKem768,
            aliceId,
            bobId,
            answer.ResponderEphemeralPubKeyB64,
            answer.KemCiphertextB64);

        Assert.Equal(answer.PairSecretHex, initiatorSecret);
        Assert.Equal(64, initiatorSecret.Length);
    }

    [Fact]
    public void CreateRotationVerifier_FailsClosedWhenMlDsaUnsupported_AndWorksWithEs256Coordinator()
    {
        var noPqc = new PqcRuntimeProviderRegistry(mlDsaProbe: () => false, mlKem768Probe: () => false);
        IdentitySignatureVerifier verifier = noPqc.CreateRotationVerifier();

        Assert.False(verifier(IdentityRotationCodec.AlgMlDsa65, new byte[16], new byte[8], new byte[8]));
        Assert.False(verifier(IdentityRotationCodec.AlgMlDsa87, new byte[16], new byte[8], new byte[8]));
        Assert.False(verifier("UNKNOWN-ALG", new byte[16], new byte[8], new byte[8]));

        using EcdsaP256IdentityKeyProvider oldKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using EcdsaP256IdentityKeyProvider newKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        var trustStore = new TrustStore();
        trustStore.Trust(oldKey.DeviceId, "Win11", 1, new string('9', 64));

        var coordinator = new IdentityRotationCoordinator(trustStore);
        IdentityRotationPayload payload = IdentityRotationCoordinator.CreateSignedRotation(
            oldKey,
            newKey,
            issuedAtMs: 1_700_000_000_000,
            nonceHex: "00112233445566778899aabbccddeeff");

        IdentityRotationApplyResult result = coordinator.ApplyRotation(
            payload,
            oldKey.ExportSubjectPublicKeyInfo(),
            nowMs: 1_700_000_000_500,
            monoMs: 1_000,
            customVerifier: verifier);

        Assert.True(result.Applied);
        Assert.True(trustStore.IsTrusted(newKey.DeviceId));
    }
}
