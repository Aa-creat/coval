using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class QuickPairAlgorithmPolicyTests
{
    [Fact]
    public void SelectAlgorithm_PrefersHybridPqcWhenMutuallySupported()
    {
        QuickPairAlgorithmSelection sel = QuickPairAlgorithmPolicy.SelectAlgorithm(
            localSupportsPqc: true,
            peerSupportedAlgs: ["X25519", "X25519MLKEM768"]);

        Assert.True(sel.Ok);
        Assert.Equal(QuickPairKeyDerivation.AlgX25519MlKem768, sel.SelectedAlg);
        Assert.Null(sel.Error);
    }

    [Fact]
    public void SelectAlgorithm_FallsBackToClassicalOnlyWhenNotRequiringPqc()
    {
        QuickPairAlgorithmSelection fallback = QuickPairAlgorithmPolicy.SelectAlgorithm(
            localSupportsPqc: true,
            peerSupportedAlgs: ["X25519"],
            requirePqc: false);
        Assert.True(fallback.Ok);
        Assert.Equal(QuickPairKeyDerivation.AlgX25519, fallback.SelectedAlg);

        QuickPairAlgorithmSelection strict = QuickPairAlgorithmPolicy.SelectAlgorithm(
            localSupportsPqc: true,
            peerSupportedAlgs: ["X25519"],
            requirePqc: true);
        Assert.False(strict.Ok);
        Assert.Equal("pqc_required_but_unsupported", strict.Error);

        QuickPairAlgorithmSelection localNoPqcStrict = QuickPairAlgorithmPolicy.SelectAlgorithm(
            localSupportsPqc: false,
            peerSupportedAlgs: ["X25519", "X25519MLKEM768"],
            requirePqc: true);
        Assert.False(localNoPqcStrict.Ok);
        Assert.Equal("pqc_required_but_unsupported", localNoPqcStrict.Error);

        QuickPairAlgorithmSelection none = QuickPairAlgorithmPolicy.SelectAlgorithm(
            localSupportsPqc: false,
            peerSupportedAlgs: ["X25519MLKEM768"]);
        Assert.False(none.Ok);
        Assert.Equal("no_common_algorithm", none.Error);
    }

    [Fact]
    public void ValidateResponderAnswer_BlocksDowngradeAndEnforcesKemCiphertextInvariants()
    {
        QuickPairPolicyValidation okHybrid = QuickPairAlgorithmPolicy.ValidateResponderAnswer(
            expectedAlg: QuickPairKeyDerivation.AlgX25519MlKem768,
            responderAlg: QuickPairKeyDerivation.AlgX25519MlKem768,
            kemCiphertextB64: "QUJDRA",
            peerAdvertisedPqc: true,
            localSupportsPqc: true);
        Assert.True(okHybrid.Ok);

        QuickPairPolicyValidation downgrade = QuickPairAlgorithmPolicy.ValidateResponderAnswer(
            expectedAlg: QuickPairKeyDerivation.AlgX25519,
            responderAlg: QuickPairKeyDerivation.AlgX25519,
            kemCiphertextB64: null,
            peerAdvertisedPqc: true,
            localSupportsPqc: true);
        Assert.False(downgrade.Ok);
        Assert.Equal("pqc_downgrade_rejected", downgrade.Error);

        QuickPairPolicyValidation mismatch = QuickPairAlgorithmPolicy.ValidateResponderAnswer(
            expectedAlg: QuickPairKeyDerivation.AlgX25519MlKem768,
            responderAlg: QuickPairKeyDerivation.AlgX25519,
            kemCiphertextB64: "QUJDRA",
            peerAdvertisedPqc: true,
            localSupportsPqc: true);
        Assert.False(mismatch.Ok);
        Assert.Equal("alg_downgrade_or_mismatch", mismatch.Error);

        QuickPairPolicyValidation missingCt = QuickPairAlgorithmPolicy.ValidateResponderAnswer(
            expectedAlg: QuickPairKeyDerivation.AlgX25519MlKem768,
            responderAlg: QuickPairKeyDerivation.AlgX25519MlKem768,
            kemCiphertextB64: "   ",
            peerAdvertisedPqc: true,
            localSupportsPqc: true);
        Assert.False(missingCt.Ok);
        Assert.Equal("missing_kem_ciphertext", missingCt.Error);

        QuickPairPolicyValidation extraCt = QuickPairAlgorithmPolicy.ValidateResponderAnswer(
            expectedAlg: QuickPairKeyDerivation.AlgX25519,
            responderAlg: QuickPairKeyDerivation.AlgX25519,
            kemCiphertextB64: "QUJDRA",
            peerAdvertisedPqc: false,
            localSupportsPqc: true);
        Assert.False(extraCt.Ok);
        Assert.Equal("unexpected_kem_ciphertext", extraCt.Error);

        QuickPairPolicyValidation emptyCtOnClassical = QuickPairAlgorithmPolicy.ValidateResponderAnswer(
            expectedAlg: QuickPairKeyDerivation.AlgX25519,
            responderAlg: QuickPairKeyDerivation.AlgX25519,
            kemCiphertextB64: "",
            peerAdvertisedPqc: false,
            localSupportsPqc: true);
        Assert.False(emptyCtOnClassical.Ok);
        Assert.Equal("unexpected_kem_ciphertext", emptyCtOnClassical.Error);

        QuickPairPolicyValidation invalidExpected = QuickPairAlgorithmPolicy.ValidateResponderAnswer(
            expectedAlg: "   ",
            responderAlg: QuickPairKeyDerivation.AlgX25519,
            kemCiphertextB64: null,
            peerAdvertisedPqc: false,
            localSupportsPqc: false);
        Assert.False(invalidExpected.Ok);
        Assert.Equal("invalid_expected_alg", invalidExpected.Error);

        QuickPairPolicyValidation unsupportedAlg = QuickPairAlgorithmPolicy.ValidateResponderAnswer(
            expectedAlg: "RSA-OAEP",
            responderAlg: "RSA-OAEP",
            kemCiphertextB64: null,
            peerAdvertisedPqc: false,
            localSupportsPqc: false);
        Assert.False(unsupportedAlg.Ok);
        Assert.Equal("unsupported_alg", unsupportedAlg.Error);

        QuickPairPolicyValidation nullResponder = QuickPairAlgorithmPolicy.ValidateResponderAnswer(
            expectedAlg: QuickPairKeyDerivation.AlgX25519,
            responderAlg: null,
            kemCiphertextB64: null,
            peerAdvertisedPqc: false,
            localSupportsPqc: false);
        Assert.False(nullResponder.Ok);
        Assert.Equal("alg_downgrade_or_mismatch", nullResponder.Error);

        QuickPairPolicyValidation blankResponder = QuickPairAlgorithmPolicy.ValidateResponderAnswer(
            expectedAlg: QuickPairKeyDerivation.AlgX25519,
            responderAlg: "  ",
            kemCiphertextB64: null,
            peerAdvertisedPqc: false,
            localSupportsPqc: false);
        Assert.False(blankResponder.Ok);
        Assert.Equal("alg_downgrade_or_mismatch", blankResponder.Error);

        QuickPairPolicyValidation caseMismatch = QuickPairAlgorithmPolicy.ValidateResponderAnswer(
            expectedAlg: QuickPairKeyDerivation.AlgX25519,
            responderAlg: "x25519",
            kemCiphertextB64: null,
            peerAdvertisedPqc: false,
            localSupportsPqc: false);
        Assert.False(caseMismatch.Ok);
        Assert.Equal("alg_downgrade_or_mismatch", caseMismatch.Error);
    }
}
