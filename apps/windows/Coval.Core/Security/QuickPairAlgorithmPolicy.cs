namespace Coval.Core.Security;

public sealed record QuickPairAlgorithmSelection(
    bool Ok,
    string? SelectedAlg,
    string? Error = null);

public sealed record QuickPairPolicyValidation(
    bool Ok,
    string? Error = null);

/// <summary>
/// Symmetric PQC algorithm negotiation and anti-downgrade guard for same-account quick pairing
/// (<c>X25519MLKEM768</c> preferred over <c>X25519</c> whenever mutually supported; never silently
/// downgrades when both peers support hybrid PQC or when <c>requirePqc</c> is enabled) (#133, #173).
/// </summary>
public static class QuickPairAlgorithmPolicy
{
    public static QuickPairAlgorithmSelection SelectAlgorithm(
        bool localSupportsPqc,
        IEnumerable<string> peerSupportedAlgs,
        bool requirePqc = false)
    {
        ArgumentNullException.ThrowIfNull(peerSupportedAlgs);

        bool peerSupportsHybrid = false;
        bool peerSupportsClassical = false;
        foreach (string raw in peerSupportedAlgs)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string alg = raw.Trim();
            if (string.Equals(alg, QuickPairKeyDerivation.AlgX25519MlKem768, StringComparison.Ordinal))
            {
                peerSupportsHybrid = true;
            }
            else if (string.Equals(alg, QuickPairKeyDerivation.AlgX25519, StringComparison.Ordinal))
            {
                peerSupportsClassical = true;
            }
        }

        if (localSupportsPqc && peerSupportsHybrid)
        {
            return new QuickPairAlgorithmSelection(true, QuickPairKeyDerivation.AlgX25519MlKem768);
        }
        if (requirePqc)
        {
            return new QuickPairAlgorithmSelection(false, null, "pqc_required_but_unsupported");
        }
        if (peerSupportsClassical)
        {
            return new QuickPairAlgorithmSelection(true, QuickPairKeyDerivation.AlgX25519);
        }
        return new QuickPairAlgorithmSelection(false, null, "no_common_algorithm");
    }

    public static QuickPairPolicyValidation ValidateResponderAnswer(
        string expectedAlg,
        string? responderAlg,
        string? kemCiphertextB64,
        bool peerAdvertisedPqc,
        bool localSupportsPqc)
    {
        if (string.IsNullOrWhiteSpace(expectedAlg))
            return new QuickPairPolicyValidation(false, "invalid_expected_alg");

        string normExpected = expectedAlg.Trim();
        bool expectedHybrid = string.Equals(normExpected, QuickPairKeyDerivation.AlgX25519MlKem768, StringComparison.Ordinal);
        bool expectedClassical = string.Equals(normExpected, QuickPairKeyDerivation.AlgX25519, StringComparison.Ordinal);
        if (!expectedHybrid && !expectedClassical)
            return new QuickPairPolicyValidation(false, "unsupported_alg");

        if (localSupportsPqc && peerAdvertisedPqc && !expectedHybrid)
            return new QuickPairPolicyValidation(false, "pqc_downgrade_rejected");

        if (string.IsNullOrWhiteSpace(responderAlg) ||
            !string.Equals(responderAlg.Trim(), normExpected, StringComparison.Ordinal))
        {
            return new QuickPairPolicyValidation(false, "alg_downgrade_or_mismatch");
        }

        if (expectedHybrid)
        {
            if (string.IsNullOrWhiteSpace(kemCiphertextB64))
                return new QuickPairPolicyValidation(false, "missing_kem_ciphertext");
        }
        else if (kemCiphertextB64 is not null)
        {
            return new QuickPairPolicyValidation(false, "unexpected_kem_ciphertext");
        }

        return new QuickPairPolicyValidation(true);
    }
}
