package dev.coval.core.transport

data class QuickPairAlgorithmSelection(
    val ok: Boolean,
    val selectedAlg: String?,
    val error: String? = null,
)

data class QuickPairPolicyValidation(
    val ok: Boolean,
    val error: String? = null,
)

/**
 * Symmetric PQC algorithm negotiation and anti-downgrade guard for same-account quick pairing
 * (`X25519MLKEM768` preferred over `X25519` whenever mutually supported; never silently downgrades
 * when both peers support hybrid PQC or when `requirePqc` is enabled) (#133, #173).
 */
object QuickPairAlgorithmPolicy {
    fun selectAlgorithm(
        localSupportsPqc: Boolean,
        peerSupportedAlgs: Iterable<String>,
        requirePqc: Boolean = false,
    ): QuickPairAlgorithmSelection {
        var peerSupportsHybrid = false
        var peerSupportsClassical = false
        for (raw in peerSupportedAlgs) {
            val alg = raw.trim()
            if (alg == QuickPairKeyDerivation.ALG_X25519_ML_KEM_768) {
                peerSupportsHybrid = true
            } else if (alg == QuickPairKeyDerivation.ALG_X25519) {
                peerSupportsClassical = true
            }
        }

        if (localSupportsPqc && peerSupportsHybrid) {
            return QuickPairAlgorithmSelection(true, QuickPairKeyDerivation.ALG_X25519_ML_KEM_768)
        }
        if (requirePqc) {
            return QuickPairAlgorithmSelection(false, null, "pqc_required_but_unsupported")
        }
        if (peerSupportsClassical) {
            return QuickPairAlgorithmSelection(true, QuickPairKeyDerivation.ALG_X25519)
        }
        return QuickPairAlgorithmSelection(false, null, "no_common_algorithm")
    }

    fun validateResponderAnswer(
        expectedAlg: String,
        responderAlg: String?,
        kemCiphertextB64: String?,
        peerAdvertisedPqc: Boolean,
        localSupportsPqc: Boolean,
    ): QuickPairPolicyValidation {
        val normExpected = expectedAlg.trim()
        if (normExpected.isEmpty()) {
            return QuickPairPolicyValidation(false, "invalid_expected_alg")
        }

        val expectedHybrid = normExpected == QuickPairKeyDerivation.ALG_X25519_ML_KEM_768
        val expectedClassical = normExpected == QuickPairKeyDerivation.ALG_X25519
        if (!expectedHybrid && !expectedClassical) {
            return QuickPairPolicyValidation(false, "unsupported_alg")
        }

        if (localSupportsPqc && peerAdvertisedPqc && !expectedHybrid) {
            return QuickPairPolicyValidation(false, "pqc_downgrade_rejected")
        }

        if (responderAlg.isNullOrBlank() || responderAlg.trim() != normExpected) {
            return QuickPairPolicyValidation(false, "alg_downgrade_or_mismatch")
        }

        if (expectedHybrid) {
            if (kemCiphertextB64.isNullOrBlank()) {
                return QuickPairPolicyValidation(false, "missing_kem_ciphertext")
            }
        } else if (kemCiphertextB64 != null) {
            return QuickPairPolicyValidation(false, "unexpected_kem_ciphertext")
        }

        return QuickPairPolicyValidation(true)
    }
}
