package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class QuickPairAlgorithmPolicyTest {
    @Test
    fun selectAlgorithm_prefersHybridPqcWhenMutuallySupported() {
        val sel = QuickPairAlgorithmPolicy.selectAlgorithm(
            localSupportsPqc = true,
            peerSupportedAlgs = listOf("X25519", "X25519MLKEM768"),
        )
        assertTrue(sel.ok)
        assertEquals(QuickPairKeyDerivation.ALG_X25519_ML_KEM_768, sel.selectedAlg)
        assertNull(sel.error)
    }

    @Test
    fun selectAlgorithm_fallsBackOnlyWhenNotRequiringPqc() {
        val fallback = QuickPairAlgorithmPolicy.selectAlgorithm(
            localSupportsPqc = true,
            peerSupportedAlgs = listOf("X25519"),
            requirePqc = false,
        )
        assertTrue(fallback.ok)
        assertEquals(QuickPairKeyDerivation.ALG_X25519, fallback.selectedAlg)

        val strict = QuickPairAlgorithmPolicy.selectAlgorithm(
            localSupportsPqc = true,
            peerSupportedAlgs = listOf("X25519"),
            requirePqc = true,
        )
        assertFalse(strict.ok)
        assertEquals("pqc_required_but_unsupported", strict.error)

        val localNoPqcStrict = QuickPairAlgorithmPolicy.selectAlgorithm(
            localSupportsPqc = false,
            peerSupportedAlgs = listOf("X25519", "X25519MLKEM768"),
            requirePqc = true,
        )
        assertFalse(localNoPqcStrict.ok)
        assertEquals("pqc_required_but_unsupported", localNoPqcStrict.error)

        val none = QuickPairAlgorithmPolicy.selectAlgorithm(
            localSupportsPqc = false,
            peerSupportedAlgs = listOf("X25519MLKEM768"),
        )
        assertFalse(none.ok)
        assertEquals("no_common_algorithm", none.error)
    }

    @Test
    fun validateResponderAnswer_blocksDowngradeAndEnforcesKemCiphertextInvariants() {
        val okHybrid = QuickPairAlgorithmPolicy.validateResponderAnswer(
            expectedAlg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
            responderAlg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
            kemCiphertextB64 = "QUJDRA",
            peerAdvertisedPqc = true,
            localSupportsPqc = true,
        )
        assertTrue(okHybrid.ok)

        val downgrade = QuickPairAlgorithmPolicy.validateResponderAnswer(
            expectedAlg = QuickPairKeyDerivation.ALG_X25519,
            responderAlg = QuickPairKeyDerivation.ALG_X25519,
            kemCiphertextB64 = null,
            peerAdvertisedPqc = true,
            localSupportsPqc = true,
        )
        assertFalse(downgrade.ok)
        assertEquals("pqc_downgrade_rejected", downgrade.error)

        val mismatch = QuickPairAlgorithmPolicy.validateResponderAnswer(
            expectedAlg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
            responderAlg = QuickPairKeyDerivation.ALG_X25519,
            kemCiphertextB64 = "QUJDRA",
            peerAdvertisedPqc = true,
            localSupportsPqc = true,
        )
        assertFalse(mismatch.ok)
        assertEquals("alg_downgrade_or_mismatch", mismatch.error)

        val missingCt = QuickPairAlgorithmPolicy.validateResponderAnswer(
            expectedAlg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
            responderAlg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
            kemCiphertextB64 = "   ",
            peerAdvertisedPqc = true,
            localSupportsPqc = true,
        )
        assertFalse(missingCt.ok)
        assertEquals("missing_kem_ciphertext", missingCt.error)

        val extraCt = QuickPairAlgorithmPolicy.validateResponderAnswer(
            expectedAlg = QuickPairKeyDerivation.ALG_X25519,
            responderAlg = QuickPairKeyDerivation.ALG_X25519,
            kemCiphertextB64 = "QUJDRA",
            peerAdvertisedPqc = false,
            localSupportsPqc = true,
        )
        assertFalse(extraCt.ok)
        assertEquals("unexpected_kem_ciphertext", extraCt.error)

        val emptyCtOnClassical = QuickPairAlgorithmPolicy.validateResponderAnswer(
            expectedAlg = QuickPairKeyDerivation.ALG_X25519,
            responderAlg = QuickPairKeyDerivation.ALG_X25519,
            kemCiphertextB64 = "",
            peerAdvertisedPqc = false,
            localSupportsPqc = true,
        )
        assertFalse(emptyCtOnClassical.ok)
        assertEquals("unexpected_kem_ciphertext", emptyCtOnClassical.error)

        val invalidExpected = QuickPairAlgorithmPolicy.validateResponderAnswer(
            expectedAlg = "   ",
            responderAlg = QuickPairKeyDerivation.ALG_X25519,
            kemCiphertextB64 = null,
            peerAdvertisedPqc = false,
            localSupportsPqc = false,
        )
        assertFalse(invalidExpected.ok)
        assertEquals("invalid_expected_alg", invalidExpected.error)

        val unsupportedAlg = QuickPairAlgorithmPolicy.validateResponderAnswer(
            expectedAlg = "RSA-OAEP",
            responderAlg = "RSA-OAEP",
            kemCiphertextB64 = null,
            peerAdvertisedPqc = false,
            localSupportsPqc = false,
        )
        assertFalse(unsupportedAlg.ok)
        assertEquals("unsupported_alg", unsupportedAlg.error)

        val nullResponder = QuickPairAlgorithmPolicy.validateResponderAnswer(
            expectedAlg = QuickPairKeyDerivation.ALG_X25519,
            responderAlg = null,
            kemCiphertextB64 = null,
            peerAdvertisedPqc = false,
            localSupportsPqc = false,
        )
        assertFalse(nullResponder.ok)
        assertEquals("alg_downgrade_or_mismatch", nullResponder.error)

        val blankResponder = QuickPairAlgorithmPolicy.validateResponderAnswer(
            expectedAlg = QuickPairKeyDerivation.ALG_X25519,
            responderAlg = "  ",
            kemCiphertextB64 = null,
            peerAdvertisedPqc = false,
            localSupportsPqc = false,
        )
        assertFalse(blankResponder.ok)
        assertEquals("alg_downgrade_or_mismatch", blankResponder.error)

        val caseMismatch = QuickPairAlgorithmPolicy.validateResponderAnswer(
            expectedAlg = QuickPairKeyDerivation.ALG_X25519,
            responderAlg = "x25519",
            kemCiphertextB64 = null,
            peerAdvertisedPqc = false,
            localSupportsPqc = false,
        )
        assertFalse(caseMismatch.ok)
        assertEquals("alg_downgrade_or_mismatch", caseMismatch.error)
    }
}
