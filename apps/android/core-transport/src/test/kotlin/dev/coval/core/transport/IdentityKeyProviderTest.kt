package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class IdentityKeyProviderTest {

    @Test
    fun ecdsaP256ProviderSignVerifyAndDeviceIdRoundtrip() {
        val provider = EcdsaP256IdentityKeyProvider.createEphemeral()
        val spki = provider.exportSubjectPublicKeyInfo()
        val msg = "coval-pqc-agility-test".toByteArray(Charsets.UTF_8)

        assertEquals(IdentityKeyAlgorithm.ES256, provider.algorithm)
        assertEquals("ES256", provider.wireAlgorithm)
        assertEquals(64, provider.deviceId.length)
        assertEquals(IdentityKeyAlgorithm.computeDeviceId(spki), provider.deviceId)

        val sig = provider.signData(msg)
        assertEquals(64, sig.size)
        assertTrue(provider.verifyData(msg, sig))

        sig[0] = (sig[0].toInt() xor 0xFF).toByte()
        assertFalse(provider.verifyData(msg, sig))
        assertFalse(provider.verifyData(msg, ByteArray(10)))
    }

    @Test
    fun negotiatorPrefersPostQuantumAndFallsBackToEs256() {
        assertEquals(
            IdentityKeyAlgorithm.ML_DSA_87,
            IdentityKeyNegotiator.negotiate(
                listOf(IdentityKeyAlgorithm.ES256, IdentityKeyAlgorithm.ML_DSA_65, IdentityKeyAlgorithm.ML_DSA_87),
                listOf(IdentityKeyAlgorithm.ES256, IdentityKeyAlgorithm.ML_DSA_87),
            ),
        )
        assertEquals(
            IdentityKeyAlgorithm.ML_DSA_65,
            IdentityKeyNegotiator.negotiate(
                listOf(IdentityKeyAlgorithm.ES256, IdentityKeyAlgorithm.ML_DSA_65),
                listOf(IdentityKeyAlgorithm.ML_DSA_65, IdentityKeyAlgorithm.ML_DSA_87),
            ),
        )
        assertEquals(
            IdentityKeyAlgorithm.ES256,
            IdentityKeyNegotiator.negotiate(
                listOf(IdentityKeyAlgorithm.ES256, IdentityKeyAlgorithm.ML_DSA_65),
                listOf(IdentityKeyAlgorithm.ES256),
            ),
        )
        assertEquals(
            "ML-DSA-65",
            IdentityKeyNegotiator.negotiateWireNames(listOf("ES256", "ML-DSA-65", "UNKNOWN"), listOf("ML-DSA-65", "ES256")),
        )
        assertNull(IdentityKeyNegotiator.negotiateWireNames(listOf("ML-DSA-87"), listOf("ES256")))
    }

    @Test
    fun algorithmMetadataIsConsistent() {
        assertFalse(IdentityKeyAlgorithm.ES256.isPostQuantum)
        assertTrue(IdentityKeyAlgorithm.ML_DSA_65.isPostQuantum)
        assertTrue(IdentityKeyAlgorithm.ML_DSA_87.isPostQuantum)
        assertEquals(64, IdentityKeyAlgorithm.ES256.maxSignatureBytes)
        assertEquals(3309, IdentityKeyAlgorithm.ML_DSA_65.maxSignatureBytes)
        assertEquals(4627, IdentityKeyAlgorithm.ML_DSA_87.maxSignatureBytes)
        assertNull(IdentityKeyAlgorithm.fromWireName("RS256"))
    }
}
