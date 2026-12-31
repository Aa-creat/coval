package dev.coval.core.transport

import org.junit.Assert.assertArrayEquals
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
        val originalSpki = spki.copyOf()
        spki[0] = (spki[0].toInt() xor 0xFF).toByte()
        assertArrayEquals(originalSpki, provider.exportSubjectPublicKeyInfo())

        val msg = "coval-pqc-agility-test".toByteArray(Charsets.UTF_8)
        assertEquals(IdentityKeyAlgorithm.ES256, provider.algorithm)
        assertEquals("ES256", provider.wireAlgorithm)
        assertEquals(64, provider.deviceId.length)
        assertEquals(IdentityKeyAlgorithm.computeDeviceId(originalSpki), provider.deviceId)

        val sig = provider.signData(msg)
        assertEquals(64, sig.size)
        assertTrue(provider.verifyData(msg, sig))

        sig[0] = (sig[0].toInt() xor 0xFF).toByte()
        assertFalse(provider.verifyData(msg, sig))
        assertFalse(provider.verifyData(msg, ByteArray(10)))
    }

    @Test
    fun derToIeeeP1363RejectsMalformedNegativeAndNonMinimalDer() {
        val badInputs = listOf(
            // Indefinite length 0x80
            byteArrayOf(0x30, 0x80.toByte(), 0x02, 0x01, 0x01, 0x02, 0x01, 0x01),
            // Non-minimal 3-byte SEQUENCE length (0x82 0x00 0x80 must use 0x81 0x80)
            byteArrayOf(0x30, 0x82.toByte(), 0x00, 0x80.toByte()) + ByteArray(0x80),
            // Trailing garbage byte
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0xFF.toByte()),
            // Negative integer r (0x80 without leading 0x00)
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x80.toByte(), 0x02, 0x01, 0x01),
            // Non-minimal leading zero in r
            byteArrayOf(0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01),
            // Empty integer r
            byteArrayOf(0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01, 0x00),
        )
        for (bad in badInputs) {
            var threw = false
            try {
                EcdsaP256IdentityKeyProvider.derToIeeeP1363(bad, 32)
            } catch (_: IllegalArgumentException) {
                threw = true
            }
            assertTrue("Expected IllegalArgumentException for malformed DER", threw)
        }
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
