package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HybridKemCombinerTest {
    private val katHybridHex = "2b08bf183b5ef8c9be737715c7bc7cd4f5da343006fd9453023e480f2253517d"
    private val katClassicalHex = "2c626771314f799404fc3a16870a5e853dec84613e5a88247f1424b056b51415"

    private fun sequentialBytes(start: Int, length: Int): ByteArray =
        ByteArray(length) { i -> (start + i).toByte() }

    private fun ByteArray.toHexLower(): String {
        val hex = "0123456789abcdef".toCharArray()
        val chars = CharArray(size * 2)
        for (i in indices) {
            val v = this[i].toInt() and 0xFF
            chars[i * 2] = hex[v ushr 4]
            chars[i * 2 + 1] = hex[v and 0x0F]
        }
        return String(chars)
    }

    @Test
    fun combine_matchesPinnedCrossPlatformKatVectors() {
        val classical = sequentialBytes(1, 32)
        val pqc = sequentialBytes(33, 32)
        val ctx = "coval-session-kat-v1".toByteArray(Charsets.UTF_8)

        val hybridOut = HybridKemCombiner.combine(HybridKemSuites.X25519_ML_KEM_768, classical, pqc, ctx)
        assertEquals(katHybridHex, hybridOut.toHexLower())

        val classicalOut = HybridKemCombiner.combine(HybridKemSuites.X25519, classical, ByteArray(0), ctx)
        assertEquals(katClassicalHex, classicalOut.toHexLower())
    }

    @Test
    fun combine_domainSeparatesSuitesAndContext() {
        val classical = sequentialBytes(1, 32)
        val pqc = sequentialBytes(33, 32)
        val ctx1 = "ctx-a".toByteArray(Charsets.UTF_8)
        val ctx2 = "ctx-b".toByteArray(Charsets.UTF_8)

        val a = HybridKemCombiner.combine(HybridKemSuites.X25519_ML_KEM_768, classical, pqc, ctx1)
        val b = HybridKemCombiner.combine(HybridKemSuites.P256_ML_KEM_768, classical, pqc, ctx1)
        val c = HybridKemCombiner.combine(HybridKemSuites.X25519_ML_KEM_768, classical, pqc, ctx2)

        assertFalse(a.contentEquals(b))
        assertFalse(a.contentEquals(c))
    }

    @Test
    fun combine_rejectsAllZeroSecretsInvalidLengthsAndSuiteMismatch() {
        val valid = sequentialBytes(1, 32)
        val zeros = ByteArray(32)
        val ctx = "ctx".toByteArray(Charsets.UTF_8)

        assertTrue(runCatching { HybridKemCombiner.combine("UNKNOWN", valid, valid, ctx) }.isFailure)
        assertTrue(runCatching { HybridKemCombiner.combine(HybridKemSuites.X25519_ML_KEM_768, zeros, valid, ctx) }.isFailure)
        assertTrue(runCatching { HybridKemCombiner.combine(HybridKemSuites.X25519_ML_KEM_768, valid, zeros, ctx) }.isFailure)
        assertTrue(runCatching { HybridKemCombiner.combine(HybridKemSuites.X25519_ML_KEM_768, valid, ByteArray(0), ctx) }.isFailure)
        assertTrue(runCatching { HybridKemCombiner.combine(HybridKemSuites.X25519, valid, valid, ctx) }.isFailure)
        assertTrue(runCatching { HybridKemCombiner.combine(HybridKemSuites.X25519, valid, ByteArray(0), ctx, outputLength = 8) }.isFailure)
    }

    @Test
    fun negotiator_prefersHybridPqcAndFallsBackCleanly() {
        assertEquals(
            HybridKemSuites.X25519_ML_KEM_768,
            HybridKemNegotiator.negotiate(
                listOf(HybridKemSuites.P256, HybridKemSuites.X25519_ML_KEM_768),
                listOf(HybridKemSuites.X25519, HybridKemSuites.X25519_ML_KEM_768),
            ),
        )
        assertEquals(
            HybridKemSuites.X25519,
            HybridKemNegotiator.negotiate(
                listOf(HybridKemSuites.X25519_ML_KEM_768, HybridKemSuites.X25519),
                listOf(HybridKemSuites.P256, HybridKemSuites.X25519),
            ),
        )
        assertNull(HybridKemNegotiator.negotiate(listOf(HybridKemSuites.X25519_ML_KEM_768), listOf(HybridKemSuites.P256)))
    }
}
