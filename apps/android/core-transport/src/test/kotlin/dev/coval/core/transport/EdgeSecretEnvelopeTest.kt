package dev.coval.core.transport

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class EdgeSecretEnvelopeTest {
    private fun generateTestKey(): SecretKey =
        KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @Test
    fun encryptAndDecryptTokenRoundTrip() {
        val key = generateTestKey()
        val stored = EdgeSecretEnvelope.encryptToken("secret-edge-token-xyz", key)
        assertTrue(stored.startsWith(EdgeSecretEnvelope.TOKEN_PREFIX))
        assertFalse(stored.contains("secret-edge-token-xyz"))
        assertEquals("secret-edge-token-xyz", EdgeSecretEnvelope.decryptToken(stored, key))
    }

    @Test
    fun loadOrMigratePfxBytesMigratesPlaintextToCvks1() {
        val key = generateTestKey()
        val tmpDir = File(System.getProperty("java.io.tmpdir"), "coval-cvks1-${System.nanoTime()}").apply { mkdirs() }
        try {
            val pfxFile = File(tmpDir, "edge-client.pfx")
            val original = ByteArray(128) { idx -> (idx * 7 + 3).toByte() }
            pfxFile.writeBytes(original)
            assertFalse(EdgeSecretEnvelope.hasMagicHeader(pfxFile.readBytes()))

            val firstLoad = EdgeSecretEnvelope.loadOrMigratePfxBytes(pfxFile) { key }
            assertArrayEquals(original, firstLoad)
            assertTrue(EdgeSecretEnvelope.isEncryptedBytes(pfxFile.readBytes()))

            val secondLoad = EdgeSecretEnvelope.loadOrMigratePfxBytes(pfxFile) { key }
            assertArrayEquals(original, secondLoad)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun corruptedCvks1PfxRefusesOverwrite() {
        val key = generateTestKey()
        val tmpDir = File(System.getProperty("java.io.tmpdir"), "coval-cvks1-bad-${System.nanoTime()}").apply { mkdirs() }
        try {
            val pfxFile = File(tmpDir, "edge-client.pfx")
            val corrupted = "CVKS1".toByteArray(Charsets.US_ASCII) + ByteArray(40) { 0x5A }
            pfxFile.writeBytes(corrupted)

            var threw = false
            try {
                EdgeSecretEnvelope.loadOrMigratePfxBytes(pfxFile) { key }
            } catch (_: IllegalStateException) {
                threw = true
            }
            assertTrue("Expected IllegalStateException on corrupted CVKS1 PFX", threw)
            assertArrayEquals(corrupted, pfxFile.readBytes())
        } finally {
            tmpDir.deleteRecursively()
        }
    }
}
