package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class FileQuickPairTrustStoreStorageTest {
    private val peerA = "a".repeat(64)
    private val peerB = "b".repeat(64)
    private val secretA = "1".repeat(64)
    private val secretB = "2".repeat(64)

    private fun withTempDir(block: (File) -> Unit) {
        val dir = Files.createTempDirectory("coval-qp-store-").toFile()
        try {
            block(dir)
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun assertRejectsFileName(dir: File, trustedName: String, revokedName: String = "revoked.txt") {
        var threw = false
        try {
            FileQuickPairTrustStoreStorage(dir, trustedName, revokedName)
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue("Expected rejection for ($trustedName, $revokedName)", threw)
    }

    @Test
    fun saveAndLoadInto_roundTripsTrustedAndRevoked_withNoLeftoverTempFiles() = withTempDir { dir ->
        val storage = FileQuickPairTrustStoreStorage(File(dir, "nested"))
        val source = QuickPairTrustStore().apply {
            trust(peerA, "Desktop", 10L, secretA)
            revoke(peerB)
        }
        storage.saveTrusted(source.exportTrustedSerialized())
        storage.saveRevoked(source.exportRevokedSerialized())

        val leftovers = storage.directory.listFiles { _, name -> name.endsWith(".tmp") } ?: emptyArray()
        assertEquals(0, leftovers.size)

        val restored = QuickPairTrustStore()
        storage.loadInto(restored, loadedAtMonoMs = 500L)

        assertTrue(restored.isTrusted(peerA))
        assertEquals(secretA, restored.getPairSecretHex(peerA))
        assertFalse(restored.isTrusted(peerB))
        assertTrue(restored.isRevoked(peerB))
    }

    @Test
    fun loadInto_whenPeerInBothFiles_remainsRevokedFailClosed() = withTempDir { dir ->
        val storage = FileQuickPairTrustStoreStorage(dir)
        storage.saveTrusted("$peerA|Phone|$secretA\n$peerB|Tablet|$secretB")
        storage.saveRevoked(peerB)

        val restored = QuickPairTrustStore()
        storage.loadInto(restored, loadedAtMonoMs = 700L)

        assertTrue(restored.isTrusted(peerA))
        assertFalse(restored.isTrusted(peerB))
        assertTrue(restored.isRevoked(peerB))
    }

    @Test
    fun loadInto_whenMissingFiles_loadsEmptyWithoutThrowing() = withTempDir { dir ->
        val storage = FileQuickPairTrustStoreStorage(File(dir, "missing"))
        assertEquals("", storage.readTrustedRaw())
        assertEquals("", storage.readRevokedRaw())

        val store = QuickPairTrustStore()
        storage.loadInto(store, loadedAtMonoMs = 1L)
        assertTrue(store.listTrusted().isEmpty())
        assertTrue(store.listRevoked().isEmpty())
    }

    @Test
    fun saveTrusted_overwritesAtomically_andRejectsInvalidFileNames() = withTempDir { dir ->
        val storage = FileQuickPairTrustStoreStorage(dir)
        storage.saveTrusted("$peerA|First|$secretA")
        storage.saveTrusted("$peerB|Second|$secretB")

        val store = QuickPairTrustStore()
        storage.loadInto(store, loadedAtMonoMs = 999L)
        assertFalse(store.isTrusted(peerA))
        assertTrue(store.isTrusted(peerB))

        assertRejectsFileName(dir, "../evil.txt")
        assertRejectsFileName(dir, "sub\\evil.txt")
        assertRejectsFileName(dir, ".")
        assertRejectsFileName(dir, "foo\u0000bar.txt")
        assertRejectsFileName(dir, "   ")
        assertRejectsFileName(dir, "same.txt", "SAME.TXT")
    }
}
