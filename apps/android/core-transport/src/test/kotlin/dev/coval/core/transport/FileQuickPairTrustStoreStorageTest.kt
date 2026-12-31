package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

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

        val rawBytes = storage.trustedFile.readBytes()
        assertTrue(rawBytes.size >= 3)
        assertFalse(
            rawBytes[0] == 0xEF.toByte() &&
                rawBytes[1] == 0xBB.toByte() &&
                rawBytes[2] == 0xBF.toByte(),
        )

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

    @Test
    fun bridgeWithFileStorage_roundTripsCommitRevokeAndRePairAcrossReloads() = withTempDir { dir ->
        val kp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val storage = FileQuickPairTrustStoreStorage(dir)
        val liveStore = QuickPairTrustStore()
        val service = SameAccountDirectorySyncService(
            directoryClient = EdgeAccountDirectoryClient(
                transport = EdgeDirectoryHttpTransport { _, _, _, _ ->
                    EdgeDirectoryHttpRawResponse(
                        200,
                        """{"ok":true,"record":{"deviceId":"$peerA","alg":"ES256","spkiBase64":"k1","subject":"u","enrolledAtMs":1,"revokedAtMs":99}}""",
                    )
                },
            ),
            quickPairClient = EdgeQuickPairClient(
                transport = EdgeQuickPairHttpTransport { _, _, _, _ ->
                    EdgeQuickPairHttpRawResponse(200, """{"ok":true,"requests":[]}""")
                },
            ),
            clockMs = { 1_798_000_000_000L },
        )
        val bridge = QuickPairTrustStoreBridge(service, liveStore, storage, monoNowMs = { 100L })

        bridge.commitEstablishedTrust(peerA, "Desktop", secretA)
        val afterCommit = QuickPairTrustStore()
        storage.loadInto(afterCommit, loadedAtMonoMs = 200L)
        assertTrue(afterCommit.isTrusted(peerA))
        assertEquals(secretA, afterCommit.getPairSecretHex(peerA))

        val revoked = bridge.revokeDeviceAndPersistTrust("https://coval-edge.example.com", kp, peerA, "lost")
        assertTrue(revoked.ok)
        val afterRevoke = QuickPairTrustStore()
        storage.loadInto(afterRevoke, loadedAtMonoMs = 300L)
        assertFalse(afterRevoke.isTrusted(peerA))
        assertTrue(afterRevoke.isRevoked(peerA))

        bridge.commitEstablishedTrust(peerA, "Desktop", secretB, allowRePairPreviouslyRevoked = true)
        val afterRePair = QuickPairTrustStore()
        storage.loadInto(afterRePair, loadedAtMonoMs = 400L)
        assertTrue(afterRePair.isTrusted(peerA))
        assertFalse(afterRePair.isRevoked(peerA))
        assertEquals(secretB, afterRePair.getPairSecretHex(peerA))
    }
}
