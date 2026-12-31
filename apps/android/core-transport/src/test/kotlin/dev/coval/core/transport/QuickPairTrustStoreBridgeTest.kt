package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class QuickPairTrustStoreBridgeTest {
    private val baseUrl = "https://coval-edge.example.com"
    private val fixedNowMs = 1798000000000L
    private val localId = "a".repeat(64)
    private val pairedId = "b".repeat(64)
    private val unpairedId = "c".repeat(64)
    private val revokedId = "d".repeat(64)
    private val pairSecret = "9".repeat(64)
    private val rotatedSecret = "7".repeat(64)

    private fun generateEs256KeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"))
        return gen.generateKeyPair()
    }

    private class RecordingPersistence(
        private val failOnTrusted: Boolean = false,
        private val failOnRevoked: Boolean = false,
    ) : QuickPairTrustStorePersistence {
        val ops = mutableListOf<String>()
        var lastTrusted: String? = null
        var lastRevoked: String? = null

        override fun saveTrusted(serializedTrusted: String) {
            ops += "trusted"
            if (failOnTrusted) throw IOException("disk full on trusted")
            lastTrusted = serializedTrusted
        }

        override fun saveRevoked(serializedRevoked: String) {
            ops += "revoked"
            if (failOnRevoked) throw IOException("disk full on revoked")
            lastRevoked = serializedRevoked
        }
    }

    private fun createService(
        dirTransport: EdgeDirectoryHttpTransport,
    ): SameAccountDirectorySyncService = SameAccountDirectorySyncService(
        directoryClient = EdgeAccountDirectoryClient(transport = dirTransport),
        quickPairClient = EdgeQuickPairClient(
            transport = EdgeQuickPairHttpTransport { _, _, _, _ ->
                EdgeQuickPairHttpRawResponse(200, """{"ok":true,"requests":[]}""")
            },
        ),
        clockMs = { fixedNowMs },
    )

    @Test
    fun refreshDirectoryAndSyncTrust_revokesRemotelyRevoked_persistsRevokedFirst_andNeverAutoPairs() {
        val kp = generateEs256KeyPair()
        val store = QuickPairTrustStore().apply {
            trust(pairedId, "Work PC", 10L, pairSecret)
            trust(revokedId, "Old Phone", 11L, rotatedSecret)
        }
        val persistence = RecordingPersistence()
        val service = createService(
            EdgeDirectoryHttpTransport { _, _, _, _ ->
                EdgeDirectoryHttpRawResponse(
                    200,
                    """{"ok":true,"subject":"u@example.com","devices":[""" +
                        """{"deviceId":"$localId","alg":"ES256","spkiBase64":"k0","subject":"u@example.com","enrolledAtMs":1},""" +
                        """{"deviceId":"$pairedId","alg":"ES256","spkiBase64":"k1","subject":"u@example.com","enrolledAtMs":2},""" +
                        """{"deviceId":"$unpairedId","alg":"ES256","spkiBase64":"k2","subject":"u@example.com","enrolledAtMs":3},""" +
                        """{"deviceId":"$revokedId","alg":"ES256","spkiBase64":"k3","subject":"u@example.com","enrolledAtMs":4,"revokedAtMs":5}""" +
                        """]}""",
                )
            },
        )
        val bridge = QuickPairTrustStoreBridge(service, store, persistence, monoNowMs = { 500L })

        val snap = bridge.refreshDirectoryAndSyncTrust(baseUrl, localId, kp)
        assertTrue(snap.ok)
        assertTrue(store.isTrusted(pairedId))
        assertFalse(store.isTrusted(unpairedId))
        assertFalse(store.isTrusted(revokedId))
        assertTrue(store.isRevoked(revokedId))
        assertEquals(listOf("revoked", "trusted"), persistence.ops)
        assertEquals(revokedId, persistence.lastRevoked)
        assertTrue(persistence.lastTrusted!!.contains(pairedId))
        assertFalse(persistence.lastTrusted!!.contains(revokedId))
    }

    @Test
    fun refreshDirectoryAndSyncTrust_skipsPersistenceWhenNoPurge_andPreservesMemoryOnIoError() {
        val kp = generateEs256KeyPair()
        val store = QuickPairTrustStore().apply {
            trust(pairedId, "Work PC", 10L, pairSecret)
        }
        val cleanPersistence = RecordingPersistence()
        val noRevokeService = createService(
            EdgeDirectoryHttpTransport { _, _, _, _ ->
                EdgeDirectoryHttpRawResponse(
                    200,
                    """{"ok":true,"subject":"u@example.com","devices":[{"deviceId":"$pairedId","alg":"ES256","spkiBase64":"k1","subject":"u@example.com","enrolledAtMs":2}]}""",
                )
            },
        )
        val cleanBridge = QuickPairTrustStoreBridge(noRevokeService, store, cleanPersistence, monoNowMs = { 500L })
        assertTrue(cleanBridge.refreshDirectoryAndSyncTrust(baseUrl, localId, kp).ok)
        assertTrue(cleanPersistence.ops.isEmpty())

        val failingPersistence = RecordingPersistence(failOnRevoked = true)
        val revokeService = createService(
            EdgeDirectoryHttpTransport { _, _, _, _ ->
                EdgeDirectoryHttpRawResponse(
                    200,
                    """{"ok":true,"subject":"u@example.com","devices":[{"deviceId":"$pairedId","alg":"ES256","spkiBase64":"k1","subject":"u@example.com","enrolledAtMs":2,"revokedAtMs":9}]}""",
                )
            },
        )
        val failingBridge = QuickPairTrustStoreBridge(revokeService, store, failingPersistence, monoNowMs = { 500L })
        var threw = false
        try {
            failingBridge.refreshDirectoryAndSyncTrust(baseUrl, localId, kp)
        } catch (_: IOException) {
            threw = true
        }
        assertTrue(threw)
        assertTrue(store.isTrusted(pairedId))
        assertFalse(store.isRevoked(pairedId))
    }

    @Test
    fun commitEstablishedTrust_failsClosedWhenRevoked_andRestoresTrustedBeforeRevokedOnExplicitRePair() {
        val store = QuickPairTrustStore().apply { revoke(revokedId) }
        val persistence = RecordingPersistence()
        val service = createService(
            EdgeDirectoryHttpTransport { _, _, _, _ ->
                EdgeDirectoryHttpRawResponse(200, """{"ok":true,"devices":[]}""")
            },
        )
        val bridge = QuickPairTrustStoreBridge(service, store, persistence, monoNowMs = { 1234L })

        var blocked = false
        try {
            bridge.commitEstablishedTrust(revokedId, "Tablet", pairSecret, allowRePairPreviouslyRevoked = false)
        } catch (_: IllegalStateException) {
            blocked = true
        }
        assertTrue(blocked)
        assertTrue(persistence.ops.isEmpty())
        assertTrue(store.isRevoked(revokedId))

        bridge.commitEstablishedTrust(revokedId, "Tablet", pairSecret, allowRePairPreviouslyRevoked = true)
        assertEquals(listOf("trusted", "revoked"), persistence.ops)
        assertTrue(store.isTrusted(revokedId))
        assertFalse(store.isRevoked(revokedId))
        assertEquals(pairSecret, store.getPairSecretHex(revokedId))
        assertEquals("", persistence.lastRevoked)
    }

    @Test
    fun commitEstablishedTrust_skipsSaveRevokedWhenPeerNotRevoked() {
        val store = QuickPairTrustStore()
        val persistence = RecordingPersistence(failOnRevoked = true)
        val service = createService(
            EdgeDirectoryHttpTransport { _, _, _, _ ->
                EdgeDirectoryHttpRawResponse(200, """{"ok":true,"devices":[]}""")
            },
        )
        val bridge = QuickPairTrustStoreBridge(service, store, persistence, monoNowMs = { 250L })

        bridge.commitEstablishedTrust(unpairedId, "Desktop", pairSecret)
        assertEquals(listOf("trusted"), persistence.ops)
        assertTrue(store.isTrusted(unpairedId))
        assertEquals(pairSecret, store.getPairSecretHex(unpairedId))
        assertNull(persistence.lastRevoked)
    }

    @Test
    fun commitEstablishedTrust_doesNotMutateMemoryIfPersistenceThrows() {
        val store = QuickPairTrustStore()
        val failing = RecordingPersistence(failOnTrusted = true)
        val service = createService(
            EdgeDirectoryHttpTransport { _, _, _, _ ->
                EdgeDirectoryHttpRawResponse(200, """{"ok":true,"devices":[]}""")
            },
        )
        val bridge = QuickPairTrustStoreBridge(service, store, failing, monoNowMs = { 100L })

        var threw = false
        try {
            bridge.commitEstablishedTrust(unpairedId, "Desktop", pairSecret)
        } catch (_: IOException) {
            threw = true
        }
        assertTrue(threw)
        assertFalse(store.isTrusted(unpairedId))
        assertNull(store.getPairSecretHex(unpairedId))
    }

    @Test
    fun revokeDeviceAndPersistTrust_gatesOnServerOk_andPersistsRevokedFirst() {
        val kp = generateEs256KeyPair()
        val store = QuickPairTrustStore().apply {
            trust(pairedId, "Work PC", 10L, pairSecret)
        }
        val persistence = RecordingPersistence()
        var attempt = 0
        val service = createService(
            EdgeDirectoryHttpTransport { _, _, _, _ ->
                attempt++
                if (attempt == 1) {
                    EdgeDirectoryHttpRawResponse(503, """{"ok":false,"error":"unavailable"}""")
                } else {
                    EdgeDirectoryHttpRawResponse(
                        200,
                        """{"ok":true,"record":{"deviceId":"$pairedId","alg":"ES256","spkiBase64":"k1","subject":"u","enrolledAtMs":1,"revokedAtMs":99}}""",
                    )
                }
            },
        )
        val bridge = QuickPairTrustStoreBridge(service, store, persistence, monoNowMs = { 800L })

        val failed = bridge.revokeDeviceAndPersistTrust(baseUrl, kp, pairedId, "lost")
        assertFalse(failed.ok)
        assertTrue(store.isTrusted(pairedId))
        assertTrue(persistence.ops.isEmpty())

        val ok = bridge.revokeDeviceAndPersistTrust(baseUrl, kp, pairedId, "lost")
        assertTrue(ok.ok)
        assertFalse(store.isTrusted(pairedId))
        assertTrue(store.isRevoked(pairedId))
        assertEquals(listOf("revoked", "trusted"), persistence.ops)
        assertEquals(pairedId, persistence.lastRevoked)
    }

    @Test
    fun unpairLocalAndPersist_removesTrustWithoutLiftingRevocation_andRejectsInvalidHex() {
        val store = QuickPairTrustStore().apply {
            trust(pairedId, "Work PC", 10L, pairSecret)
            revoke(revokedId)
        }
        val persistence = RecordingPersistence()
        val service = createService(
            EdgeDirectoryHttpTransport { _, _, _, _ ->
                EdgeDirectoryHttpRawResponse(200, """{"ok":true,"devices":[]}""")
            },
        )
        val bridge = QuickPairTrustStoreBridge(service, store, persistence, monoNowMs = { 900L })

        bridge.unpairLocalAndPersist(pairedId)
        assertFalse(store.isTrusted(pairedId))
        assertFalse(store.isRevoked(pairedId))
        assertTrue(store.isRevoked(revokedId))
        assertEquals(listOf("trusted"), persistence.ops)

        var badHex = false
        try {
            bridge.ensureNotBlockedByLocalRevocation("not-hex")
        } catch (_: IllegalArgumentException) {
            badHex = true
        }
        assertTrue(badHex)
    }
}
