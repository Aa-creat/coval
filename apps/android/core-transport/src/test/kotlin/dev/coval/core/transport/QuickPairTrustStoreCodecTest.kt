package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class QuickPairTrustStoreCodecTest {
    private val peerA = "a".repeat(64)
    private val peerB = "b".repeat(64)
    private val peerC = "c".repeat(64)
    private val secret1 = "1".repeat(64)
    private val secret2 = "2".repeat(64)

    @Test
    fun serializeAndDeserializeTrusted_isDeterministicAndSanitizesDelimiters() {
        val records = listOf(
            QuickPairTrustedPeerRecord(peerB, "Work|PC\n01", 100L, secret2),
            QuickPairTrustedPeerRecord(peerA, "  ", 200L, null),
            QuickPairTrustedPeerRecord("not-hex", "Ignored", 300L, secret1),
        )

        val serialized = QuickPairTrustStoreCodec.serializeTrusted(records)
        assertEquals(
            "$peerA|Unknown Device\n$peerB|Work PC 01|$secret2",
            serialized,
        )

        val restored = QuickPairTrustStoreCodec.deserializeTrusted(serialized, loadedAtMonoMs = 999L)
        assertEquals(2, restored.size)
        assertEquals(QuickPairTrustedPeerRecord(peerA, "Unknown Device", 999L, null), restored[0])
        assertEquals(QuickPairTrustedPeerRecord(peerB, "Work PC 01", 999L, secret2), restored[1])
    }

    @Test
    fun serializeAndDeserializeRevoked_filtersInvalidAndUppercaseAndSortsDistinct() {
        val serialized = QuickPairTrustStoreCodec.serializeRevoked(
            listOf(peerB, "bad", peerA, peerB, peerC.uppercase()),
        )
        assertEquals("$peerA\n$peerB", serialized)
        assertEquals(listOf(peerA, peerB), QuickPairTrustStoreCodec.deserializeRevoked(serialized))
    }

    @Test
    fun trustStore_failsClosedOnRevokedPeerUntilCleared() {
        val store = QuickPairTrustStore()
        store.trust(peerA.uppercase(), "Phone", 100L, secret1.uppercase())
        assertTrue(store.isTrusted(peerA))
        assertEquals(secret1, store.getPairSecretHex(peerA))

        // Updating display name with pairSecretHex = null preserves existing secret.
        store.trust(peerA, "Phone Renamed", 150L, pairSecretHex = null)
        assertEquals(secret1, store.getPairSecretHex(peerA))

        store.revoke(peerA)
        assertFalse(store.isTrusted(peerA))
        assertTrue(store.isRevoked(peerA))
        assertNull(store.getPairSecretHex(peerA))

        // unpair() must not silently clear revocation.
        store.unpair(peerA)
        assertTrue(store.isRevoked(peerA))

        try {
            store.trust(peerA, "Phone", 200L, secret2)
            fail("Expected IllegalStateException for revoked peer")
        } catch (_: IllegalStateException) {
            // Expected fail-closed behavior.
        }

        store.clearRevoked(peerA)
        store.trust(peerA, "Phone Re-paired", 300L, secret2)
        assertTrue(store.isTrusted(peerA))
        assertEquals(secret2, store.getPairSecretHex(peerA))

        // unpair() removes an active trusted peer cleanly.
        store.unpair(peerA)
        assertFalse(store.isTrusted(peerA))
        assertFalse(store.isRevoked(peerA))
    }

    @Test
    fun trustStore_rejectsInvalidHexInputs() {
        val store = QuickPairTrustStore()
        try {
            store.trust("not-hex", "Bad", 100L, secret1)
            fail("Expected IllegalArgumentException for invalid deviceId")
        } catch (_: IllegalArgumentException) {
            // Expected.
        }
        try {
            store.trust(peerA, "BadSecret", 100L, "not-secret")
            fail("Expected IllegalArgumentException for invalid pairSecretHex")
        } catch (_: IllegalArgumentException) {
            // Expected.
        }
        try {
            store.revoke("short")
            fail("Expected IllegalArgumentException for invalid revoke deviceId")
        } catch (_: IllegalArgumentException) {
            // Expected.
        }
    }

    @Test
    fun loadSnapshot_revokedTakesPrecedenceOverTrusted() {
        val store = QuickPairTrustStore()
        val trustedText = "$peerA|Phone|$secret1\n$peerB|Laptop|$secret2"
        val revokedText = peerA

        store.loadSnapshot(trustedText, revokedText, loadedAtMonoMs = 500L)

        assertFalse(store.isTrusted(peerA))
        assertTrue(store.isRevoked(peerA))
        assertTrue(store.isTrusted(peerB))
        assertEquals(secret2, store.getPairSecretHex(peerB))
        assertEquals("$peerB|Laptop|$secret2", store.exportTrustedSerialized())
        assertEquals(peerA, store.exportRevokedSerialized())
    }
}
