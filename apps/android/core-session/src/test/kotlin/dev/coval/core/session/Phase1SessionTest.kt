package dev.coval.core.session

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files

class Phase1SessionTest {
    @Test
    fun trustStoreHonorsRevocation() {
        val store = TrustStore()
        val id = "a".repeat(64)
        store.trust(id, "Win11", 100L)
        assertTrue(store.isTrusted(id))
        store.revoke(id)
        assertFalse(store.isTrusted(id))
        assertTrue(store.isRevoked(id))
    }

    @Test
    fun weightedDialPolicyPreventsDeadlock() {
        assertEquals(WeightedDialDecision.DIAL_REMOTE, WeightedDialPolicy.decide("ffff", 40, "0000", 80))
        assertEquals(WeightedDialDecision.WAIT_FOR_REMOTE, WeightedDialPolicy.decide("0000", 90, "ffff", 50))
        assertEquals(WeightedDialDecision.DIAL_REMOTE, WeightedDialPolicy.decide("0001", 60, "0002", 60))
        assertEquals(WeightedDialDecision.WAIT_FOR_REMOTE, WeightedDialPolicy.decide("0002", 60, "0001", 60))
    }

    @Test
    fun blackBoxLoggerRedactsSecrets() {
        val dir = Files.createTempDirectory("coval-bb-test").toFile()
        try {
            val logger = BlackBoxLogger(dir)
            logger.log(
                monoMs = 500L,
                level = "info",
                subsystem = "doorbell",
                event = "wake_sent",
                peerDeviceId = "b".repeat(64),
                details = mapOf("channel" to "unifiedpush", "fcmToken" to "LEAK_TOKEN")
            )
            val exported = logger.exportCombinedJsonl()
            assertTrue(exported.contains("bbbbbbbbbbbb"))
            assertTrue(exported.contains("unifiedpush"))
            assertFalse(exported.contains("LEAK_TOKEN"))
        } finally {
            dir.deleteRecursively()
        }
    }
}
