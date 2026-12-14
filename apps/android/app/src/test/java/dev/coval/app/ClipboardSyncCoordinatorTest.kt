package dev.coval.app

import dev.coval.app.sync.ClipboardSyncCoordinator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ClipboardSyncCoordinatorTest {
    @Test
    fun suppressesEchoLoopsWithinTtlAndAllowsAfterExpiry() {
        var now = 1_000L
        val coordinator = ClipboardSyncCoordinator(ttlMs = 5_000L, nowMs = { now })

        val digest = coordinator.recordLocalPush("hello world")
        assertEquals(64, digest.length)

        // Remote echo arriving back within 2s must be suppressed
        now += 2_000L
        assertFalse(coordinator.shouldApplyRemote("hello world"))

        // Distinct text applies cleanly
        assertTrue(coordinator.shouldApplyRemote("another copy"))

        // After TTL expires, identical remote copy applies again
        now += 6_000L
        assertTrue(coordinator.shouldApplyRemote("hello world"))
    }
}
