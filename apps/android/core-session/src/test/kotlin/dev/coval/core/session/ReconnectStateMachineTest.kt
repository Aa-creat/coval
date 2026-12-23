package dev.coval.core.session

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReconnectStateMachineTest {
    @Test
    fun followsBackoffAndIdleWatchdog() {
        val sm = ReconnectStateMachine()
        assertEquals(LinkState.DISCONNECTED, sm.state)

        sm.startConnecting(1_000L)
        assertEquals(LinkState.CONNECTING, sm.state)

        assertEquals(2_000L, sm.scheduleBackoff(1_000L))
        assertEquals(5_000L, sm.scheduleBackoff(3_000L))
        assertEquals(15_000L, sm.scheduleBackoff(8_000L))
        assertFalse(sm.shouldRetryNow(22_999L))
        assertTrue(sm.shouldRetryNow(23_000L))

        sm.interruptBackoff(10_000L)
        assertTrue(sm.shouldRetryNow(10_000L))

        sm.markConnected(10_000L)
        assertFalse(sm.isIdleTimedOut(79_999L))
        assertTrue(sm.isIdleTimedOut(80_000L))
    }
}
