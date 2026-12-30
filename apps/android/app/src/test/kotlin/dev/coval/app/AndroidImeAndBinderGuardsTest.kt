package dev.coval.app

import dev.coval.app.ime.BridgeInputMethodService
import dev.coval.app.media.InputDeadmanWatchdog
import dev.coval.app.network.WifiLanSocketBinder
import dev.coval.app.service.AndroidPeerServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class AndroidImeAndBinderGuardsTest {

    @Test
    fun `WifiLanSocketBinder registers non-loopback deduplicated IPs with stripped IPv6 scope`() {
        val recorded = mutableListOf<Pair<String, Long>>()
        val count = WifiLanSocketBinder.registerWifiAddresses(
            networkHandle = 0x1234L,
            addresses = listOf(
                "127.0.0.1",
                "::1",
                "192.168.1.42",
                "192.168.1.42",
                "fe80::1%wlan0",
                "2001:db8::9%wlan0",
                "   "
            )
        ) { ip, handle -> recorded.add(ip to handle) }

        assertEquals(3, count)
        assertEquals(
            listOf(
                "192.168.1.42" to 0x1234L,
                "fe80::1" to 0x1234L,
                "2001:db8::9" to 0x1234L
            ),
            recorded
        )
        assertEquals(0, WifiLanSocketBinder.registerWifiAddresses(0L, listOf("192.168.1.42")) { _, _ -> })
    }

    @Test
    fun `BridgeInputMethodService detects only active Coval bridge IME as default`() {
        val pkg = "dev.coval.app"
        assertTrue(BridgeInputMethodService.isSelectedDefaultIme("$pkg/.ime.BridgeInputMethodService", pkg))
        assertTrue(
            BridgeInputMethodService.isSelectedDefaultIme(
                "$pkg/dev.coval.app.ime.BridgeInputMethodService",
                pkg
            )
        )
        assertFalse(
            BridgeInputMethodService.isSelectedDefaultIme(
                "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME",
                pkg
            )
        )
        assertFalse(BridgeInputMethodService.isSelectedDefaultIme("other.pkg/.ime.BridgeInputMethodService", pkg))
        assertFalse(BridgeInputMethodService.isSelectedDefaultIme(null, pkg))
        assertFalse(BridgeInputMethodService.isSelectedDefaultIme("", pkg))
    }

    @Test
    fun `InputDeadmanWatchdog ticks while active and parks when idle`() {
        val active = AtomicBoolean(true)
        val ticks = AtomicInteger(0)
        val latch = CountDownLatch(2)
        val watchdog = InputDeadmanWatchdog(
            pollIntervalMs = 20L,
            hasActiveGuards = { active.get() },
            onTick = {
                ticks.incrementAndGet()
                latch.countDown()
                if (ticks.get() >= 2) {
                    active.set(false)
                }
            }
        )
        try {
            watchdog.wake()
            assertTrue("Expected watchdog to tick at least twice", latch.await(1, TimeUnit.SECONDS))
            Thread.sleep(80L)
            val settled = ticks.get()
            Thread.sleep(80L)
            assertEquals("Expected zero idle ticks after guard became inactive", settled, ticks.get())
        } finally {
            watchdog.stop()
        }
    }

    @Test
    fun `AndroidPeerServer arbitration keeps outbound for lower deviceId matching SessionArbitrator`() {
        assertTrue(AndroidPeerServer.shouldKeepExistingOutbound("dev-a", "dev-b"))
        assertFalse(AndroidPeerServer.shouldKeepExistingOutbound("dev-b", "dev-a"))
    }
}
