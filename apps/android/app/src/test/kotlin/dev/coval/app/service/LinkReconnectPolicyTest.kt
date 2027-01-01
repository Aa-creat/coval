package dev.coval.app.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkReconnectPolicyTest {
    @Test
    fun isDialFailureReason_andComputeMinDialGapMs_behaveCorrectly() {
        assertTrue(LinkReconnectPolicy.isDialFailureReason("SocketTimeoutException"))
        assertTrue(LinkReconnectPolicy.isDialFailureReason("ConnectException"))
        assertTrue(LinkReconnectPolicy.isDialFailureReason("NoRouteToHostException"))
        assertTrue(LinkReconnectPolicy.isDialFailureReason("UnknownHostException"))
        assertFalse(LinkReconnectPolicy.isDialFailureReason("EOFException"))

        assertEquals(15_000L, LinkReconnectPolicy.computeMinDialGapMs(-1))
        assertEquals(15_000L, LinkReconnectPolicy.computeMinDialGapMs(0))
        assertEquals(30_000L, LinkReconnectPolicy.computeMinDialGapMs(1))
        assertEquals(60_000L, LinkReconnectPolicy.computeMinDialGapMs(2))
        assertEquals(240_000L, LinkReconnectPolicy.computeMinDialGapMs(4))
        assertEquals(300_000L, LinkReconnectPolicy.computeMinDialGapMs(5))
        assertEquals(300_000L, LinkReconnectPolicy.computeMinDialGapMs(99))
    }

    @Test
    fun shouldDeferMobileDial_appliesOnlyToLowerIdMobilePeerWithinWindow() {
        assertTrue(LinkReconnectPolicy.shouldDeferMobileDial("android", "dev-a", "dev-z", 0L))
        assertTrue(LinkReconnectPolicy.shouldDeferMobileDial("tablet", "dev-a", "dev-z", 5_999L))
        assertFalse(LinkReconnectPolicy.shouldDeferMobileDial("android", "dev-a", "dev-z", 6_000L))
        assertFalse(LinkReconnectPolicy.shouldDeferMobileDial("android", "dev-z", "dev-a", 1_000L))
        assertFalse(LinkReconnectPolicy.shouldDeferMobileDial("android", "", "dev-z", 1_000L))
        assertFalse(LinkReconnectPolicy.shouldDeferMobileDial("windows", "dev-a", "dev-z", 1_000L))
    }

    @Test
    fun formatConnectionNotification_handlesZeroNamedAndAnonymousConnectedPeers() {
        assertEquals("Coval" to "等待附近设备连接", LinkReconnectPolicy.formatConnectionNotification(0, emptyList()))
        assertEquals(
            "已连接 2 台设备" to "Pixel、ThinkPad 设备在线",
            LinkReconnectPolicy.formatConnectionNotification(2, listOf("Pixel", "ThinkPad")),
        )
        assertEquals("已连接 1 台设备" to "1 台设备在线", LinkReconnectPolicy.formatConnectionNotification(1, emptyList()))
    }

    @Test
    fun peerDialBackoffTracker_enforcesBackoffForceAndConnectedReset() {
        val tracker = PeerDialBackoffTracker()

        // First dial allowed for windows peer at t=20_000
        assertTrue(tracker.shouldAttemptDialAndRecord("win-1", "windows", "and-1", 20_000L, force = false))
        // Within 15s gap -> blocked unless forced
        assertFalse(tracker.shouldAttemptDialAndRecord("win-1", "windows", "and-1", 30_000L, force = false))
        assertTrue(tracker.shouldAttemptDialAndRecord("win-1", "windows", "and-1", 30_000L, force = true))

        // Non-dial failure does not increment streak; dial failure doubles gap to 30s
        assertEquals(0, tracker.recordDisconnectReason("win-1", "EOFException"))
        assertEquals(1, tracker.recordDisconnectReason("win-1", "SocketTimeoutException"))
        assertFalse(tracker.shouldAttemptDialAndRecord("win-1", "windows", "and-1", 55_000L, force = false))
        assertTrue(tracker.shouldAttemptDialAndRecord("win-1", "windows", "and-1", 60_000L, force = false))

        // markConnected resets streak back to 15s base gap
        tracker.markConnected("win-1")
        assertEquals(0, tracker.recordDisconnectReason("win-1", "ClosedChannelException"))
        assertTrue(tracker.shouldAttemptDialAndRecord("win-1", "windows", "and-1", 75_000L, force = false))

        // Lower-ID mobile peer defers for 6s before first dial
        assertFalse(tracker.shouldAttemptDialAndRecord("peer-z", "android", "peer-a", 100_000L, force = true))
        assertTrue(tracker.shouldAttemptDialAndRecord("peer-z", "android", "peer-a", 106_000L, force = false))
    }
}
