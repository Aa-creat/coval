package dev.coval.app.media

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class IncomingMediaRequestPolicyTest {
    @Test
    fun shouldPostNotification_onlyWhenBackgroundedAndPermitted() {
        assertTrue(IncomingMediaRequestPolicy.shouldPostNotification(isMainActivityForeground = false, hasNotificationPermission = true))
        assertFalse(IncomingMediaRequestPolicy.shouldPostNotification(isMainActivityForeground = true, hasNotificationPermission = true))
        assertFalse(IncomingMediaRequestPolicy.shouldPostNotification(isMainActivityForeground = false, hasNotificationPermission = false))
        assertFalse(IncomingMediaRequestPolicy.shouldPostNotification(isMainActivityForeground = true, hasNotificationPermission = false))
    }

    @Test
    fun resolvePeerDisplayName_prefersTrustedNameThenShortIdThenFallback() {
        assertEquals("ThinkPad X1", IncomingMediaRequestPolicy.resolvePeerDisplayName("abcdef1234567890", "  ThinkPad X1  "))
        assertEquals("abcdef12", IncomingMediaRequestPolicy.resolvePeerDisplayName("abcdef1234567890", "   "))
        assertEquals("已配对设备", IncomingMediaRequestPolicy.resolvePeerDisplayName("   ", null))
    }

    @Test
    fun buildNotices_useDistinctIdsAndCleanChineseCopyWithoutProtocolJargon() {
        val cast = IncomingMediaRequestPolicy.buildScreenCastNotice(
            peerId = "1122334455667788",
            sessionId = "cast-sess-1",
            trustedName = "Surface Laptop",
        )
        val vcamRear = IncomingMediaRequestPolicy.buildVirtualCamNotice(
            peerId = "1122334455667788",
            sessionId = "vcam-sess-1",
            useFront = false,
            trustedName = "Surface Laptop",
        )
        val vcamFront = IncomingMediaRequestPolicy.buildVirtualCamNotice(
            peerId = "1122334455667788",
            sessionId = "vcam-sess-2",
            useFront = true,
            trustedName = null,
        )

        assertNotEquals(cast.notificationId, vcamRear.notificationId)
        assertEquals(IncomingMediaRequestKind.SCREEN_CAST, cast.kind)
        assertEquals(IncomingMediaRequestKind.VIRTUAL_CAM, vcamRear.kind)
        assertTrue(cast.body.contains("Surface Laptop"))
        assertTrue(vcamRear.body.contains("后置摄像头"))
        assertTrue(vcamFront.body.contains("前置摄像头"))
        assertTrue(vcamFront.body.contains("11223344"))
        for (text in listOf(cast.title, cast.body, vcamRear.title, vcamRear.body, vcamFront.body)) {
            assertFalse(text.contains("mTLS", ignoreCase = true))
            assertFalse(text.contains("WebRTC", ignoreCase = true))
            assertFalse(text.contains("MediaProjection", ignoreCase = true))
        }
    }

    @Test
    fun parseRequestKind_roundTripsValidWireValuesAndRejectsUnknown() {
        assertEquals(IncomingMediaRequestKind.SCREEN_CAST, IncomingMediaRequestPolicy.parseRequestKind("screen_cast"))
        assertEquals(IncomingMediaRequestKind.VIRTUAL_CAM, IncomingMediaRequestPolicy.parseRequestKind("virtual_cam"))
        assertNull(IncomingMediaRequestPolicy.parseRequestKind("unknown"))
        assertNull(IncomingMediaRequestPolicy.parseRequestKind(null))
    }

    @Test
    fun mediaSessionHub_tracksAndClearsPendingCastAndVcamRequests() {
        AndroidMediaSessionHub.consumePendingCastRequest()
        AndroidMediaSessionHub.consumePendingVcamRequest()

        AndroidMediaSessionHub.setPendingCastRequest(peerId = "peer-alpha-01", sessionId = "cast-req-42")
        assertEquals("peer-alpha-01", AndroidMediaSessionHub.pendingCastRequestPeerId.value)
        assertEquals("cast-req-42", AndroidMediaSessionHub.currentPendingCastSessionId())

        AndroidMediaSessionHub.consumePendingCastRequest()
        assertNull(AndroidMediaSessionHub.pendingCastRequestPeerId.value)
        assertEquals("", AndroidMediaSessionHub.currentPendingCastSessionId())

        AndroidMediaSessionHub.setPendingVcamRequest(peerId = "peer-beta-02", sessionId = "vcam-req-99", useFront = true)
        val pendingVcam = AndroidMediaSessionHub.pendingVcamRequest.value
        assertEquals("peer-beta-02", pendingVcam?.peerId)
        assertEquals("vcam-req-99", pendingVcam?.sessionId)
        assertEquals(true, pendingVcam?.useFront)

        AndroidMediaSessionHub.consumePendingVcamRequest()
        assertNull(AndroidMediaSessionHub.pendingVcamRequest.value)
    }
}
