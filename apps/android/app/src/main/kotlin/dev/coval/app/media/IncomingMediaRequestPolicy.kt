package dev.coval.app.media

/**
 * Pure policy and copy builder for background incoming media/peripheral consent notifications
 * (#115 §4.4: prevents background screen-cast and virtual-camera requests from being silently
 * dropped by Android 14+ BAL when MainActivity is not in the foreground).
 */
enum class IncomingMediaRequestKind(val wireValue: String) {
    SCREEN_CAST("screen_cast"),
    VIRTUAL_CAM("virtual_cam"),
}

data class IncomingMediaRequestNotice(
    val kind: IncomingMediaRequestKind,
    val notificationId: Int,
    val peerId: String,
    val sessionId: String,
    val peerDisplayName: String,
    val title: String,
    val body: String,
    val openLabel: String,
    val rejectLabel: String,
)

object IncomingMediaRequestPolicy {
    const val CHANNEL_ID = "coval_media_requests"
    const val CHANNEL_NAME = "媒体与外设授权请求"
    const val NOTIF_ID_CAST_REQUEST = 1011
    const val NOTIF_ID_VCAM_REQUEST = 1012

    fun shouldPostNotification(
        isMainActivityForeground: Boolean,
        hasNotificationPermission: Boolean,
    ): Boolean = !isMainActivityForeground && hasNotificationPermission

    fun resolvePeerDisplayName(peerId: String, trustedName: String?): String {
        val trimmed = trustedName?.trim().orEmpty()
        if (trimmed.isNotEmpty()) return trimmed
        val shortId = peerId.trim().take(8)
        return if (shortId.isNotEmpty()) shortId else "已配对设备"
    }

    fun buildScreenCastNotice(
        peerId: String,
        sessionId: String,
        trustedName: String?,
    ): IncomingMediaRequestNotice {
        val peerName = resolvePeerDisplayName(peerId, trustedName)
        return IncomingMediaRequestNotice(
            kind = IncomingMediaRequestKind.SCREEN_CAST,
            notificationId = NOTIF_ID_CAST_REQUEST,
            peerId = peerId,
            sessionId = sessionId,
            peerDisplayName = peerName,
            title = "屏幕共享请求",
            body = "「$peerName」请求查看您的手机屏幕，点按前往确认或拒绝。",
            openLabel = "前往处理",
            rejectLabel = "拒绝",
        )
    }

    fun buildVirtualCamNotice(
        peerId: String,
        sessionId: String,
        useFront: Boolean,
        trustedName: String?,
    ): IncomingMediaRequestNotice {
        val peerName = resolvePeerDisplayName(peerId, trustedName)
        val lensLabel = if (useFront) "前置" else "后置"
        return IncomingMediaRequestNotice(
            kind = IncomingMediaRequestKind.VIRTUAL_CAM,
            notificationId = NOTIF_ID_VCAM_REQUEST,
            peerId = peerId,
            sessionId = sessionId,
            peerDisplayName = peerName,
            title = "虚拟摄像头请求",
            body = "「$peerName」请求使用您的手机${lensLabel}摄像头作为虚拟摄像头，点按前往处理。",
            openLabel = "前往处理",
            rejectLabel = "拒绝",
        )
    }

    fun parseRequestKind(raw: String?): IncomingMediaRequestKind? =
        IncomingMediaRequestKind.entries.firstOrNull { it.wireValue == raw }

    fun matchesPendingScreenCast(
        currentPendingPeerId: String?,
        currentPendingSessionId: String?,
        intentPeerId: String,
        intentSessionId: String,
    ): Boolean = matchesPendingPeerAndSession(
        currentPendingPeerId = currentPendingPeerId,
        currentPendingSessionId = currentPendingSessionId,
        intentPeerId = intentPeerId,
        intentSessionId = intentSessionId,
    )

    fun matchesPendingVirtualCam(
        currentPendingPeerId: String?,
        currentPendingSessionId: String?,
        intentPeerId: String,
        intentSessionId: String,
    ): Boolean = matchesPendingPeerAndSession(
        currentPendingPeerId = currentPendingPeerId,
        currentPendingSessionId = currentPendingSessionId,
        intentPeerId = intentPeerId,
        intentSessionId = intentSessionId,
    )

    private fun matchesPendingPeerAndSession(
        currentPendingPeerId: String?,
        currentPendingSessionId: String?,
        intentPeerId: String,
        intentSessionId: String,
    ): Boolean {
        val normPeer = intentPeerId.trim()
        val normSession = intentSessionId.trim()
        if (normPeer.isEmpty() || currentPendingPeerId != normPeer) return false
        return normSession.isEmpty() || currentPendingSessionId == normSession
    }
}
