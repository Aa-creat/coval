package dev.coval.app.service

/**
 * Pure-Kotlin background reconnect backoff, mobile peer tie-breaking defer policy,
 * and foreground notification formatting extracted from [LinkForegroundService].
 */
object LinkReconnectPolicy {
    const val MOBILE_DEFER_WINDOW_MS = 6_000L
    const val BASE_DIAL_GAP_MS = 15_000L
    const val MAX_DIAL_GAP_MS = 300_000L
    const val MAX_BACKOFF_SHIFT = 5

    fun isDialFailureReason(reason: String): Boolean =
        reason.contains("Timeout") ||
            reason.contains("Connect") ||
            reason.contains("NoRoute") ||
            reason.contains("UnknownHost")

    fun computeMinDialGapMs(failStreak: Int): Long {
        val clampedShift = failStreak.coerceIn(0, MAX_BACKOFF_SHIFT)
        return minOf(BASE_DIAL_GAP_MS shl clampedShift, MAX_DIAL_GAP_MS)
    }

    fun shouldDeferMobileDial(
        platform: String,
        localDeviceId: String,
        remoteDeviceId: String,
        downElapsedMs: Long,
    ): Boolean {
        val isMobilePeer = platform == "android" || platform == "tablet"
        return isMobilePeer &&
            localDeviceId.isNotEmpty() &&
            localDeviceId < remoteDeviceId &&
            downElapsedMs < MOBILE_DEFER_WINDOW_MS
    }

    fun formatConnectionNotification(
        connectedCount: Int,
        onlineNames: List<String>,
    ): Pair<String, String> {
        val title = if (connectedCount > 0) "已连接 $connectedCount 台设备" else "Coval"
        val text = when {
            onlineNames.isNotEmpty() -> "${onlineNames.joinToString("、")} 设备在线"
            connectedCount > 0 -> "$connectedCount 台设备在线"
            else -> "等待附近设备连接"
        }
        return title to text
    }
}

/**
 * Single-lock thread-safe per-peer background dial backoff and disconnect-window tracker.
 */
class PeerDialBackoffTracker {
    private val lock = Any()
    private val lastBgDialMono = HashMap<String, Long>()
    private val disconnectedSinceMono = HashMap<String, Long>()
    private val dialFailStreak = HashMap<String, Int>()

    fun recordDisconnectReason(peerId: String, reason: String): Int = synchronized(lock) {
        if (LinkReconnectPolicy.isDialFailureReason(reason)) {
            val next = (dialFailStreak[peerId] ?: 0) + 1
            dialFailStreak[peerId] = next
            next
        } else {
            dialFailStreak[peerId] ?: 0
        }
    }

    fun markConnected(peerId: String) = synchronized(lock) {
        disconnectedSinceMono.remove(peerId)
        dialFailStreak.remove(peerId)
    }

    fun shouldAttemptDialAndRecord(
        peerId: String,
        platform: String,
        localDeviceId: String,
        nowMonoMs: Long,
        force: Boolean,
    ): Boolean = synchronized(lock) {
        val downSince = disconnectedSinceMono.getOrPut(peerId) { nowMonoMs }
        if (LinkReconnectPolicy.shouldDeferMobileDial(platform, localDeviceId, peerId, nowMonoMs - downSince)) {
            return false
        }
        val prev = lastBgDialMono[peerId] ?: 0L
        val fails = dialFailStreak[peerId] ?: 0
        val minGapMs = LinkReconnectPolicy.computeMinDialGapMs(fails)
        if (!force && nowMonoMs - prev < minGapMs) {
            return false
        }
        lastBgDialMono[peerId] = nowMonoMs
        true
    }
}
