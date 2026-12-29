package dev.coval.app.ime

import java.util.concurrent.ConcurrentHashMap

/**
 * Per-sourcePeerId soft-keyboard hide lease manager using strictly monotonic timestamps.
 * Computes the effective max lease across all active desktop peers so disconnecting one peer
 * never prematurely drops another peer's active cast-input hide lease.
 */
class ImeHideLeaseManager(
    private val defaultLeaseDurationMs: Long = DEFAULT_LEASE_DURATION_MS
) {
    private val peerLeases = ConcurrentHashMap<String, Long>()
    @Volatile private var lastBroadcastUntilMonoMs: Long = 0L

    /**
     * Renews [peerId]'s hide lease and returns the new effective max lease if it should be pushed,
     * or null if no update is required.
     */
    @Synchronized
    fun renewLease(peerId: String, nowMonoMs: Long, durationMs: Long = defaultLeaseDurationMs): Long? {
        if (peerId.isBlank()) return null
        val targetUntil = nowMonoMs + durationMs.coerceAtLeast(1_000L)
        peerLeases[peerId] = targetUntil
        return recomputeAndDiff(nowMonoMs, forceOnShrink = false)
    }

    /**
     * Releases [peerId]'s hide lease (e.g. peer disconnected or user left video input focus)
     * and returns the updated effective lease (0L if none remain) when changed.
     */
    @Synchronized
    fun releaseLease(peerId: String, nowMonoMs: Long): Long? {
        if (peerLeases.remove(peerId) == null) return null
        return recomputeAndDiff(nowMonoMs, forceOnShrink = true)
    }

    @Synchronized
    fun clearAll(): Long {
        peerLeases.clear()
        lastBroadcastUntilMonoMs = 0L
        return 0L
    }

    @Synchronized
    fun currentEffectiveUntilMonoMs(nowMonoMs: Long): Long {
        var maxUntil = 0L
        val iter = peerLeases.entries.iterator()
        while (iter.hasNext()) {
            val e = iter.next()
            if (e.value <= nowMonoMs) {
                iter.remove()
            } else if (e.value > maxUntil) {
                maxUntil = e.value
            }
        }
        return maxUntil
    }

    private fun recomputeAndDiff(nowMonoMs: Long, forceOnShrink: Boolean): Long? {
        val effective = currentEffectiveUntilMonoMs(nowMonoMs)
        val prev = lastBroadcastUntilMonoMs
        if (effective == 0L) {
            if (prev != 0L) {
                lastBroadcastUntilMonoMs = 0L
                return 0L
            }
            return null
        }
        if (forceOnShrink && effective < prev) {
            lastBroadcastUntilMonoMs = effective
            return effective
        }
        // Only push renewal when lease extends beyond previous broadcast by >= 2s (avoids noisy IPC)
        if (prev == 0L || effective - prev >= RENEW_PUSH_THRESHOLD_MS) {
            lastBroadcastUntilMonoMs = effective
            return effective
        }
        return null
    }

    companion object {
        const val DEFAULT_LEASE_DURATION_MS = 12_000L
        const val RENEW_PUSH_THRESHOLD_MS = 2_000L
    }
}
