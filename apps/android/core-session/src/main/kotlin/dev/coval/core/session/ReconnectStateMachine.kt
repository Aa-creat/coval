package dev.coval.core.session

enum class LinkState {
    DISCONNECTED,
    CONNECTING,
    PAIRING_PENDING,
    CONNECTED,
    BACKOFF_WAIT
}

class ReconnectStateMachine {
    companion object {
        val BACKOFF_SCHEDULE_SECONDS = intArrayOf(2, 5, 15, 30, 60, 300)
        const val IDLE_WATCHDOG_TIMEOUT_MS = 70_000L
    }

    var state: LinkState = LinkState.DISCONNECTED
        private set
    var attemptCount: Int = 0
        private set
    var nextRetryMonoMs: Long = 0L
        private set
    var lastActivityMonoMs: Long = 0L
        private set

    fun startConnecting(nowMonoMs: Long) {
        state = LinkState.CONNECTING
        lastActivityMonoMs = nowMonoMs
    }

    fun enterPairingPending(nowMonoMs: Long) {
        state = LinkState.PAIRING_PENDING
        lastActivityMonoMs = nowMonoMs
    }

    fun markConnected(nowMonoMs: Long) {
        state = LinkState.CONNECTED
        attemptCount = 0
        nextRetryMonoMs = 0L
        lastActivityMonoMs = nowMonoMs
    }

    fun recordActivity(nowMonoMs: Long) {
        lastActivityMonoMs = nowMonoMs
    }

    fun isIdleTimedOut(nowMonoMs: Long): Boolean =
        state == LinkState.CONNECTED && (nowMonoMs - lastActivityMonoMs) >= IDLE_WATCHDOG_TIMEOUT_MS

    fun scheduleBackoff(nowMonoMs: Long): Long {
        val idx = attemptCount.coerceAtMost(BACKOFF_SCHEDULE_SECONDS.lastIndex)
        val delayMs = BACKOFF_SCHEDULE_SECONDS[idx] * 1_000L
        attemptCount++
        state = LinkState.BACKOFF_WAIT
        nextRetryMonoMs = nowMonoMs + delayMs
        return delayMs
    }

    fun shouldRetryNow(nowMonoMs: Long): Boolean =
        state == LinkState.BACKOFF_WAIT && nowMonoMs >= nextRetryMonoMs

    fun interruptBackoff(nowMonoMs: Long) {
        if (state == LinkState.BACKOFF_WAIT) {
            nextRetryMonoMs = nowMonoMs
        }
    }

    fun disconnect() {
        state = LinkState.DISCONNECTED
        attemptCount = 0
        nextRetryMonoMs = 0L
    }
}
