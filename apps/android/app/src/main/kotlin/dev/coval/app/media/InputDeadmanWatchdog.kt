package dev.coval.app.media

import java.util.concurrent.atomic.AtomicBoolean

/**
 * Event-driven watchdog that ticks InputDeadmanGuard only while at least one peer has an active
 * remote input session, parking with zero idle wakeups when no input guard is active.
 */
class InputDeadmanWatchdog(
    private val pollIntervalMs: Long = 200L,
    private val hasActiveGuards: () -> Boolean,
    private val onTick: () -> Unit
) {
    private val lock = Object()
    private val started = AtomicBoolean(false)
    @Volatile
    private var stopped = false

    fun wake() {
        if (stopped) return
        if (started.compareAndSet(false, true)) {
            Thread(::runLoop, "coval-input-deadman").apply {
                isDaemon = true
                start()
            }
        }
        synchronized(lock) {
            lock.notifyAll()
        }
    }

    fun stop() {
        stopped = true
        synchronized(lock) {
            lock.notifyAll()
        }
    }

    private fun runLoop() {
        while (!stopped) {
            val active = runCatching { hasActiveGuards() }.getOrDefault(false)
            if (!active) {
                synchronized(lock) {
                    if (!stopped && !runCatching { hasActiveGuards() }.getOrDefault(false)) {
                        runCatching { lock.wait() }
                    }
                }
                continue
            }
            runCatching { onTick() }
            synchronized(lock) {
                if (!stopped) {
                    runCatching { lock.wait(pollIntervalMs) }
                }
            }
        }
    }
}
