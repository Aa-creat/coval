package dev.coval.tier2.agent

/**
 * Entrypoints executed under UID 2000 (`shell` via `app_process`) in Phase 4.
 * Control plane is delivered via Binder (`ContentProvider.call`); video NALUs write into main-app socketpair FD.
 */
object CovalAgentMain {
    @JvmStatic
    fun main(args: Array<String>) {
        // Phase 4 wires DisplayManager.createVirtualDisplay + CleanupWatchdogMain linkToDeath registration.
    }
}

object CleanupWatchdogMain {
    @JvmStatic
    fun main(args: Array<String>) {
        // Phase 4 monitors CovalAgentMain Binder.linkToDeath and restores orphan VirtualDisplay / DPI / IME within 100ms.
    }
}
