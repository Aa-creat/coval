package dev.coval.core.session

/**
 * Pure, deterministic power-adaptive scheduling rules for Android background & foreground loops.
 * Preserves instant wake-on-input, ColorOS connectedDevice FGS/BLE GATT keep-alive, and LAN/WAN failover
 * while eliminating unnecessary idle CPU wakeups, radio wake locks, and flash writes.
 */
object PowerAdaptivePolicy {
    const val LAN_BEACON_ACTIVE_TIMEOUT_MS = 2_500
    const val LAN_BEACON_IDLE_TIMEOUT_MS = 0 // infinite kernel-level blocking recvfrom

    const val MOBILE_HB_INTERACTIVE_MS = 20_000L
    const val MOBILE_HB_SCREEN_OFF_MS = 45_000L
    const val MOBILE_READ_TIMEOUT_MS = 110_000

    const val WAN_PING_INTERACTIVE_MS = 20_000L
    const val WAN_PING_SCREEN_OFF_MS = 45_000L
    const val WAN_PARK_INDEFINITELY_MS = 0L

    private val wanRetryBackoffMs = longArrayOf(8_000L, 16_000L, 32_000L, 60_000L, 120_000L)

    fun lanBeaconSoTimeoutMs(strangerDiscoveryActive: Boolean, appForegroundActive: Boolean): Int =
        if (strangerDiscoveryActive || appForegroundActive) LAN_BEACON_ACTIVE_TIMEOUT_MS else LAN_BEACON_IDLE_TIMEOUT_MS

    fun shouldBroadcastLanBeacon(
        strangerDiscoveryActive: Boolean,
        appForegroundActive: Boolean,
        hasDisconnectedTrustedPeer: Boolean
    ): Boolean = strangerDiscoveryActive || (appForegroundActive && hasDisconnectedTrustedPeer)

    fun wanGuardWaitMs(
        hasRelayConfig: Boolean,
        allPeersOnLan: Boolean,
        anyWanConnected: Boolean,
        screenInteractive: Boolean,
        consecutiveRetryTicks: Int
    ): Long {
        if (!hasRelayConfig || allPeersOnLan) return WAN_PARK_INDEFINITELY_MS
        if (anyWanConnected) {
            return if (screenInteractive) WAN_PING_INTERACTIVE_MS else WAN_PING_SCREEN_OFF_MS
        }
        val idx = consecutiveRetryTicks.coerceIn(0, wanRetryBackoffMs.lastIndex)
        return wanRetryBackoffMs[idx]
    }

    fun mobileHeartbeatIntervalMs(screenInteractive: Boolean): Long =
        if (screenInteractive) MOBILE_HB_INTERACTIVE_MS else MOBILE_HB_SCREEN_OFF_MS

    fun shouldHoldWifiLock(screenInteractive: Boolean, mediaCastActive: Boolean): Boolean =
        screenInteractive || mediaCastActive

    fun bleAdvertiseLowPower(screenInteractive: Boolean): Boolean = !screenInteractive
}
