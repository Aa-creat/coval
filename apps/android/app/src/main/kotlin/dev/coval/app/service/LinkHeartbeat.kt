package dev.coval.app.service

import android.os.SystemClock
import dev.coval.core.session.PowerAdaptivePolicy
import dev.coval.core.transport.LanTlsClient
import org.json.JSONObject
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Application-level liveness probe for Android<->Android LAN links.
 * Kernel TCP keep-alive alone needs ~6 minutes to notice a peer that silently left
 * (e.g. tablet switched Wi-Fi while the phone is the hotspot), during which the stale link
 * blocks the cross-network relay. An adaptive 25s/45s ping paired with a 110s read timeout bounds silent link loss.
 */
object LinkHeartbeat {
    const val PING_INTERVAL_MS = PowerAdaptivePolicy.MOBILE_HB_INTERACTIVE_MS
    const val MOBILE_READ_TIMEOUT_MS = PowerAdaptivePolicy.MOBILE_READ_TIMEOUT_MS

    private val seq = AtomicLong(0L)

    internal fun formatHeartbeatId(n: Long): String = "hb-%08d".format(Locale.US, n)

    /** Starts a daemon pinger; set the returned flag to true to stop it. */
    fun start(conn: LanTlsClient): AtomicBoolean {
        val stop = AtomicBoolean(false)
        Thread({
            while (!stop.get()) {
                try {
                    Thread.sleep(PowerAdaptivePolicy.mobileHeartbeatIntervalMs(LinkForegroundService.isScreenInteractive))
                } catch (_: InterruptedException) {
                    break
                }
                if (stop.get()) break
                val sent = runCatching {
                    conn.sendControlJson(
                        JSONObject().apply {
                            put("v", 5)
                            put("id", formatHeartbeatId(seq.incrementAndGet()))
                            put("monoMs", SystemClock.elapsedRealtime())
                            put("type", "ping")
                            put("payload", JSONObject().put("origin", "android-hb"))
                        }.toString()
                    )
                }.isSuccess
                if (!sent) break
            }
        }, "CovalLinkHb").apply { isDaemon = true; start() }
        return stop
    }
}
