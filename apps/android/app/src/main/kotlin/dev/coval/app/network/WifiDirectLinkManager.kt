package dev.coval.app.network

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import androidx.core.content.ContextCompat
import dev.coval.core.session.BlackBoxLogger
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

data class WifiDirectCredentials(
    val ssid: String,
    val passphrase: String,
    val hostIp: String = "192.168.49.1",
    val port: Int = 47820
) {
    fun encodeBlePayload(): ByteArray =
        "p2p|$ssid|$passphrase|$hostIp|$port".toByteArray(Charsets.UTF_8)
}

/**
 * Track 1A (Near-field offline high-speed direct link):
 * Brings up an autonomous Android Wi-Fi Direct Group Owner (192.168.49.1) on demand
 * when a paired peer wakes this device over BLE GATT while not sharing a LAN router.
 */
object WifiDirectLinkManager {
    private var manager: WifiP2pManager? = null
    private var channel: WifiP2pManager.Channel? = null
    @Volatile
    private var activeCreds: WifiDirectCredentials? = null

    fun currentCredentials(): WifiDirectCredentials? = activeCreds

    fun invalidateCache() {
        activeCreds = null
    }

    fun hasPermissions(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(context, Manifest.permission.NEARBY_WIFI_DEVICES) == PackageManager.PERMISSION_GRANTED
        } else {
            ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        }
    }

    @SuppressLint("MissingPermission")
    fun ensureGroupOwnerBlocking(
        context: Context,
        controlPort: Int = 47820,
        timeoutMs: Long = 8_000L,
        blackBox: BlackBoxLogger? = null
    ): WifiDirectCredentials? {
        if (!hasPermissions(context)) {
            blackBox?.log(SystemClock.elapsedRealtime(), "warn", "transport", "p2p_go_no_permission")
            return null
        }
        val appCtx = context.applicationContext
        val mgr = manager ?: (appCtx.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager)?.also { manager = it } ?: return null
        val ch = channel ?: mgr.initialize(appCtx, Looper.getMainLooper(), null)?.also { channel = it } ?: return null

        val latch = CountDownLatch(1)
        val mainHandler = Handler(Looper.getMainLooper())
        var resolved: WifiDirectCredentials? = null

        fun pollGroup(attempt: Int) {
            mgr.requestGroupInfo(ch) { group ->
                if (group != null && !group.networkName.isNullOrBlank() && !group.passphrase.isNullOrBlank()) {
                    resolved = WifiDirectCredentials(group.networkName, group.passphrase, "192.168.49.1", controlPort)
                    activeCreds = resolved
                    blackBox?.log(
                        SystemClock.elapsedRealtime(),
                        "info",
                        "transport",
                        "p2p_go_ready",
                        details = mapOf("ssid" to group.networkName, "attempt" to attempt.toString())
                    )
                    latch.countDown()
                } else if (attempt < 12) {
                    mainHandler.postDelayed({ pollGroup(attempt + 1) }, 500L)
                } else {
                    blackBox?.log(SystemClock.elapsedRealtime(), "warn", "transport", "p2p_go_info_timeout")
                    latch.countDown()
                }
            }
        }

        mgr.requestGroupInfo(ch) { existing ->
            if (existing != null && !existing.networkName.isNullOrBlank() && !existing.passphrase.isNullOrBlank()) {
                resolved = WifiDirectCredentials(existing.networkName, existing.passphrase, "192.168.49.1", controlPort)
                activeCreds = resolved
                blackBox?.log(
                    SystemClock.elapsedRealtime(),
                    "info",
                    "transport",
                    "p2p_go_reused",
                    details = mapOf("ssid" to existing.networkName)
                )
                latch.countDown()
            } else {
                activeCreds = null
                mgr.createGroup(ch, object : WifiP2pManager.ActionListener {
                    override fun onSuccess() {
                        mainHandler.postDelayed({ pollGroup(1) }, 500L)
                    }
                    override fun onFailure(reason: Int) {
                        blackBox?.log(
                            SystemClock.elapsedRealtime(),
                            "warn",
                            "transport",
                            "p2p_go_create_failed",
                            errorCode = "P2P_$reason"
                        )
                        latch.countDown()
                    }
                })
            }
        }

        runCatching { latch.await(timeoutMs, TimeUnit.MILLISECONDS) }
        return resolved ?: activeCreds
    }

    @SuppressLint("MissingPermission")
    fun tearDown() {
        val mgr = manager
        val ch = channel
        activeCreds = null
        if (mgr != null && ch != null) {
            runCatching { mgr.removeGroup(ch, null) }
        }
    }
}
