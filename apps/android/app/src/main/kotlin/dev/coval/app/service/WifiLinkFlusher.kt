package dev.coval.app.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.SystemClock
import dev.coval.app.network.LivePeerRegistry
import dev.coval.app.network.WanAutoDialCoordinator
import dev.coval.core.session.BlackBoxLogger
import java.net.Inet4Address

/**
 * When this device's own Wi-Fi client network is lost or its IPv4 changes, every existing LAN socket is
 * dead even though TCP has not noticed yet. Flush them immediately so the UI does not show a stale
 * "connected" state and the cross-network relay guard can take over without waiting minutes.
 */
object WifiLinkFlusher {
    @Volatile private var callback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var lastIp: String? = null

    fun register(context: Context, blackBox: BlackBoxLogger, onFlushed: (String) -> Unit) {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        unregister(context)
        val request = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                val ip = linkProperties.linkAddresses.map { it.address }
                    .filterIsInstance<Inet4Address>().firstOrNull { !it.isLoopbackAddress }?.hostAddress ?: return
                val prev = lastIp
                lastIp = ip
                if (prev != null && prev != ip) flush("wifi_ip_changed", blackBox, onFlushed)
            }

            override fun onLost(network: Network) {
                lastIp = null
                flush("wifi_lost", blackBox, onFlushed)
            }
        }
        if (runCatching { cm.registerNetworkCallback(request, cb) }.isSuccess) callback = cb
    }

    fun unregister(context: Context) {
        val cb = callback ?: return
        callback = null
        runCatching { context.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
    }

    private fun flush(reason: String, blackBox: BlackBoxLogger, onFlushed: (String) -> Unit) {
        UsbHandshakeRunner.closeAllLanLinks()
        AndroidPeerServer.closeAllInbound()
        LivePeerRegistry.connectedSnapshot()
            .filterNot { WanAutoDialCoordinator.isWanConnected(it) }
            .forEach { LivePeerRegistry.markDisconnected(it) }
        blackBox.log(SystemClock.elapsedRealtime(), "warn", "transport", "lan_links_flushed", details = mapOf("reason" to reason))
        onFlushed(reason)
    }
}
