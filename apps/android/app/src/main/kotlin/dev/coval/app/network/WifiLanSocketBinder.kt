package dev.coval.app.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import dev.coval.core.media.CovalRtcNative
import dev.coval.core.transport.LanTlsClient
import jdk.net.ExtendedSocketOptions
import java.net.Socket
import java.net.StandardSocketOptions

/**
 * Binds private LAN sockets directly to the physical Wi-Fi Network (excluding TRANSPORT_VPN),
 * mirrors physical Wi-Fi local IPs + networkHandle into NDK CovalRtcNative for bypass-VPN UDP ICE,
 * and injects Android SDK kernel TCP KeepAlive (TCP_KEEPIDLE / TCP_KEEPINTERVAL / TCP_KEEPCOUNT)
 * via public Socket.setOption on Android 13+ without reflection or fd ownership transfer.
 */
object WifiLanSocketBinder {
    @Volatile
    private var installed = false

    fun install(context: Context) {
        if (installed) return
        installed = true
        val appCtx = context.applicationContext
        LanTlsClient.lanSocketBinder = { host, socket ->
            if (isPrivateLanIpv4(host)) {
                bindToPhysicalWifi(appCtx, socket)
            }
        }
        LanTlsClient.kernelKeepAliveConfigurator = { socket, idleSec, intervalSec, count ->
            configureKernelTcpKeepAlive(socket, idleSec, intervalSec, count)
        }
        syncPhysicalWifiToNative(appCtx)
        registerWifiNetworkCallback(appCtx)
    }

    internal fun syncPhysicalWifiToNative(context: Context) {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        @Suppress("DEPRECATION")
        val wifiNet = cm.allNetworks.firstOrNull { net ->
            val caps = cm.getNetworkCapabilities(net) ?: return@firstOrNull false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        } ?: return
        registerWifiLinkProperties(wifiNet.networkHandle, cm.getLinkProperties(wifiNet))
    }

    private fun registerWifiNetworkCallback(context: Context) {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching {
            cm.registerNetworkCallback(
                request,
                object : ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(network: Network) {
                        registerWifiLinkProperties(network.networkHandle, cm.getLinkProperties(network))
                    }

                    override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                        registerWifiLinkProperties(network.networkHandle, linkProperties)
                    }
                }
            )
        }
    }

    private fun registerWifiLinkProperties(networkHandle: Long, linkProperties: LinkProperties?) {
        if (networkHandle == 0L || linkProperties == null) return
        val ips = linkProperties.linkAddresses.mapNotNull { it.address?.hostAddress }
        registerWifiAddresses(networkHandle, ips)
    }

    internal fun registerWifiAddresses(
        networkHandle: Long,
        addresses: Iterable<String>,
        registrar: (String, Long) -> Unit = { ip, handle -> CovalRtcNative.nativeRegisterLocalIpNetwork(ip, handle) }
    ): Int {
        if (networkHandle == 0L) return 0
        var count = 0
        val seen = LinkedHashSet<String>()
        for (raw in addresses) {
            val clean = raw.substringBefore('%').trim()
            if (clean.isEmpty() || clean == "::1" || clean.startsWith("127.")) continue
            if (!seen.add(clean)) continue
            if (runCatching { registrar(clean, networkHandle) }.isSuccess) {
                count++
            }
        }
        return count
    }

    private fun configureKernelTcpKeepAlive(socket: Socket, idleSec: Int, intervalSec: Int, count: Int): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        return runCatching {
            socket.setOption(StandardSocketOptions.SO_KEEPALIVE, true)
            socket.setOption(ExtendedSocketOptions.TCP_KEEPIDLE, idleSec)
            socket.setOption(ExtendedSocketOptions.TCP_KEEPINTERVAL, intervalSec)
            socket.setOption(ExtendedSocketOptions.TCP_KEEPCOUNT, count)
            true
        }.getOrDefault(false)
    }

    private fun bindToPhysicalWifi(context: Context, socket: Socket) {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        @Suppress("DEPRECATION")
        val wifiNet = cm.allNetworks.firstOrNull { net ->
            val caps = cm.getNetworkCapabilities(net) ?: return@firstOrNull false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        } ?: return
        runCatching { wifiNet.bindSocket(socket) }
    }

    private fun isPrivateLanIpv4(host: String): Boolean =
        host.startsWith("192.168.") ||
            host.startsWith("10.") ||
            (host.startsWith("172.") && (host.split('.').getOrNull(1)?.toIntOrNull() in 16..31))
}
