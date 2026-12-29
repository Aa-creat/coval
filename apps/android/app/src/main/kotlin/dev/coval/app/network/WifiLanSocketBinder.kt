package dev.coval.app.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import dev.coval.core.transport.LanTlsClient
import jdk.net.ExtendedSocketOptions
import java.net.Socket
import java.net.StandardSocketOptions

/**
 * Binds private LAN sockets directly to the physical Wi-Fi Network (excluding TRANSPORT_VPN)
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
