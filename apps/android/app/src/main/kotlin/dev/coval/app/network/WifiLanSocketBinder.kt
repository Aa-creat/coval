package dev.coval.app.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import dev.coval.core.transport.LanTlsClient
import java.net.Socket

/**
 * Binds private LAN sockets directly to the physical Wi-Fi Network (excluding TRANSPORT_VPN)
 * and injects Android SDK kernel TCP KeepAlive (TCP_KEEPIDLE / TCP_KEEPINTVL / TCP_KEEPCNT)
 * without reflection so core-transport stays pure JVM.
 */
object WifiLanSocketBinder {
    private const val TCP_KEEPIDLE = 4
    private const val TCP_KEEPINTVL = 5
    private const val TCP_KEEPCNT = 6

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

    private fun configureKernelTcpKeepAlive(socket: Socket, idleSec: Int, intervalSec: Int, count: Int): Boolean =
        runCatching {
            ParcelFileDescriptor.fromSocket(socket).use { pfd ->
                val fd = pfd.fileDescriptor
                Os.setsockoptInt(fd, OsConstants.SOL_SOCKET, OsConstants.SO_KEEPALIVE, 1)
                Os.setsockoptInt(fd, OsConstants.IPPROTO_TCP, TCP_KEEPIDLE, idleSec)
                Os.setsockoptInt(fd, OsConstants.IPPROTO_TCP, TCP_KEEPINTVL, intervalSec)
                Os.setsockoptInt(fd, OsConstants.IPPROTO_TCP, TCP_KEEPCNT, count)
                true
            }
        }.getOrDefault(false)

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
