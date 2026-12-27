package dev.coval.app.usb

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Bundle
import android.os.Process
import android.os.SystemClock
import dev.coval.app.network.LivePeerRegistry
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.service.LinkForegroundService
import dev.coval.app.service.UsbHandshakeRunner
import dev.coval.app.service.UsbWakeBus
import dev.coval.core.session.BlackBoxLogger
import java.io.File

object UsbCallerUidGuard {
    private const val ROOT_UID = 0
    private const val SHELL_UID = 2000

    fun enforceShellOrSelf(callingUid: Int, selfUid: Int) {
        if (callingUid != SHELL_UID && callingUid != ROOT_UID && callingUid != selfUid) {
            throw SecurityException("Rejected unauthorized UsbBootstrapProvider caller UID=$callingUid")
        }
    }
}

class UsbBootstrapProvider : ContentProvider() {
    override fun onCreate(): Boolean {
        context?.let { AndroidTrustStore.init(it) }
        return true
    }

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        UsbCallerUidGuard.enforceShellOrSelf(Binder.getCallingUid(), Process.myUid())
        if (method == "wake_usb") {
            val port = extras?.getInt("port", 0) ?: 0
            require(port in 1..65535) { "Invalid loopback USB tunnel port: $port" }
            val nowMonoMs = SystemClock.elapsedRealtime()
            UsbWakeBus.notifyUsbTunnelReady(port, nowMonoMs)
            val fgsStarted = context?.let { LinkForegroundService.startSafely(it, usbPort = port) } ?: false
            return Bundle().apply {
                putBoolean("accepted", true)
                putBoolean("serviceStarted", fgsStarted)
                putInt("port", port)
            }
        }
        if (method == "dial_lan") {
            val host = extras?.getString("host")?.trim().orEmpty()
            val port = extras?.getInt("port", 47820) ?: 47820
            require(host.isNotEmpty() && port in 1..65535) { "Invalid LAN endpoint: $host:$port" }
            val ctx = context ?: return null
            AndroidTrustStore.init(ctx)
            val logger = BlackBoxLogger(File(ctx.filesDir, "blackbox"))
            UsbHandshakeRunner.dialLanAsync(host, port, logger)
            return Bundle().apply {
                putBoolean("accepted", true)
                putString("host", host)
                putInt("port", port)
                putInt("discoveredCount", LivePeerRegistry.snapshot().size)
            }
        }
        if (method == "list_discovered") {
            val peers = LivePeerRegistry.snapshot()
            return Bundle().apply {
                putInt("count", peers.size)
                putString("summary", peers.joinToString(";") { "${it.deviceName}@${it.hostAddress}:${it.controlPort}" })
            }
        }
        return null
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int = 0
}
