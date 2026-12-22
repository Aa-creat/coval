package dev.coval.app.usb

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Bundle
import android.os.Process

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
    override fun onCreate(): Boolean = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        UsbCallerUidGuard.enforceShellOrSelf(Binder.getCallingUid(), Process.myUid())
        if (method == "wake_usb") {
            val port = extras?.getInt("port", 0) ?: 0
            require(port in 1..65535) { "Invalid loopback USB tunnel port: $port" }
            // Phase 1 notifies PeerManager single reconnect loop to dial 127.0.0.1:port with mTLS verification.
            return Bundle().apply { putBoolean("accepted", true) }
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
