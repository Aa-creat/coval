package dev.coval.app.security

import android.content.Context
import android.os.Build
import android.provider.Settings

object AndroidDeviceInfo {
    @Volatile
    private var cachedContext: Context? = null

    fun init(context: Context) {
        cachedContext = context.applicationContext
    }

    fun getDeviceName(context: Context? = cachedContext): String {
        val ctx = context ?: cachedContext
        if (ctx != null) {
            val cr = ctx.contentResolver
            val candidates = listOfNotNull(
                runCatching { Settings.Global.getString(cr, Settings.Global.DEVICE_NAME) }.getOrNull(),
                runCatching { Settings.Secure.getString(cr, "bluetooth_name") }.getOrNull(),
                runCatching { Settings.System.getString(cr, "bluetooth_name") }.getOrNull()
            )
            val chosen = candidates.firstOrNull { it.isNotBlank() }
            if (chosen != null) return chosen.trim()
        }
        return Build.MODEL ?: "Android"
    }

    fun getPlatformTag(context: Context? = cachedContext): String {
        val ctx = context ?: cachedContext ?: return "android"
        return if (ctx.resources.configuration.smallestScreenWidthDp >= 600) "tablet" else "android"
    }
}
