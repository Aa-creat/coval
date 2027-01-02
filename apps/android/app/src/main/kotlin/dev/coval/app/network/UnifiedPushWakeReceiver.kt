package dev.coval.app.network

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Local persistence for the active UnifiedPush distributor and HTTPS push endpoint.
 * Stores only the opaque distributor push URL (never device private keys or pair secrets).
 */
object UnifiedPushRegistrationStore {
    private const val PREFS_NAME = "coval_unifiedpush_v1"
    private const val KEY_ENDPOINT = "endpoint"
    private const val KEY_DISTRIBUTOR = "distributor_pkg"
    private const val KEY_TOKEN = "instance_token"
    private const val KEY_LAST_ERROR = "last_error"

    fun getOrCreateToken(context: Context): String {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val existing = prefs.getString(KEY_TOKEN, null)?.trim()
        if (!existing.isNullOrEmpty() && existing != UnifiedPushProtocol.DEFAULT_INSTANCE_TOKEN) {
            return existing
        }
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        val token = bytes.joinToString(separator = "") { "%02x".format(it) }
        prefs.edit().putString(KEY_TOKEN, token).apply()
        return token
    }

    fun getEndpoint(context: Context): String? =
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_ENDPOINT, null)
            ?.trim()
            ?.takeIf { UnifiedPushProtocol.isValidHttpsPushEndpoint(it) }

    fun getDistributorPackage(context: Context): String? =
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_DISTRIBUTOR, null)
            ?.trim()
            ?.takeIf { it.isNotEmpty() }

    fun saveEndpoint(context: Context, endpoint: String) {
        if (!UnifiedPushProtocol.isValidHttpsPushEndpoint(endpoint)) return
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_ENDPOINT, endpoint.trim())
            .remove(KEY_LAST_ERROR)
            .apply()
    }

    fun saveDistributorPackage(context: Context, distributorPkg: String) {
        val trimmed = distributorPkg.trim()
        if (trimmed.isEmpty()) return
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_DISTRIBUTOR, trimmed)
            .apply()
    }

    fun clearEndpoint(context: Context, errorReason: String? = null) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_ENDPOINT)
            .apply {
                if (!errorReason.isNullOrBlank()) {
                    putString(KEY_LAST_ERROR, errorReason.take(128))
                }
            }
            .apply()
    }
}

/**
 * Discovers installed UnifiedPush distributors (e.g. ntfy, NextPush, Sunup) and sends
 * standard UnifiedPush REGISTER / UNREGISTER broadcasts without Google Play Services.
 */
object UnifiedPushConnectorHelper {
    fun listInstalledDistributors(context: Context): List<String> {
        val intent = Intent(UnifiedPushProtocol.ACTION_DISTRIBUTOR_REGISTER)
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.queryBroadcastReceivers(
                intent,
                PackageManager.ResolveInfoFlags.of(0L),
            )
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.queryBroadcastReceivers(intent, 0)
        }
        return resolved
            .mapNotNull { it.activityInfo?.packageName?.trim() }
            .filter { it.isNotEmpty() && it != context.packageName }
            .distinct()
            .sorted()
    }

    fun registerWithDistributor(context: Context, distributorPkg: String): Boolean {
        val trimmedPkg = distributorPkg.trim()
        if (trimmedPkg.isEmpty()) return false
        val appCtx = context.applicationContext
        val token = UnifiedPushRegistrationStore.getOrCreateToken(appCtx)
        UnifiedPushRegistrationStore.saveDistributorPackage(appCtx, trimmedPkg)

        val piFlags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val verifyPi = PendingIntent.getBroadcast(
            appCtx,
            0,
            Intent(appCtx, UnifiedPushWakeReceiver::class.java),
            piFlags,
        )

        val registerIntent = Intent(UnifiedPushProtocol.ACTION_DISTRIBUTOR_REGISTER).apply {
            `package` = trimmedPkg
            putExtra(UnifiedPushProtocol.EXTRA_TOKEN, token)
            putExtra(UnifiedPushProtocol.EXTRA_APPLICATION, appCtx.packageName)
            putExtra(UnifiedPushProtocol.EXTRA_PI, verifyPi)
        }
        appCtx.sendBroadcast(registerIntent)
        return true
    }

    fun unregister(context: Context): Boolean {
        val appCtx = context.applicationContext
        val distributorPkg = UnifiedPushRegistrationStore.getDistributorPackage(appCtx) ?: return false
        val token = UnifiedPushRegistrationStore.getOrCreateToken(appCtx)
        val unregisterIntent = Intent(UnifiedPushProtocol.ACTION_DISTRIBUTOR_UNREGISTER).apply {
            `package` = distributorPkg
            putExtra(UnifiedPushProtocol.EXTRA_TOKEN, token)
        }
        appCtx.sendBroadcast(unregisterIntent)
        UnifiedPushRegistrationStore.clearEndpoint(appCtx)
        return true
    }
}

/**
 * Standard UnifiedPush connector receiver (zero Google Play / Firebase dependency).
 * Accepts distributor callbacks (`NEW_ENDPOINT`, `REGISTRATION_FAILED`, `UNREGISTERED`, `MESSAGE`)
 * and forwards verified E2EE `coval_wake_v5` payloads directly to [CovalWakeDoorbellReceiver]
 * to wake [dev.coval.app.service.LinkForegroundService] out of deep standby (#115 P1-7).
 */
class UnifiedPushWakeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val expectedToken = UnifiedPushRegistrationStore.getOrCreateToken(context)
        val incomingToken = intent.getStringExtra(UnifiedPushProtocol.EXTRA_TOKEN)?.trim()
        if (incomingToken.isNullOrEmpty() ||
            !MessageDigest.isEqual(
                incomingToken.toByteArray(StandardCharsets.UTF_8),
                expectedToken.toByteArray(StandardCharsets.UTF_8),
            )
        ) {
            return
        }

        when (action) {
            UnifiedPushProtocol.ACTION_NEW_ENDPOINT -> {
                val endpoint = intent.getStringExtra(UnifiedPushProtocol.EXTRA_ENDPOINT)?.trim().orEmpty()
                if (UnifiedPushProtocol.isValidHttpsPushEndpoint(endpoint)) {
                    UnifiedPushRegistrationStore.saveEndpoint(context, endpoint)
                }
            }
            UnifiedPushProtocol.ACTION_REGISTRATION_FAILED -> {
                val reason = intent.getStringExtra(UnifiedPushProtocol.EXTRA_REASON)
                UnifiedPushRegistrationStore.clearEndpoint(context, reason ?: "registration_failed")
            }
            UnifiedPushProtocol.ACTION_UNREGISTERED -> {
                UnifiedPushRegistrationStore.clearEndpoint(context, "unregistered")
            }
            UnifiedPushProtocol.ACTION_MESSAGE -> {
                val rawBytes = intent.getByteArrayExtra(UnifiedPushProtocol.EXTRA_BYTES_MESSAGE)
                    ?: intent.getStringExtra(UnifiedPushProtocol.EXTRA_MESSAGE)
                        ?.toByteArray(StandardCharsets.UTF_8)
                    ?: return
                val parsed = UnifiedPushProtocol.parseIncomingWakeMessage(rawBytes) ?: return
                CovalWakeDoorbellReceiver.handleIncomingDoorbell(
                    context = context,
                    explicitPeerId = parsed.peerDeviceId,
                    payloadB64 = parsed.e2eeDoorbellB64,
                )
            }
        }
    }
}
