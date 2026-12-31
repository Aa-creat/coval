package dev.coval.app.network

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.util.Base64
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.service.LinkForegroundService
import dev.coval.core.transport.DoorbellCrypto
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.abs

/**
 * Receives verified silent remote wake doorbells (FCM / UnifiedPush / Edge WakeGateDO)
 * and wakes LinkForegroundService out of zero-listener deep standby immediately.
 */
class CovalWakeDoorbellReceiver : BroadcastReceiver() {
    companion object {
        const val ACTION_REMOTE_DOORBELL_WAKE = "dev.coval.app.action.REMOTE_DOORBELL_WAKE"
        const val EXTRA_PEER_DEVICE_ID = "peer_device_id"
        const val EXTRA_E2EE_DOORBELL_B64 = "e2ee_doorbell_b64"
        private const val MAX_CLOCK_SKEW_MS = 5L * 60_000L
        private const val REPLAY_TTL_MS = 10L * 60_000L
        private val seenPayloads = ConcurrentHashMap<String, Long>()

        internal fun verifyFreshnessAndRecordReplay(
            payloadKey: String,
            decryptedUtf8: String,
            nowWallMs: Long = System.currentTimeMillis(),
            nowMonoMs: Long = SystemClock.elapsedRealtime()
        ): Boolean {
            if (!decryptedUtf8.startsWith("wake|")) return false
            val tsMs = decryptedUtf8.removePrefix("wake|").trim().toLongOrNull() ?: return false
            if (abs(nowWallMs - tsMs) > MAX_CLOCK_SKEW_MS) return false
            seenPayloads.entries.removeIf { nowMonoMs - it.value > REPLAY_TTL_MS }
            return seenPayloads.putIfAbsent(payloadKey, nowMonoMs) == null
        }
    }

    override fun onReceive(context: Context, intent: Intent?) {
        when (intent?.action) {
            LinkForegroundService.ACTION_ALARM_RECONNECT,
            LinkForegroundService.ACTION_START_LINK -> {
                LinkForegroundService.startSafely(context)
                return
            }
            ACTION_REMOTE_DOORBELL_WAKE -> Unit
            else -> return
        }
        val peerId = intent.getStringExtra(EXTRA_PEER_DEVICE_ID)?.trim().orEmpty()
        val payloadB64 = intent.getStringExtra(EXTRA_E2EE_DOORBELL_B64)?.trim().orEmpty()
        if (peerId.isEmpty() || payloadB64.isEmpty()) return

        val peer = AndroidTrustStore.loadAll(context).firstOrNull {
            it.deviceId.equals(peerId, ignoreCase = true)
        } ?: return
        val localId = runCatching { AndroidIdentityStore.loadOrCreate().deviceId }.getOrNull() ?: return
        val pairKey = WanAutoDialCoordinator.derivePairKey32OrNull(localId, peer.deviceId, context) ?: return

        val decrypted = runCatching {
            val blob = Base64.decode(payloadB64, Base64.DEFAULT)
            DoorbellCrypto.decryptDoorbell(pairKey, blob, localId.lowercase().toByteArray(StandardCharsets.UTF_8))
        }.getOrNull() ?: return

        val text = String(decrypted, StandardCharsets.UTF_8)
        if (verifyFreshnessAndRecordReplay(payloadB64, text)) {
            LinkForegroundService.startSafely(context)
        }
    }
}
