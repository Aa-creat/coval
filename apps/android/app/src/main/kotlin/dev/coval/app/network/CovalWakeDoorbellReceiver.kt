package dev.coval.app.network

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.service.LinkForegroundService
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

        /**
         * Decrypts and verifies an incoming E2EE wake doorbell payload (with optional explicit
         * [explicitPeerId], or zero-metadata multi-peer matching when omitted) and starts
         * [LinkForegroundService] on a verified fresh non-replayed wake frame.
         */
        internal fun handleIncomingDoorbell(
            context: Context,
            explicitPeerId: String?,
            payloadB64: String,
        ): Boolean {
            val trimmedPayload = payloadB64.trim()
            if (trimmedPayload.isEmpty()) return false

            val localId = runCatching { AndroidIdentityStore.loadOrCreate().deviceId }.getOrNull() ?: return false
            val trustedPeers = AndroidTrustStore.loadAll(context)
            if (trustedPeers.isEmpty()) return false

            val trimmedExplicitPeerId = explicitPeerId?.trim()?.takeIf { it.isNotEmpty() }
            val filteredPeers = if (trimmedExplicitPeerId != null) {
                trustedPeers.filter { it.deviceId.equals(trimmedExplicitPeerId, ignoreCase = true) }
            } else {
                trustedPeers
            }
            if (filteredPeers.isEmpty()) return false

            val candidateKeys = LinkedHashMap<String, ByteArray>(filteredPeers.size)
            for (peer in filteredPeers) {
                val key = WanAutoDialCoordinator.derivePairKey32OrNull(localId, peer.deviceId, context)
                if (key != null && key.size == 32) {
                    candidateKeys[peer.deviceId] = key
                }
            }
            if (candidateKeys.isEmpty()) return false

            val matched = UnifiedPushProtocol.matchAndDecryptDoorbell(
                localDeviceId = localId,
                e2eeDoorbellB64 = trimmedPayload,
                candidatePeerKeys = candidateKeys,
                explicitPeerId = explicitPeerId,
            ) ?: return false

            if (verifyFreshnessAndRecordReplay(trimmedPayload, matched.decryptedUtf8)) {
                LinkForegroundService.startSafely(context)
                return true
            }
            return false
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
        val peerId = intent.getStringExtra(EXTRA_PEER_DEVICE_ID)?.trim()?.takeIf { it.isNotEmpty() }
        val payloadB64 = intent.getStringExtra(EXTRA_E2EE_DOORBELL_B64)?.trim().orEmpty()
        if (payloadB64.isEmpty()) return

        handleIncomingDoorbell(context, peerId, payloadB64)
    }
}
