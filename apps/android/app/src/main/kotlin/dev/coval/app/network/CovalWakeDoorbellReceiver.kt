package dev.coval.app.network

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Base64
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.service.LinkForegroundService
import dev.coval.core.transport.DoorbellCrypto
import java.nio.charset.StandardCharsets

/**
 * Receives verified silent remote wake doorbells (FCM / UnifiedPush / Edge WakeGateDO)
 * and wakes LinkForegroundService out of zero-listener deep standby immediately.
 */
class CovalWakeDoorbellReceiver : BroadcastReceiver() {
    companion object {
        const val ACTION_REMOTE_DOORBELL_WAKE = "dev.coval.app.action.REMOTE_DOORBELL_WAKE"
        const val EXTRA_PEER_DEVICE_ID = "peer_device_id"
        const val EXTRA_E2EE_DOORBELL_B64 = "e2ee_doorbell_b64"
    }

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_REMOTE_DOORBELL_WAKE) return
        val peerId = intent.getStringExtra(EXTRA_PEER_DEVICE_ID)?.trim().orEmpty()
        val payloadB64 = intent.getStringExtra(EXTRA_E2EE_DOORBELL_B64)?.trim().orEmpty()
        if (peerId.isEmpty() || payloadB64.isEmpty()) return

        val peer = AndroidTrustStore.loadAll(context).firstOrNull {
            it.deviceId.equals(peerId, ignoreCase = true)
        } ?: return
        val localId = runCatching { AndroidIdentityStore.loadOrCreate().deviceId }.getOrNull() ?: return
        val pairKey = WanAutoDialCoordinator.derivePairKey32(localId, peer.deviceId)

        val decrypted = runCatching {
            val blob = Base64.decode(payloadB64, Base64.DEFAULT)
            DoorbellCrypto.decryptDoorbell(pairKey, blob, localId.lowercase().toByteArray(StandardCharsets.UTF_8))
        }.getOrNull() ?: return

        if (decrypted.isNotEmpty()) {
            LinkForegroundService.startSafely(context)
        }
    }
}
