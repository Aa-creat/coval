package dev.coval.app.service

import android.content.Context
import android.os.SystemClock
import dev.coval.app.network.LivePeerRegistry
import dev.coval.app.network.PendingSasPrompt
import dev.coval.app.network.WanAutoDialCoordinator
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.security.TrustedPeer
import dev.coval.core.transport.LanTlsClient
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Coordinates non-blocking bidirectional SAS pairing confirmation (spec §2.1)
 * and remote unpair revocation (P0-5) across both outbound and inbound mTLS links.
 * Trust and the 32-byte HKDF pairSecretHex are persisted ONLY after BOTH sides confirm.
 */
object AndroidSasCoordinator {
    const val SAS_WAIT_TIMEOUT_MS = 60_000

    class PendingAndroidSas(
        val peerId: String,
        val peerName: String,
        val platform: String,
        val host: String,
        val port: Int,
        val sasCode: String,
        val pairSecretHex: String,
        val client: LanTlsClient,
        val isInbound: Boolean,
        val onFinalized: () -> Unit,
        var localConfirmSending: Boolean = false,
        var localConfirmed: Boolean = false,
        var remoteConfirmed: Boolean = false,
        var finalized: Boolean = false,
        val closed: AtomicBoolean = AtomicBoolean(false)
    )

    private val pendingSas = ConcurrentHashMap<String, PendingAndroidSas>()

    fun registerPending(entry: PendingAndroidSas) {
        pendingSas.put(entry.peerId, entry)?.let { old ->
            synchronized(old) { old.closed.set(true) }
        }
        LivePeerRegistry.showSasPrompt(
            PendingSasPrompt(
                peerDeviceId = entry.peerId,
                peerName = entry.peerName,
                platform = entry.platform,
                hostAddress = entry.host,
                controlPort = entry.port,
                sasCode = entry.sasCode,
                pairSecretHex = entry.pairSecretHex
            )
        )
        AndroidTrustStore.appContextOrNull()?.let { ctx ->
            dev.coval.app.network.IncomingQuickPairNotifier.notifySasIfBackground(ctx, entry.peerName, entry.sasCode)
        }
    }

    fun hasPending(peerId: String): Boolean = pendingSas.containsKey(peerId)

    fun clearPending(peerId: String, client: LanTlsClient? = null) {
        val current = pendingSas[peerId] ?: return
        if (client != null && current.client !== client) return
        if (pendingSas.remove(peerId, current)) {
            synchronized(current) { current.closed.set(true) }
            if (LivePeerRegistry.pendingSas?.peerDeviceId == peerId) {
                LivePeerRegistry.clearSasPrompt()
                AndroidTrustStore.appContextOrNull()?.let { dev.coval.app.network.IncomingQuickPairNotifier.cancelSas(it) }
            }
        }
    }

    fun closeAllPending() {
        val all = pendingSas.values.toList()
        pendingSas.clear()
        all.forEach { entry ->
            synchronized(entry) { entry.closed.set(true) }
            runCatching { entry.client.close() }
        }
    }

    /** Returns true if mutual confirmation is already complete and trust has been persisted. */
    fun confirmLocal(context: Context, peerId: String, sasCode: String): Boolean {
        val entry = pendingSas[peerId] ?: return false
        var shouldSend = false
        synchronized(entry) {
            if (entry.closed.get() || entry.sasCode != sasCode) return false
            if (entry.finalized) return true
            if (!entry.localConfirmed && !entry.localConfirmSending) {
                entry.localConfirmSending = true
                shouldSend = true
            }
        }
        LivePeerRegistry.clearSasPrompt()
        dev.coval.app.network.IncomingQuickPairNotifier.cancelSas(context)
        LivePeerRegistry.updatePairingState("已确认，等待对方确认「${entry.peerName}」")
        if (shouldSend) {
            val appCtx = context.applicationContext
            Thread({
                val sendResult = runCatching {
                    entry.client.sendControlJson(
                        buildFrame("pairing_confirm", JSONObject().put("sasCode", sasCode))
                    )
                }
                if (sendResult.isFailure) {
                    synchronized(entry) { entry.localConfirmSending = false }
                    clearPending(peerId, entry.client)
                    runCatching { entry.client.close() }
                    return@Thread
                }
                var shouldFinalize = false
                synchronized(entry) {
                    entry.localConfirmSending = false
                    if (entry.closed.get()) return@Thread
                    entry.localConfirmed = true
                    shouldFinalize = entry.remoteConfirmed && !entry.finalized
                }
                if (shouldFinalize) {
                    finalizeMutualTrust(appCtx, entry)
                }
            }, "coval-sas-confirm").apply { isDaemon = true; start() }
        }
        return false
    }

    /** Returns true if the remote SAS matched the pending session; false on mismatch or missing session. */
    fun onRemoteConfirm(context: Context, peerId: String, remoteSasCode: String): Boolean {
        val entry = pendingSas[peerId] ?: return false
        var shouldFinalize = false
        synchronized(entry) {
            if (entry.closed.get() || entry.sasCode != remoteSasCode) return false
            entry.remoteConfirmed = true
            shouldFinalize = entry.localConfirmed && entry.remoteConfirmed && !entry.finalized
        }
        if (shouldFinalize) {
            finalizeMutualTrust(context, entry)
        }
        return true
    }

    fun rejectLocal(peerId: String, reason: String = "user_rejected") {
        val entry = pendingSas.remove(peerId)
        if (LivePeerRegistry.pendingSas?.peerDeviceId == peerId) {
            LivePeerRegistry.clearSasPrompt()
        }
        if (entry == null) return
        synchronized(entry) { entry.closed.set(true) }
        Thread({
            runCatching {
                entry.client.sendControlJson(
                    buildFrame("pairing_reject", JSONObject().put("reason", reason))
                )
            }
            runCatching { entry.client.close() }
        }, "coval-sas-reject").apply { isDaemon = true; start() }
    }

    fun onRemoteReject(peerId: String) {
        val entry = pendingSas.remove(peerId)
        if (entry != null) {
            synchronized(entry) { entry.closed.set(true) }
        }
        if (LivePeerRegistry.pendingSas?.peerDeviceId == peerId) {
            LivePeerRegistry.clearSasPrompt()
        }
        LivePeerRegistry.updatePairingState("对方已取消配对")
    }

    fun handleRemoteUnpair(context: Context, peerId: String) {
        clearPending(peerId)
        UsbHandshakeRunner.markRemoteDisconnected(peerId)
        UsbHandshakeRunner.closeOutboundSilently(peerId)
        AndroidPeerServer.disconnectInbound(peerId, sendDisconnectFrame = false)
        AndroidTrustStore.revoke(context, peerId)
        WanAutoDialCoordinator.closeRelay(peerId)
        LivePeerRegistry.markDisconnected(peerId)
    }

    private fun finalizeMutualTrust(context: Context, entry: PendingAndroidSas) {
        synchronized(entry) {
            if (entry.finalized || entry.closed.get()) return
            entry.finalized = true
        }
        pendingSas.remove(entry.peerId, entry)
        AndroidTrustStore.clearRevoked(context, entry.peerId)
        AndroidTrustStore.saveOrUpdate(
            context,
            TrustedPeer(
                deviceId = entry.peerId,
                deviceName = entry.peerName,
                platform = entry.platform,
                lastHostAddress = entry.host,
                controlPort = entry.port,
                pairSecretHex = entry.pairSecretHex
            )
        )
        runCatching { entry.onFinalized() }
        LivePeerRegistry.markConnected(entry.peerId, "已连接「${entry.peerName}」", linkKind = "Wi-Fi")
    }

    private fun buildFrame(type: String, payload: JSONObject): String =
        JSONObject().apply {
            put("v", 5)
            put("id", "sas-${SystemClock.elapsedRealtime()}")
            put("monoMs", SystemClock.elapsedRealtime())
            put("type", type)
            put("payload", payload)
        }.toString()
}
