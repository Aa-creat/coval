package dev.coval.app.network

import android.content.Context
import android.os.SystemClock
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.service.AndroidPeerServer
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.LinkForegroundService
import dev.coval.app.service.UsbHandshakeRunner
import dev.coval.core.session.PowerAdaptivePolicy
import dev.coval.app.ui.EdgeRelayConfigStore
import dev.coval.core.transport.EdgeDoorbellClient
import dev.coval.core.transport.EdgeRelayWebSocketClient
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Cross-network E2EE WSS 443 relay coordinator (works through any Symmetric NAT, 5G, or proxy).
 * Automatically maintains a lightweight Hibernation-backed WebSocket relay for trusted peers
 * whenever they are not directly connected on LAN.
 */
object WanAutoDialCoordinator {
    private val executor = Executors.newCachedThreadPool()
    private val passiveStarted = AtomicBoolean(false)
    private val activeClients = ConcurrentHashMap<String, EdgeRelayWebSocketClient>()
    private val activeSenders = ConcurrentHashMap<String, (String) -> Unit>()
    private val confirmedPeers = ConcurrentHashMap.newKeySet<String>()
    private val guardLock = Object()
    private var stateVersion: Long = 0L

    fun notifyStateChanged() { synchronized(guardLock) { stateVersion++; guardLock.notifyAll() } }

    fun isWanConnected(peerId: String): Boolean =
        confirmedPeers.contains(peerId) && activeClients[peerId]?.isOpen == true

    fun closeRelay(peerId: String) {
        confirmedPeers.remove(peerId)
        activeClients.remove(peerId)?.close()
        notifyStateChanged()
    }

    fun closeAllRelays() {
        activeClients.keys.toList().forEach { closeRelay(it) }
        notifyStateChanged()
    }

    fun derivePairKey32(localDeviceId: String, remoteDeviceId: String): ByteArray {
        val (a, b) = if (localDeviceId <= remoteDeviceId) localDeviceId to remoteDeviceId else remoteDeviceId to localDeviceId
        return MessageDigest.getInstance("SHA-256").digest("coval-pair-v5|$a|$b".toByteArray(Charsets.UTF_8))
    }

    private fun clientPfx(context: Context): File? =
        EdgeDoorbellClient.resolveClientCertFile(context.filesDir)

    fun startPassiveOfferPolling(context: Context) {
        if (!passiveStarted.compareAndSet(false, true)) return
        val appCtx = context.applicationContext
        Thread({
            var retryTicks = 0
            while (true) {
                val versionBeforeEval = synchronized(guardLock) { stateVersion }
                var waitMs = PowerAdaptivePolicy.WAN_PARK_INDEFINITELY_MS
                runCatching {
                    val cfg = EdgeRelayConfigStore.load(appCtx)
                    val hasCfg = cfg.baseUrl.isNotBlank()
                    val trusted = if (hasCfg) AndroidTrustStore.loadAll(appCtx) else emptyList()
                    var allOnLan = true
                    var anyWanOpen = false
                    val deepStandby = LinkForegroundService.isDeepStandby
                    if (hasCfg && !deepStandby) {
                        for (p in trusted) {
                            val hasLan = UsbHandshakeRunner.hasActiveClient(p.deviceId) || AndroidPeerServer.hasActiveInbound(p.deviceId)
                            if (hasLan) {
                                if (activeClients.containsKey(p.deviceId)) closeRelay(p.deviceId)
                            } else if (!UsbHandshakeRunner.isUserDisconnected(p.deviceId)) {
                                allOnLan = false
                                val existing = activeClients[p.deviceId]
                                if (existing == null || !existing.isOpen) {
                                    ensureRelayConnectedAsync(appCtx, p.deviceId, p.deviceName)
                                } else {
                                    anyWanOpen = true
                                    val wsOk = existing.sendWsPing()
                                    val ping = JSONObject().apply {
                                        put("v", 5); put("id", "wan-ping-${System.nanoTime()}")
                                        put("monoMs", SystemClock.elapsedRealtime()); put("type", "ping")
                                        put("payload", JSONObject().put("origin", "android-wan"))
                                    }.toString()
                                    if (!wsOk || !existing.sendPlaintext(ping)) existing.close()
                                }
                            }
                        }
                    }
                    retryTicks = if (anyWanOpen || allOnLan || !hasCfg) 0 else retryTicks + 1
                    waitMs = PowerAdaptivePolicy.wanGuardWaitMs(hasCfg, allOnLan, anyWanOpen, LinkForegroundService.isScreenInteractive, retryTicks, deepStandby)
                }
                synchronized(guardLock) {
                    if (stateVersion == versionBeforeEval) {
                        runCatching { if (waitMs <= 0L) guardLock.wait() else guardLock.wait(waitMs) }
                    }
                }
            }
        }, "CovalWanRelayGuard").apply { isDaemon = true; start() }
    }

    fun pollIncomingOfferAsync(context: Context, peerId: String) {
        val peerName = AndroidTrustStore.loadAll(context).firstOrNull { it.deviceId == peerId }?.deviceName ?: "跨网设备"
        ensureRelayConnectedAsync(context, peerId, peerName)
    }

    fun tryStartWanOfferAsync(
        context: Context,
        peerId: String,
        iceServers: Array<String> = emptyArray(),
        onStatus: (String) -> Unit = {}
    ) {
        val peerName = AndroidTrustStore.loadAll(context).firstOrNull { it.deviceId == peerId }?.deviceName ?: "跨网设备"
        onStatus("正在通过跨网加密通道连接「$peerName」…")
        ensureRelayConnectedAsync(context, peerId, peerName)
    }

    private fun ensureRelayConnectedAsync(context: Context, peerId: String, peerName: String) {
        val cfg = EdgeRelayConfigStore.load(context)
        if (cfg.baseUrl.isBlank()) return
        if (activeClients[peerId]?.isOpen == true) return
        val appCtx = context.applicationContext
        executor.execute {
            if (activeClients[peerId]?.isOpen == true) return@execute
            val localId = runCatching { AndroidIdentityStore.loadOrCreate().deviceId }.getOrNull() ?: return@execute
            val pairKey = derivePairKey32(localId, peerId)
            val roomId = EdgeRelayWebSocketClient.deriveRoomId(pairKey)
            val pfx = clientPfx(appCtx)
            lateinit var client: EdgeRelayWebSocketClient
            val senderFn: (String) -> Unit = { json -> client.sendPlaintext(json) }
            client = EdgeRelayWebSocketClient(
                baseUrl = cfg.baseUrl,
                roomId = roomId,
                pairKey32 = pairKey,
                bearerToken = cfg.issueToken.takeIf { it.isNotBlank() },
                clientPfxFile = pfx,
                onPlaintextMessage = { json ->
                    runCatching {
                        if (!dev.coval.app.security.AndroidTrustStore.isTrusted(appCtx, peerId)) {
                            activeClients.remove(peerId, client)
                            client.close()
                            return@runCatching
                        }
                        val env = JSONObject(json)
                        val type = env.optString("type")
                        confirmedPeers.add(peerId)
                        if (activeSenders.putIfAbsent(peerId, senderFn) == null) {
                            AndroidSynergyHub.registerSender(peerId, senderFn)
                        }
                        if (!UsbHandshakeRunner.hasActiveClient(peerId) && !AndroidPeerServer.hasActiveInbound(peerId)) {
                            LivePeerRegistry.markConnected(peerId, "已跨网连接「$peerName」", linkKind = "跨网直连")
                        }
                        if (type == "ping") {
                            val pong = JSONObject().apply {
                                put("v", 5)
                                put("id", "wan-pong-${System.nanoTime()}")
                                put("replyTo", env.optString("id"))
                                put("monoMs", SystemClock.elapsedRealtime())
                                put("type", "pong")
                                put("payload", JSONObject().put("origin", "android-wan"))
                            }.toString()
                            senderFn(pong)
                        } else if (type != "pong") {
                            AndroidSynergyHub.handleIncomingControl(peerId, peerName, env, senderFn)
                        }
                    }
                },
                onClosed = {
                    val wasConfirmed = confirmedPeers.remove(peerId)
                    activeClients.remove(peerId, client)
                    activeSenders.remove(peerId)?.let { old -> AndroidSynergyHub.unregisterSender(peerId, old) }
                    if (wasConfirmed && !UsbHandshakeRunner.hasActiveClient(peerId) && !AndroidPeerServer.hasActiveInbound(peerId)) {
                        LivePeerRegistry.markDisconnected(peerId)
                    }
                    notifyStateChanged()
                },
                onError = { err ->
                    android.util.Log.w("CovalWanRelay", "relay error peer=${peerId.take(8)}: $err")
                }
            )
            if (activeClients.putIfAbsent(peerId, client) != null) return@execute
            client.connectAndRunBlocking()
        }
    }
}
