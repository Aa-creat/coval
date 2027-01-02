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
import dev.coval.core.transport.WanBackoffScheduler
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Cross-network coordinator: prefers P2P WebRTC DataChannel (via SignalBoxDO ICE/STUN/TURN
 * with WanBackoffScheduler 32 KiB backoff), seamlessly falling back to E2EE WSS 443 relay
 * (works through any Symmetric NAT, 5G, or proxy) whenever native WebRTC is unavailable or
 * ICE fails. Automatically yields back to LAN when the same Wi-Fi returns.
 */
object WanAutoDialCoordinator {
    private val executor = Executors.newCachedThreadPool()
    private val passiveStarted = AtomicBoolean(false)
    private val activeP2pSessions = ConcurrentHashMap<String, WanWebRtcSession>()
    private val activeClients = ConcurrentHashMap<String, EdgeRelayWebSocketClient>()
    private val activeSenders = ConcurrentHashMap<String, (String) -> Unit>()
    private val confirmedPeers = ConcurrentHashMap.newKeySet<String>()
    private val p2pInFlight = ConcurrentHashMap.newKeySet<String>()
    private val p2pDialPolicy = WanP2pDialPolicy()
    private val guardLock = Object()
    private var stateVersion: Long = 0L

    val backoffScheduler = WanBackoffScheduler()

    fun setMediaActive(active: Boolean) = backoffScheduler.setMediaActive(active)
    fun updateRtt(srttMs: Double, minRttMs: Double) = backoffScheduler.updateRtt(srttMs, minRttMs)

    fun notifyStateChanged() { synchronized(guardLock) { stateVersion++; guardLock.notifyAll() } }

    fun isP2pConnected(peerId: String): Boolean =
        activeP2pSessions[peerId]?.isOpen == true

    fun isWanConnected(peerId: String): Boolean =
        isP2pConnected(peerId) || (confirmedPeers.contains(peerId) && activeClients[peerId]?.isOpen == true)

    private fun markWanRelayOnline(peerId: String, peerName: String, senderFn: (String) -> Unit) {
        confirmedPeers.add(peerId)
        if (activeSenders.putIfAbsent(peerId, senderFn) == null) {
            AndroidSynergyHub.registerSender(peerId, senderFn)
        }
        if (!UsbHandshakeRunner.hasActiveClient(peerId) && !AndroidPeerServer.hasActiveInbound(peerId)) {
            LivePeerRegistry.markConnected(peerId, "已跨网连接「$peerName」", linkKind = "跨网直连")
        }
    }

    fun closeRelay(peerId: String) {
        confirmedPeers.remove(peerId)
        p2pDialPolicy.resetPeer(peerId)
        activeP2pSessions.remove(peerId)?.close()
        activeClients.remove(peerId)?.close()
        notifyStateChanged()
    }

    fun sendControlAndCloseRelay(peerId: String, frameType: String, reason: String) {
        val p2p = activeP2pSessions[peerId]
        val client = activeClients[peerId]
        if (p2p == null && client == null) {
            closeRelay(peerId)
            return
        }
        val frameJson = dev.coval.core.transport.WanSessionControlPolicy.buildPeerControlEnvelopeJson(
            frameType = frameType,
            reason = reason,
            monoMs = SystemClock.elapsedRealtime()
        )
        executor.execute {
            runCatching { p2p?.sendControl(frameJson) }
            runCatching { client?.sendPlaintext(frameJson) }
            closeRelay(peerId)
        }
    }

    fun closeAllRelays() {
        p2pDialPolicy.resetAll()
        (activeP2pSessions.keys + activeClients.keys).distinct().forEach { closeRelay(it) }
        notifyStateChanged()
    }

    fun derivePairKey32OrNull(localDeviceId: String, remoteDeviceId: String, context: Context? = null): ByteArray? {
        val secret32 = context?.let { AndroidTrustStore.getPairSecret(it, remoteDeviceId) } ?: return null
        return derivePairKeyFromSecret(localDeviceId, remoteDeviceId, secret32)
    }

    internal fun derivePairKeyFromSecret(localDeviceId: String, remoteDeviceId: String, secret32: ByteArray?): ByteArray? {
        if (secret32 == null || secret32.size != 32) return null
        val (a, b) = if (localDeviceId <= remoteDeviceId) localDeviceId to remoteDeviceId else remoteDeviceId to localDeviceId
        val salt = MessageDigest.getInstance("SHA-256").digest("coval-pair-v5|$a|$b".toByteArray(Charsets.UTF_8))
        val prk = javax.crypto.Mac.getInstance("HmacSHA256").apply {
            init(javax.crypto.spec.SecretKeySpec(salt, "HmacSHA256"))
        }.doFinal(secret32)
        return javax.crypto.Mac.getInstance("HmacSHA256").apply {
            init(javax.crypto.spec.SecretKeySpec(prk, "HmacSHA256"))
            update("coval-wan-key-v5".toByteArray(Charsets.UTF_8))
            update(1.toByte())
        }.doFinal()
    }

    private fun clientPfx(context: Context): File? =
        EdgeDoorbellClient.resolveClientCertFile(context.filesDir)

    fun stopPassiveOfferPolling() {
        if (passiveStarted.compareAndSet(true, false)) {
            notifyStateChanged()
        }
    }

    fun startPassiveOfferPolling(context: Context) {
        if (!passiveStarted.compareAndSet(false, true)) return
        val appCtx = context.applicationContext
        Thread({
            var retryTicks = 0
            while (passiveStarted.get()) {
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
                        val nowMono = SystemClock.elapsedRealtime()
                        for (p in trusted) {
                            val hasLan = UsbHandshakeRunner.hasActiveClient(p.deviceId) || AndroidPeerServer.hasActiveInbound(p.deviceId)
                            if (hasLan) {
                                if (activeP2pSessions.containsKey(p.deviceId) || activeClients.containsKey(p.deviceId)) closeRelay(p.deviceId)
                            } else if (!UsbHandshakeRunner.isUserDisconnected(p.deviceId)) {
                                allOnLan = false
                                val existingP2p = activeP2pSessions[p.deviceId]
                                val existing = activeClients[p.deviceId]
                                if (existingP2p?.isOpen == true) {
                                    anyWanOpen = true
                                    val ping = JSONObject().apply {
                                        put("v", 5); put("id", "p2p-ping-${System.nanoTime()}")
                                        put("monoMs", nowMono); put("type", "ping")
                                        put("payload", JSONObject().put("origin", "android-p2p"))
                                    }.toString()
                                    if (!existingP2p.sendControl(ping)) existingP2p.close()
                                } else if (existing == null || !existing.isOpen) {
                                    if (!p2pInFlight.contains(p.deviceId)) {
                                        if (p2pDialPolicy.canAttempt(p.deviceId, nowMono)) {
                                            pollIncomingOfferAsync(appCtx, p.deviceId)
                                        } else {
                                            ensureRelayConnectedAsync(appCtx, p.deviceId, p.deviceName)
                                        }
                                    }
                                } else {
                                    anyWanOpen = true
                                    val wsOk = existing.sendWsPing()
                                    val ping = JSONObject().apply {
                                        put("v", 5); put("id", "wan-ping-${System.nanoTime()}")
                                        put("monoMs", nowMono); put("type", "ping")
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
        val cfg = EdgeRelayConfigStore.load(context)
        if (cfg.baseUrl.isBlank()) return
        if (isWanConnected(peerId)) return
        if (!p2pInFlight.add(peerId)) return
        val appCtx = context.applicationContext
        executor.execute {
            try {
                if (isWanConnected(peerId)) return@execute
                val localId = runCatching { AndroidIdentityStore.loadOrCreate().deviceId }.getOrNull() ?: return@execute
                val pairKey = derivePairKey32OrNull(localId, peerId, appCtx) ?: return@execute
                val pfx = clientPfx(appCtx)
                val sessionRef = java.util.concurrent.atomic.AtomicReference<WanWebRtcSession>()
                val p2p = WanWebRtcSession.tryAcceptIncomingOffer(
                    peerId = peerId,
                    peerName = peerName,
                    pairKey32 = pairKey,
                    baseUrl = cfg.baseUrl,
                    bearerToken = cfg.issueToken.takeIf { it.isNotBlank() },
                    clientPfxFile = pfx,
                    backoff = backoffScheduler,
                    onClosed = { pid ->
                        sessionRef.get()?.let { closing -> activeP2pSessions.remove(pid, closing) }
                        if (!isWanConnected(pid) && !UsbHandshakeRunner.hasActiveClient(pid) && !AndroidPeerServer.hasActiveInbound(pid)) {
                            LivePeerRegistry.markDisconnected(pid)
                        }
                        notifyStateChanged()
                    },
                    popSigner = AndroidQuickPairRuntime.createOptionalPopSigner(appCtx)
                )
                if (p2p != null) {
                    p2pDialPolicy.recordSuccess(peerId)
                    sessionRef.set(p2p)
                    activeP2pSessions.put(peerId, p2p)?.close()
                    activeClients.remove(peerId)?.close()
                    notifyStateChanged()
                } else {
                    p2pDialPolicy.recordFailure(peerId, SystemClock.elapsedRealtime())
                    ensureRelayConnectedAsync(appCtx, peerId, peerName)
                }
            } finally {
                p2pInFlight.remove(peerId)
            }
        }
    }

    fun tryStartWanOfferAsync(
        context: Context,
        peerId: String,
        iceServers: Array<String> = emptyArray(),
        onStatus: (String) -> Unit = {}
    ) {
        val peerName = AndroidTrustStore.loadAll(context).firstOrNull { it.deviceId == peerId }?.deviceName ?: "跨网设备"
        val cfg = EdgeRelayConfigStore.load(context)
        if (cfg.baseUrl.isBlank()) return
        if (isWanConnected(peerId)) {
            onStatus("已跨网连接「$peerName」")
            return
        }
        if (!p2pInFlight.add(peerId)) return
        val appCtx = context.applicationContext
        onStatus("正在尝试通过 P2P 直连「$peerName」…")
        executor.execute {
            try {
                if (isWanConnected(peerId)) return@execute
                val localId = runCatching { AndroidIdentityStore.loadOrCreate().deviceId }.getOrNull() ?: return@execute
                val pairKey = derivePairKey32OrNull(localId, peerId, appCtx) ?: return@execute
                val pfx = clientPfx(appCtx)
                val sessionRef = java.util.concurrent.atomic.AtomicReference<WanWebRtcSession>()
                val p2p = WanWebRtcOfferer.tryConnectAsOfferer(
                    peerId = peerId,
                    peerName = peerName,
                    pairKey32 = pairKey,
                    baseUrl = cfg.baseUrl,
                    bearerToken = cfg.issueToken.takeIf { it.isNotBlank() },
                    clientPfxFile = pfx,
                    backoff = backoffScheduler,
                    onClosed = { pid ->
                        sessionRef.get()?.let { closing -> activeP2pSessions.remove(pid, closing) }
                        if (!isWanConnected(pid) && !UsbHandshakeRunner.hasActiveClient(pid) && !AndroidPeerServer.hasActiveInbound(pid)) {
                            LivePeerRegistry.markDisconnected(pid)
                        }
                        notifyStateChanged()
                    },
                    explicitIceServers = iceServers,
                    popSigner = AndroidQuickPairRuntime.createOptionalPopSigner(appCtx)
                )
                if (p2p != null) {
                    p2pDialPolicy.recordSuccess(peerId)
                    sessionRef.set(p2p)
                    activeP2pSessions.put(peerId, p2p)?.close()
                    activeClients.remove(peerId)?.close()
                    onStatus("已通过 P2P 直连「$peerName」")
                    notifyStateChanged()
                } else {
                    p2pDialPolicy.recordFailure(peerId, SystemClock.elapsedRealtime())
                    onStatus("P2P 未连通，正在切换加密中继连接「$peerName」…")
                    ensureRelayConnectedAsync(appCtx, peerId, peerName)
                }
            } finally {
                p2pInFlight.remove(peerId)
            }
        }
    }

    private fun ensureRelayConnectedAsync(context: Context, peerId: String, peerName: String) {
        val cfg = EdgeRelayConfigStore.load(context)
        if (cfg.baseUrl.isBlank()) return
        if (activeClients[peerId]?.isOpen == true) return
        val appCtx = context.applicationContext
        executor.execute {
            if (activeClients[peerId]?.isOpen == true) return@execute
            val localId = runCatching { AndroidIdentityStore.loadOrCreate().deviceId }.getOrNull() ?: return@execute
            val pairKey = derivePairKey32OrNull(localId, peerId, appCtx) ?: return@execute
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
                popSigner = AndroidQuickPairRuntime.createOptionalPopSigner(appCtx),
                onPlaintextMessage = { json ->
                    runCatching {
                        val env = JSONObject(json)
                        val type = env.optString("type")
                        val isTrusted = dev.coval.app.security.AndroidTrustStore.isTrusted(appCtx, peerId)
                        when (dev.coval.core.transport.WanSessionControlPolicy.classifyInboundEnvelope(type, isTrusted)) {
                            dev.coval.core.transport.WanInboundControlAction.DROP_UNTRUSTED -> {
                                activeClients.remove(peerId, client)
                                client.close()
                                return@runCatching
                            }
                            dev.coval.core.transport.WanInboundControlAction.HANDLE_REMOTE_UNPAIR -> {
                                dev.coval.app.service.AndroidSasCoordinator.handleRemoteUnpair(appCtx, peerId)
                                client.close()
                                return@runCatching
                            }
                            dev.coval.core.transport.WanInboundControlAction.HANDLE_REMOTE_DISCONNECT -> {
                                UsbHandshakeRunner.markRemoteDisconnected(peerId)
                                closeRelay(peerId)
                                return@runCatching
                            }
                            dev.coval.core.transport.WanInboundControlAction.HANDLE_PING -> {
                                markWanRelayOnline(peerId, peerName, senderFn)
                                val pong = JSONObject().apply {
                                    put("v", 5); put("id", "wan-pong-${System.nanoTime()}")
                                    put("replyTo", env.optString("id")); put("monoMs", SystemClock.elapsedRealtime())
                                    put("type", "pong"); put("payload", JSONObject().put("origin", "android-wan"))
                                }.toString()
                                senderFn(pong)
                            }
                            dev.coval.core.transport.WanInboundControlAction.IGNORE_PONG -> {
                                markWanRelayOnline(peerId, peerName, senderFn)
                            }
                            dev.coval.core.transport.WanInboundControlAction.FORWARD_TO_SYNERGY -> {
                                markWanRelayOnline(peerId, peerName, senderFn)
                                AndroidSynergyHub.handleIncomingControl(peerId, peerName, env, senderFn)
                            }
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
