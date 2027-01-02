package dev.coval.app.service

import android.os.SystemClock
import dev.coval.app.network.LivePeerRegistry
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.vfs.CvdtDataClientPool
import dev.coval.core.session.BlackBoxLogger
import dev.coval.core.session.ReconnectStateMachine
import dev.coval.core.transport.CvdtProtocol
import dev.coval.core.transport.LanTlsClient
import dev.coval.core.transport.SasPairingInitiator
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

object UsbHandshakeRunner {
    private const val CONNECT_HANDSHAKE_TIMEOUT_MS = 10_000
    private val IDLE_READ_TIMEOUT_MS = ReconnectStateMachine.IDLE_WATCHDOG_TIMEOUT_MS.toInt()

    private val executor = Executors.newCachedThreadPool()
    private val activeClients = ConcurrentHashMap<String, LanTlsClient>()
    private val outboundStartedMonoMs = ConcurrentHashMap<String, Long>()
    private val activeHostClients = ConcurrentHashMap<String, LanTlsClient>()
    private val dialingHosts = ConcurrentHashMap.newKeySet<String>()
    private val userDisconnectedPeers = ConcurrentHashMap.newKeySet<String>()
    private val bootId = UUID.randomUUID().toString().replace("-", "")
    private val connSeq = AtomicLong(0L)
    private val msgSeq = AtomicLong(0L)

    @Volatile
    var lastSummary: String = ""
        private set

    @Volatile
    private var disconnectCallback: ((peerId: String, host: String, port: Int, reason: String) -> Unit)? = null

    @Volatile
    private var wakeLockExecutor: ((tag: String, timeoutMs: Long, block: () -> Unit) -> Unit)? = null

    fun configureServiceHooks(
        onDisconnected: (peerId: String, host: String, port: Int, reason: String) -> Unit,
        withShortWakeLock: (tag: String, timeoutMs: Long, block: () -> Unit) -> Unit
    ) { disconnectCallback = onDisconnected; wakeLockExecutor = withShortWakeLock }

    fun clearServiceHooks() { disconnectCallback = null; wakeLockExecutor = null }

    fun isUserDisconnected(peerDeviceId: String): Boolean = userDisconnectedPeers.contains(peerDeviceId)
    fun markRemoteDisconnected(peerDeviceId: String) { userDisconnectedPeers.add(peerDeviceId) }
    fun clearUserDisconnected(peerDeviceId: String) { userDisconnectedPeers.remove(peerDeviceId) }

    fun dialLoopbackAsync(port: Int, blackBox: BlackBoxLogger, isAlreadyTrusted: Boolean = false) =
        dialEndpointAsync("127.0.0.1", port, "usb", blackBox, isAlreadyTrusted, expectedPeerId = null, userInitiated = false)

    fun dialLanAsync(
        host: String,
        port: Int,
        blackBox: BlackBoxLogger,
        isAlreadyTrusted: Boolean = false,
        expectedPeerId: String? = null,
        userInitiated: Boolean = false
    ) {
        if (userInitiated && expectedPeerId != null) {
            userDisconnectedPeers.remove(expectedPeerId)
        }
        dialEndpointAsync(host, port, "lan", blackBox, isAlreadyTrusted, expectedPeerId, userInitiated)
    }

    fun hasActiveClient(peerDeviceId: String): Boolean = activeClients.containsKey(peerDeviceId)

    fun outboundAgeMs(peerDeviceId: String): Long? =
        outboundStartedMonoMs[peerDeviceId]?.let { SystemClock.elapsedRealtime() - it }

    /** Drops every non-loopback outbound LAN link silently (used when this device's Wi-Fi changed). */
    fun closeAllLanLinks() {
        activeHostClients.entries.filter { !it.key.startsWith("127.0.0.1:") }.forEach { (key, client) ->
            activeHostClients.remove(key, client)
            activeClients.entries.removeIf { it.value === client }
            runCatching { client.close() }
        }
        dialingHosts.clear()
    }

    fun closeOutboundSilently(peerDeviceId: String) {
        outboundStartedMonoMs.remove(peerDeviceId)
        activeClients.remove(peerDeviceId)?.let { runCatching { it.close() } }
    }

    fun disconnectPeer(peerDeviceId: String) = disconnectOrUnpair(peerDeviceId, "disconnect", "user_disconnect")

    fun unpairPeer(peerDeviceId: String) = disconnectOrUnpair(peerDeviceId, "unpair", "user_unpair")

    private fun disconnectOrUnpair(peerDeviceId: String, frameType: String, reason: String) {
        userDisconnectedPeers.add(peerDeviceId)
        AndroidSasCoordinator.clearPending(peerDeviceId)
        dev.coval.app.network.WanAutoDialCoordinator.sendControlAndCloseRelay(peerDeviceId, frameType, reason)
        CvdtDataClientPool.unregisterEndpoint(peerDeviceId)
        val outbound = activeClients.remove(peerDeviceId)
        outboundStartedMonoMs.remove(peerDeviceId)
        executor.execute {
            outbound?.let { client ->
                runCatching { client.sendControlJson(envelope(frameType, JSONObject().put("reason", reason))) }
                runCatching { client.close() }
            }
            AndroidPeerServer.disconnectInbound(peerDeviceId, sendDisconnectFrame = true, frameType = frameType)
        }
        LivePeerRegistry.markDisconnected(peerDeviceId)
    }

    private fun dialEndpointAsync(
        host: String,
        port: Int,
        channelTag: String,
        blackBox: BlackBoxLogger,
        isAlreadyTrusted: Boolean,
        expectedPeerId: String?,
        userInitiated: Boolean
    ) {
        val key = "$host:$port"
        if (userInitiated) {
            activeHostClients.remove(key)?.let { runCatching { it.close() } }
            dialingHosts.remove(key)
        }
        if (!dialingHosts.add(key)) return
        executor.execute {
            try {
                runPersistentSession(host, port, channelTag, blackBox, isAlreadyTrusted, expectedPeerId, userInitiated)
            } finally {
                dialingHosts.remove(key)
            }
        }
    }

    private fun runPersistentSession(
        host: String,
        port: Int,
        channelTag: String,
        blackBox: BlackBoxLogger,
        isAlreadyTrusted: Boolean,
        expectedPeerId: String?,
        userInitiated: Boolean
    ) {
        val startMono = SystemClock.elapsedRealtime()
        var connectedPeerId: String? = null
        var liveRef: LanTlsClient? = null
        runCatching {
            val identity = AndroidIdentityStore.loadOrCreate()
            val allowRevokedForPairing = userInitiated && !isAlreadyTrusted
            val client = LanTlsClient.connect(
                host = host,
                port = port,
                keyManagers = identity.keyManagers,
                isRevoked = { id -> !allowRevokedForPairing && AndroidTrustStore.isRevoked(id) },
                expectedRemoteDeviceId = expectedPeerId,
                timeoutMs = CONNECT_HANDSHAKE_TIMEOUT_MS
            )
            liveRef = client
            client.use { live ->
                var peerId = live.peer.remoteDeviceId; var currentSpkiDer = live.peer.remoteSpkiDer
                if (userInitiated) {
                    userDisconnectedPeers.remove(peerId)
                }
                activeClients.put(peerId, live)?.let { old -> runCatching { old.close() } }
                outboundStartedMonoMs[peerId] = SystemClock.elapsedRealtime()
                activeHostClients["$host:$port"] = live
                connectedPeerId = peerId

                val helloPayloadJson = PeerControlEnvelopeBuilder.buildHelloPayloadJson(
                    deviceId = identity.deviceId,
                    deviceName = dev.coval.app.security.AndroidDeviceInfo.getDeviceName(),
                    platform = dev.coval.app.security.AndroidDeviceInfo.getPlatformTag(),
                    bootId = bootId,
                    connSeq = connSeq.incrementAndGet(),
                    clipboardAutoPush = dev.coval.app.ime.CovalGboardBridgeService.isBridgeReady(),
                    cryptoCapabilitiesJson = dev.coval.app.security.AndroidIdentityRotationRuntime.buildLocalCapabilitiesJson(),
                )
                live.sendControlJson(envelopeRaw("hello", helloPayloadJson))

                val ackRaw = live.receiveControlJsonOrNull() ?: error("Peer closed before hello_ack")
                val ackEnv = JSONObject(ackRaw)
                require(ackEnv.getString("type") == "hello_ack") { "Unexpected reply: ${ackEnv.getString("type")}" }
                val ackPayload = ackEnv.getJSONObject("payload")
                val effectiveVersion = ackPayload.getInt("effectiveVersion")
                val remoteBootId = ackPayload.optString("bootId", "")
                val remoteManifest = ackPayload.getJSONObject("capabilityManifest")
                val hostName = remoteManifest.optString("deviceName", "电脑")
                val platform = remoteManifest.optString("platform", "windows")

                fun receiveExpectedType(expectedType: String): JSONObject {
                    for (attempt in 0 until 12) {
                        val raw = live.receiveControlJsonOrNull() ?: error("Peer closed before $expectedType")
                        val env = JSONObject(raw)
                        val t = env.optString("type")
                        if (t == expectedType) return env
                        if (t == "ping") {
                            val pingId = env.optString("id").takeIf { it.isNotBlank() }
                            live.sendControlJson(pongEnvelope(replyTo = pingId))
                        }
                    }
                    error("Did not receive $expectedType")
                }

                val isPeerTrusted = isAlreadyTrusted && AndroidTrustStore.isTrusted(peerId)
                var derivedSas: String? = null
                var derivedPairSecretHex = ""
                if (!isPeerTrusted) {
                    val sasInit = SasPairingInitiator(identity.spkiFingerprint, live.peer.remoteSpkiFingerprint)
                    live.sendControlJson(envelope("sas_commit", JSONObject().put("commitHex", sasInit.commitHex)))
                    val replyNonceEnv = receiveExpectedType("sas_reply_nonce")
                    val nonceRespHex = replyNonceEnv.getJSONObject("payload").getString("nonceResponderHex")
                    val revealNonceHex = sasInit.onResponderNonce(nonceRespHex)
                    val sasCode = requireNotNull(sasInit.derivedSasCode)
                    derivedPairSecretHex = requireNotNull(sasInit.derivedPairSecretHex)

                    live.sendControlJson(envelope("sas_reveal", JSONObject().put("nonceInitiatorHex", revealNonceHex)))
                    derivedSas = sasCode
                    lastSummary = "等待确认「$hostName」"
                }

                // Initial ping/pong for trusted reconnects; unpaired SAS waits non-blocking in the main loop.
                var firstRttMs = 0L
                if (isPeerTrusted) {
                    val firstPingMono = SystemClock.elapsedRealtime()
                    live.sendControlJson(envelope("ping", JSONObject().put("origin", "android")))
                    var gotPong = false
                    for (attempt in 0 until 4) {
                        val replyRaw = live.receiveControlJsonOrNull() ?: error("Peer closed before pong")
                        val replyEnv = JSONObject(replyRaw)
                        when (replyEnv.optString("type")) {
                            "pong" -> { gotPong = true; break }
                            "ping" -> {
                                val pingId = replyEnv.optString("id").takeIf { it.isNotBlank() }
                                live.sendControlJson(pongEnvelope(replyTo = pingId))
                            }
                            "duplicate_close" -> return@use
                        }
                    }
                    require(gotPong) { "Expected pong" }
                    firstRttMs = SystemClock.elapsedRealtime() - firstPingMono
                }
                val handshakeMs = SystemClock.elapsedRealtime() - startMono

                val synergySender: (String) -> Unit = { json -> live.sendControlJson(json) }
                val salt = PeerControlEnvelopeBuilder.canonicalCvdtSalt(bootId, remoteBootId)
                val cvdtCreds = CvdtProtocol.deriveSessionCredentials(identity.spkiFingerprint, live.peer.remoteSpkiFingerprint, salt)
                var synergyRegistered = false
                fun ensureTrustedSynergyRegistered() {
                    if (!synergyRegistered && AndroidTrustStore.isTrusted(peerId)) {
                        synergyRegistered = true
                        AndroidSynergyHub.registerSender(peerId, synergySender)
                        CvdtDataClientPool.registerEndpoint(peerId, host, port, cvdtCreds)
                    }
                }

                if (isPeerTrusted) {
                    dev.coval.app.network.WanAutoDialCoordinator.closeRelay(peerId)
                    AndroidSynergyHub.refreshTrustedPeerMetadata(peerId, hostName, platform, host, port)
                    lastSummary = "已连接「$hostName」"
                    LivePeerRegistry.markConnected(peerId, lastSummary, linkKind = "Wi-Fi")
                    ensureTrustedSynergyRegistered()
                } else {
                    AndroidSasCoordinator.registerPending(
                        AndroidSasCoordinator.PendingAndroidSas(
                            peerId, hostName, platform, host, port,
                            requireNotNull(derivedSas), derivedPairSecretHex,
                            live, isInbound = false, onFinalized = {
                                live.setReadTimeout(PeerControlEnvelopeBuilder.readTimeoutMs(platform, LinkHeartbeat.MOBILE_READ_TIMEOUT_MS, IDLE_READ_TIMEOUT_MS))
                                ensureTrustedSynergyRegistered()
                            }
                        )
                    )
                }
                blackBox.log(
                    SystemClock.elapsedRealtime(), "info",
                    if (isPeerTrusted) "session" else "pairing",
                    if (isPeerTrusted) "live_${channelTag}_reconnect_ok" else "live_${channelTag}_mtls_sas_ok",
                    peerDeviceId = peerId,
                    details = mapOf("channel" to channelTag, "tls" to live.peer.protocol, "effectiveVersion" to effectiveVersion.toString(), "handshakeMs" to handshakeMs.toString(), "rttMs" to firstRttMs.toString())
                )

                // Event-driven blocking read loop.
                // Windows PC sends ping every 15s (70s watchdog); Android-to-Android offloads idle
                // keep-alive to Linux kernel TCP KeepAlive (285s / 20s / 3).
                if (!isPeerTrusted) {
                    live.setReadTimeout(AndroidSasCoordinator.SAS_WAIT_TIMEOUT_MS)
                } else if (PeerControlEnvelopeBuilder.isMobilePlatform(platform)) {
                    live.applyKernelTcpKeepAlive(idleSec = 285, intervalSec = 20, count = 3)
                    live.setReadTimeout(LinkHeartbeat.MOBILE_READ_TIMEOUT_MS)
                } else {
                    live.setReadTimeout(IDLE_READ_TIMEOUT_MS)
                }
                val hbStop = if (PeerControlEnvelopeBuilder.isMobilePlatform(platform)) LinkHeartbeat.start(live) else null
                try {
                while (activeClients[peerId] === live) {
                    val incomingRaw = live.receiveControlJsonOrNull() ?: error("Peer closed connection")
                    if (activeClients[peerId] !== live) break
                    val env = JSONObject(incomingRaw)
                    when (env.optString("type")) {
                        "pairing_confirm" -> {
                            val ctx = AndroidTrustStore.appContextOrNull()
                            val remoteSas = env.optJSONObject("payload")?.optString("sasCode", "").orEmpty()
                            if (ctx == null || !AndroidSasCoordinator.onRemoteConfirm(ctx, peerId, remoteSas)) break
                            if (AndroidTrustStore.isTrusted(peerId)) {
                                live.setReadTimeout(PeerControlEnvelopeBuilder.readTimeoutMs(platform, LinkHeartbeat.MOBILE_READ_TIMEOUT_MS, IDLE_READ_TIMEOUT_MS))
                                ensureTrustedSynergyRegistered()
                            }
                        }
                        "pairing_reject" -> {
                            AndroidSasCoordinator.onRemoteReject(peerId)
                            break
                        }
                        "unpair" -> {
                            AndroidTrustStore.appContextOrNull()?.let { AndroidSasCoordinator.handleRemoteUnpair(it, peerId) }
                            break
                        }
                        "identity_rotate" -> {
                            val ctx = AndroidTrustStore.appContextOrNull()
                            if (ctx != null && AndroidTrustStore.isTrusted(ctx, peerId)) {
                                val rot = dev.coval.app.security.AndroidIdentityRotationRuntime.handleIncomingRotate(
                                    ctx, env.optJSONObject("payload")?.toString().orEmpty(), peerId, currentSpkiDer,
                                )
                                live.sendControlJson(envelopeRaw("identity_rotate_ack", rot.ackPayloadJson, replyTo = env.optString("id")))
                                val newId = rot.result.newDeviceId
                                if (rot.result.applied && !newId.isNullOrBlank()) {
                                    val oldId = peerId; peerId = newId; connectedPeerId = newId; rot.result.newSpkiDer?.takeIf { it.isNotEmpty() }?.let { currentSpkiDer = it }
                                    if (activeClients.remove(oldId, live)) activeClients[peerId] = live
                                    AndroidSynergyHub.unregisterSender(oldId, synergySender)
                                    CvdtDataClientPool.unregisterEndpoint(oldId, cvdtCreds)
                                    synergyRegistered = false; ensureTrustedSynergyRegistered()
                                    LivePeerRegistry.markDisconnected(oldId)
                                    LivePeerRegistry.markConnected(peerId, "已连接「$hostName」", linkKind = "Wi-Fi")
                                }
                            }
                        }
                        "ping" -> {
                            val pingId = env.optString("id").takeIf { it.isNotBlank() }
                            runWithShortWakeLock("coval:pong", 5_000L) {
                                live.sendControlJson(pongEnvelope(replyTo = pingId))
                            }
                            ensureTrustedSynergyRegistered()
                        }
                        "pong" -> {
                            ensureTrustedSynergyRegistered()
                        }
                        "disconnect" -> {
                            userDisconnectedPeers.add(peerId)
                            break
                        }
                        else -> {
                            if (AndroidTrustStore.isTrusted(peerId)) {
                                ensureTrustedSynergyRegistered()
                                AndroidSynergyHub.handleIncomingControl(peerId, hostName, env, synergySender)
                            }
                        }
                    }
                }
                } finally {
                    AndroidSasCoordinator.clearPending(peerId, live)
                    hbStop?.set(true)
                    AndroidSynergyHub.unregisterSender(peerId, synergySender)
                    val removedActive = activeClients.remove(peerId, live)
                    if (removedActive) outboundStartedMonoMs.remove(peerId)
                    if (removedActive && !AndroidPeerServer.hasActiveInbound(peerId)) {
                        CvdtDataClientPool.unregisterEndpoint(peerId, cvdtCreds)
                    }
                    if (removedActive && !AndroidPeerServer.hasActiveInbound(peerId) && !dev.coval.app.network.WanAutoDialCoordinator.isWanConnected(peerId)) {
                        LivePeerRegistry.markDisconnected(peerId)
                    }
                }
            }
        }.onFailure { err ->
            val peerId = connectedPeerId
            val currentLive = liveRef
            if (peerId != null) {
                val removedCurrent = if (currentLive != null) {
                    activeClients.remove(peerId, currentLive)
                } else {
                    activeClients.remove(peerId) != null
                }
                if (removedCurrent) {
                    if (!AndroidPeerServer.hasActiveInbound(peerId) && !dev.coval.app.network.WanAutoDialCoordinator.isWanConnected(peerId)) {
                        LivePeerRegistry.markDisconnected(peerId)
                    }
                    blackBox.log(
                        SystemClock.elapsedRealtime(), "warn", "session", "link_disconnected",
                        peerDeviceId = peerId, errorCode = err.javaClass.simpleName,
                        details = mapOf("msg" to (err.message ?: "closed"))
                    )
                    if (!userDisconnectedPeers.contains(peerId)) {
                        disconnectCallback?.invoke(peerId, host, port, err.javaClass.simpleName)
                    }
                }
            } else {
                lastSummary = "未能连接到目标设备"
                LivePeerRegistry.updatePairingState(lastSummary)
                blackBox.log(
                    SystemClock.elapsedRealtime(), "warn", "transport", "live_${channelTag}_mtls_failed",
                    errorCode = err.javaClass.simpleName,
                    details = mapOf("host" to host, "port" to port.toString(), "msg" to (err.message ?: "none"))
                )
                if (isAlreadyTrusted && expectedPeerId != null && !userDisconnectedPeers.contains(expectedPeerId)) {
                    disconnectCallback?.invoke(expectedPeerId, host, port, err.javaClass.simpleName)
                }
            }
        }
        liveRef?.let { activeHostClients.remove("$host:$port", it) }
    }

    private fun runWithShortWakeLock(tag: String, timeoutMs: Long, block: () -> Unit) {
        val exec = wakeLockExecutor
        if (exec != null) {
            exec(tag, timeoutMs, block)
        } else {
            block()
        }
    }

    private fun pongEnvelope(replyTo: String? = null): String =
        PeerControlEnvelopeBuilder.buildPongEnvelopeJson(
            id = "msg-%08d".format(msgSeq.incrementAndGet()),
            monoMs = SystemClock.elapsedRealtime(),
            replyTo = replyTo,
        )

    private fun envelope(
        type: String,
        payload: JSONObject,
        explicitId: String? = null,
        replyTo: String? = null
    ): String = envelopeRaw(type, payload.toString(), explicitId, replyTo)

    private fun envelopeRaw(
        type: String,
        payloadRawJson: String,
        explicitId: String? = null,
        replyTo: String? = null
    ): String = PeerControlEnvelopeBuilder.buildEnvelopeJson(
        id = explicitId ?: "msg-%08d".format(msgSeq.incrementAndGet()),
        monoMs = SystemClock.elapsedRealtime(),
        type = type,
        payloadRawJson = payloadRawJson,
        replyTo = replyTo,
    )
}
