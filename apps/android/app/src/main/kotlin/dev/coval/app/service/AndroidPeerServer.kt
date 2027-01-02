package dev.coval.app.service

import android.content.Context
import android.os.Build
import android.os.SystemClock
import dev.coval.app.network.LivePeerRegistry
import dev.coval.app.network.PendingSasPrompt
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.vfs.CvdtDataClientPool
import dev.coval.app.vfs.CvdtDataServer
import dev.coval.core.session.ArbitrationDecision
import dev.coval.core.session.BlackBoxLogger
import dev.coval.core.session.ConnectionDescriptor
import dev.coval.core.session.SessionArbitrator
import dev.coval.core.transport.CvdtProtocol
import dev.coval.core.transport.LanTlsClient
import dev.coval.core.transport.LanTlsServer
import dev.coval.core.transport.SasPairingResponder
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Accepts inbound mTLS connections on Android (from Windows PCs or other Android devices),
 * supporting bidirectional pairing (SAS responder) and dual-mode Android-to-Android keep-alive
 * (active heartbeat when awake + kernel TCP KeepAlive 285s/20s/3 offload).
 */
class AndroidPeerServer(
    private val context: Context,
    private val blackBox: BlackBoxLogger,
    private val withShortWakeLock: (tag: String, timeoutMs: Long, block: () -> Unit) -> Unit
) {
    companion object {
        private val activeInboundClients = ConcurrentHashMap<String, LanTlsClient>()

        fun hasActiveInbound(peerDeviceId: String): Boolean = activeInboundClients.containsKey(peerDeviceId)

        internal fun shouldKeepExistingOutbound(localDeviceId: String, peerId: String): Boolean {
            val existing = ConnectionDescriptor(localDeviceId, peerId, "", 1uL)
            val incoming = ConnectionDescriptor(peerId, localDeviceId, "", 1uL)
            return SessionArbitrator.arbitrate(existing, incoming) ==
                ArbitrationDecision.KEEP_EXISTING_CLOSE_INCOMING_DUPLICATE
        }

        /** Drops every inbound LAN link silently (used when this device's Wi-Fi changed). */
        fun closeAllInbound() {
            AndroidSasCoordinator.closeAllPending()
            val all = activeInboundClients.values.toList()
            activeInboundClients.clear()
            all.forEach { runCatching { it.close() } }
        }

        fun disconnectInbound(peerDeviceId: String, sendDisconnectFrame: Boolean = true, frameType: String = "disconnect") {
            val client = activeInboundClients.remove(peerDeviceId)
            if (!UsbHandshakeRunner.hasActiveClient(peerDeviceId)) {
                CvdtDataClientPool.unregisterEndpoint(peerDeviceId)
            }
            if (client == null) return
            if (sendDisconnectFrame) {
                runCatching {
                    val reason = if (frameType == "unpair") "user_unpair" else "user_disconnect"
                    val nowMs = SystemClock.elapsedRealtime()
                    client.sendControlJson(
                        PeerControlEnvelopeBuilder.buildDisconnectEnvelopeJson(
                            id = "disc-$nowMs",
                            monoMs = nowMs,
                            frameType = frameType,
                            reason = reason,
                        )
                    )
                }
            }
            runCatching { client.close() }
        }
    }

    private val running = AtomicBoolean(false)
    private val executor = Executors.newCachedThreadPool()
    private val bootId = UUID.randomUUID().toString().replace("-", "")
    private val connSeq = AtomicLong(0L)
    private val msgSeq = AtomicLong(0L)
    @Volatile
    private var server: LanTlsServer? = null

    fun start(port: Int = LanTlsServer.DEFAULT_PORT) {
        if (!running.compareAndSet(false, true)) return
        executor.execute {
            runCatching {
                AndroidTrustStore.init(context)
                val identity = AndroidIdentityStore.loadOrCreate()
                val srv = LanTlsServer.bind(
                    port = port,
                    keyManagers = identity.keyManagers,
                    // Allow previously-unpaired LAN peers to initiate mutual 6-digit SAS re-pairing;
                    // CVDT/CVMD/synergy remain strictly gated by AndroidTrustStore.isTrusted == true.
                    isRevoked = { false }
                )
                server = srv
                blackBox.log(
                    SystemClock.elapsedRealtime(),
                    "info",
                    "transport",
                    "android_tls_server_started",
                    details = mapOf("port" to srv.boundPort.toString())
                )
                while (running.get()) {
                    val client = runCatching { srv.acceptClient(10_000) }
                        .onFailure { err ->
                            if (running.get() && err !is java.net.SocketTimeoutException) {
                                blackBox.log(
                                    SystemClock.elapsedRealtime(),
                                    "warn",
                                    "transport",
                                    "android_tls_accept_failed",
                                    errorCode = err.javaClass.simpleName,
                                    details = mapOf("msg" to (err.message ?: "error").take(120))
                                )
                            }
                        }
                        .getOrNull() ?: continue
                    executor.execute { handleIncomingPeer(client, identity.deviceId, identity.spkiFingerprint) }
                }
            }.onFailure { err ->
                if (running.get()) {
                    blackBox.log(
                        SystemClock.elapsedRealtime(),
                        "warn",
                        "transport",
                        "android_tls_server_error",
                        errorCode = err.javaClass.simpleName,
                        details = mapOf("msg" to (err.message ?: "error"))
                    )
                }
            }
        }
    }

    fun stop() {
        running.set(false)
        runCatching { server?.close() }
        server = null
    }

    private fun handleIncomingPeer(live: LanTlsClient, localDeviceId: String, localSpkiFp: ByteArray) {
        var peerId = live.peer.remoteDeviceId; var currentSpkiDer = live.peer.remoteSpkiDer
        val remoteHost = live.remoteHostAddress
        var remotePlatform = "unknown"
        runCatching {
            live.use { conn ->
                // Same-port "CVDT"/"CVMD" magic demux for binary data pool & real-time video streams.
                when (conn.peekStreamKind()) {
                    "CVDT" -> {
                        if (!AndroidTrustStore.isTrusted(context, peerId)) return@use
                        conn.setReadTimeout(0)
                        CvdtDataServer.handleConnection(peerId, conn.rawInputStream, conn.rawOutputStream)
                        return@use
                    }
                    "CVMD" -> {
                        if (!AndroidTrustStore.isTrusted(context, peerId)) return@use
                        conn.setReadTimeout(0)
                        dev.coval.app.media.CvmdMediaTransport.handleIncomingStream(context, peerId, conn.rawInputStream)
                        return@use
                    }
                }
                val helloRaw = conn.receiveControlJsonOrNull() ?: error("Peer closed before hello")
                val helloEnv = JSONObject(helloRaw)
                require(helloEnv.getString("type") == "hello") { "Expected hello" }
                val helloPayload = helloEnv.getJSONObject("payload")
                val remoteBootId = helloPayload.optString("bootId", "")
                val remoteManifest = helloPayload.getJSONObject("capabilityManifest")
                val peerName = remoteManifest.optString("deviceName", "附近设备")
                remotePlatform = remoteManifest.optString("platform", "unknown")

                val ackPayloadJson = PeerControlEnvelopeBuilder.buildHelloAckPayloadJson(
                    deviceId = localDeviceId,
                    deviceName = dev.coval.app.security.AndroidDeviceInfo.getDeviceName(context),
                    platform = dev.coval.app.security.AndroidDeviceInfo.getPlatformTag(context),
                    bootId = bootId,
                    connSeq = connSeq.incrementAndGet(),
                    clipboardAutoPush = dev.coval.app.ime.CovalGboardBridgeService.isBridgeReady(),
                    cryptoCapabilitiesJson = dev.coval.app.security.AndroidIdentityRotationRuntime.buildLocalCapabilitiesJson(),
                )
                conn.sendControlJson(envelopeRaw("hello_ack", ackPayloadJson, replyTo = helloEnv.optString("id")))

                val isTrusted = AndroidTrustStore.isTrusted(context, peerId)
                val isMobilePeer = PeerControlEnvelopeBuilder.isMobilePlatform(remotePlatform)
                if (isTrusted) {
                    dev.coval.app.network.WanAutoDialCoordinator.closeRelay(peerId)
                    UsbHandshakeRunner.clearUserDisconnected(peerId)
                    AndroidTrustStore.saveOrUpdate(context, dev.coval.app.security.TrustedPeer(peerId, peerName, remotePlatform, remoteHost, 47820))
                    if (isMobilePeer && UsbHandshakeRunner.hasActiveClient(peerId)) {
                        val outboundAgeMs = UsbHandshakeRunner.outboundAgeMs(peerId)
                        val isRecentSimultaneousDial = outboundAgeMs != null && outboundAgeMs in 0..5_000L
                        if (isRecentSimultaneousDial && shouldKeepExistingOutbound(localDeviceId, peerId)) {
                            // Spec §2.2 / SessionArbitrator: tie-break only simultaneous dials within 5s.
                            return@use
                        } else {
                            // Register inbound before closing stale outbound so outbound finally never wipes CVDT.
                            activeInboundClients.put(peerId, conn)?.let { old -> runCatching { old.close() } }
                            UsbHandshakeRunner.closeOutboundSilently(peerId)
                        }
                    } else {
                        activeInboundClients.put(peerId, conn)?.let { old -> runCatching { old.close() } }
                    }
                    LivePeerRegistry.markConnected(peerId, "已连接「$peerName」", linkKind = "Wi-Fi")
                }

                // For Android-to-Android, enable kernel TCP KeepAlive (285s / 20s / 3)
                // and long read timeout so sleeping mobile peers stay linked with minimal battery cost.
                if (isMobilePeer) {
                    conn.applyKernelTcpKeepAlive(idleSec = 285, intervalSec = 20, count = 3)
                    conn.setReadTimeout(LinkHeartbeat.MOBILE_READ_TIMEOUT_MS)
                } else {
                    conn.setReadTimeout(40_000)
                }
                val hbStop = if (isMobilePeer) LinkHeartbeat.start(conn) else null

                val synergySender: (String) -> Unit = { json -> conn.sendControlJson(json) }
                AndroidSynergyHub.init(context)
                val salt = PeerControlEnvelopeBuilder.canonicalCvdtSalt(bootId, remoteBootId)
                val cvdtCreds = CvdtProtocol.deriveSessionCredentials(localSpkiFp, live.peer.remoteSpkiFingerprint, salt)
                var synergyRegistered = false
                fun ensureTrustedSynergyRegistered() {
                    if (!synergyRegistered && AndroidTrustStore.isTrusted(context, peerId)) {
                        synergyRegistered = true
                        AndroidSynergyHub.registerSender(peerId, synergySender)
                        CvdtDataClientPool.registerEndpoint(peerId, remoteHost, 47820, cvdtCreds)
                    }
                }
                if (isTrusted) ensureTrustedSynergyRegistered()
                try {
                while (running.get()) {
                    val raw = conn.receiveControlJsonOrNull() ?: break
                    val env = JSONObject(raw)
                    when (env.optString("type")) {
                        "sas_commit" -> {
                            val commitHex = env.getJSONObject("payload").getString("commitHex")
                            val responder = SasPairingResponder(live.peer.remoteSpkiFingerprint, localSpkiFp)
                            val nonceRespHex = responder.onInitiatorCommit(commitHex)
                            conn.sendControlJson(
                                envelope(
                                    "sas_reply_nonce",
                                    JSONObject().put("nonceResponderHex", nonceRespHex),
                                    replyTo = env.optString("id")
                                )
                            )
                            var revealEnv: JSONObject? = null
                            var nonPingAttempts = 0
                            val revealDeadlineMs = SystemClock.elapsedRealtime() + 30_000L
                            while (nonPingAttempts < 8 && SystemClock.elapsedRealtime() < revealDeadlineMs) {
                                val nextRaw = conn.receiveControlJsonOrNull() ?: break
                                val nextEnv = JSONObject(nextRaw)
                                when (nextEnv.optString("type")) {
                                    "sas_reveal" -> {
                                        revealEnv = nextEnv
                                        break
                                    }
                                    "ping" -> {
                                        val pingId = nextEnv.optString("id").takeIf { it.isNotBlank() }
                                        conn.sendControlJson(pongEnvelope(replyTo = pingId))
                                    }
                                    else -> nonPingAttempts++
                                }
                            }
                            if (revealEnv == null) break
                            val nonceInitHex = revealEnv.getJSONObject("payload").getString("nonceInitiatorHex")
                            val sasCode = responder.verifyRevealAndDerive(nonceInitHex).getOrThrow()
                            val pairSecretHex = requireNotNull(responder.derivedPairSecretHex)
                            // Spec §2.1: do NOT auto-send pairing_confirm before local user explicitly confirms.
                            blackBox.log(
                                SystemClock.elapsedRealtime(),
                                "info",
                                "pairing",
                                "inbound_sas_prompt_shown",
                                peerDeviceId = peerId,
                                details = mapOf("peerName" to peerName, "platform" to remotePlatform)
                            )
                            conn.setReadTimeout(AndroidSasCoordinator.SAS_WAIT_TIMEOUT_MS)
                            AndroidSasCoordinator.registerPending(
                                AndroidSasCoordinator.PendingAndroidSas(
                                    peerId = peerId,
                                    peerName = peerName,
                                    platform = remotePlatform,
                                    host = remoteHost,
                                    port = 47820,
                                    sasCode = sasCode,
                                    pairSecretHex = pairSecretHex,
                                    client = conn,
                                    isInbound = true,
                                    onFinalized = {
                                        conn.setReadTimeout(if (isMobilePeer) LinkHeartbeat.MOBILE_READ_TIMEOUT_MS else 40_000)
                                        activeInboundClients[peerId] = conn
                                        ensureTrustedSynergyRegistered()
                                    }
                                )
                            )
                        }
                        "pairing_confirm" -> {
                            val remoteSas = env.optJSONObject("payload")?.optString("sasCode", "").orEmpty()
                            if (!AndroidSasCoordinator.onRemoteConfirm(context, peerId, remoteSas)) break
                            if (AndroidTrustStore.isTrusted(context, peerId)) {
                                conn.setReadTimeout(if (isMobilePeer) LinkHeartbeat.MOBILE_READ_TIMEOUT_MS else 40_000)
                                activeInboundClients[peerId] = conn
                                ensureTrustedSynergyRegistered()
                            }
                        }
                        "pairing_reject" -> {
                            AndroidSasCoordinator.onRemoteReject(peerId)
                            break
                        }
                        "unpair" -> {
                            AndroidSasCoordinator.handleRemoteUnpair(context, peerId)
                            break
                        }
                        "identity_rotate" -> {
                            if (AndroidTrustStore.isTrusted(context, peerId)) {
                                val rot = dev.coval.app.security.AndroidIdentityRotationRuntime.handleIncomingRotate(
                                    context, env.optJSONObject("payload")?.toString().orEmpty(), peerId, currentSpkiDer,
                                )
                                conn.sendControlJson(envelopeRaw("identity_rotate_ack", rot.ackPayloadJson, replyTo = env.optString("id")))
                                val newId = rot.result.newDeviceId
                                if (rot.result.applied && !newId.isNullOrBlank()) {
                                    val oldId = peerId; peerId = newId
                                    rot.result.newSpkiDer?.takeIf { it.isNotEmpty() }?.let { currentSpkiDer = it }
                                    if (activeInboundClients.remove(oldId, conn)) activeInboundClients[peerId] = conn
                                    AndroidSynergyHub.unregisterSender(oldId, synergySender)
                                    CvdtDataClientPool.unregisterEndpoint(oldId, cvdtCreds)
                                    synergyRegistered = false; ensureTrustedSynergyRegistered()
                                    LivePeerRegistry.markDisconnected(oldId)
                                    LivePeerRegistry.markConnected(peerId, "已连接「$peerName」", linkKind = "Wi-Fi")
                                }
                            }
                        }
                        "ping" -> {
                            val pingId = env.optString("id").takeIf { it.isNotBlank() }
                            withShortWakeLock("coval:srv_pong", 5_000L) {
                                conn.sendControlJson(pongEnvelope(replyTo = pingId))
                            }
                            if (AndroidTrustStore.isTrusted(context, peerId)) {
                                activeInboundClients[peerId] = conn
                                ensureTrustedSynergyRegistered()
                                LivePeerRegistry.markConnected(peerId, "已连接「$peerName」")
                            }
                        }
                        "disconnect" -> {
                            UsbHandshakeRunner.markRemoteDisconnected(peerId)
                            break
                        }
                        else -> {
                            if (AndroidTrustStore.isTrusted(context, peerId)) {
                                ensureTrustedSynergyRegistered()
                                AndroidSynergyHub.handleIncomingControl(peerId, peerName, env, synergySender)
                            }
                        }
                    }
                }
                } finally {
                    hbStop?.set(true)
                    AndroidSasCoordinator.clearPending(peerId, conn)
                    val removedInbound = activeInboundClients.remove(peerId, conn)
                    AndroidSynergyHub.unregisterSender(peerId, synergySender)
                    if (removedInbound && !UsbHandshakeRunner.hasActiveClient(peerId)) {
                        CvdtDataClientPool.unregisterEndpoint(peerId, cvdtCreds)
                    }
                }
            }
        }.onFailure { err ->
            blackBox.log(
                SystemClock.elapsedRealtime(),
                "warn",
                "session",
                "inbound_peer_closed",
                peerDeviceId = peerId,
                errorCode = err.javaClass.simpleName
            )
        }
        if (!UsbHandshakeRunner.hasActiveClient(peerId) && !dev.coval.app.network.WanAutoDialCoordinator.isWanConnected(peerId)) {
            LivePeerRegistry.markDisconnected(peerId)
        }
    }

    private fun pongEnvelope(replyTo: String? = null): String =
        PeerControlEnvelopeBuilder.buildPongEnvelopeJson(
            id = "srv-%08d".format(msgSeq.incrementAndGet()),
            monoMs = SystemClock.elapsedRealtime(),
            replyTo = replyTo,
        )

    private fun envelope(type: String, payload: JSONObject, replyTo: String? = null): String =
        envelopeRaw(type, payload.toString(), replyTo)

    private fun envelopeRaw(type: String, payloadRawJson: String, replyTo: String? = null): String =
        PeerControlEnvelopeBuilder.buildEnvelopeJson(
            id = "srv-%08d".format(msgSeq.incrementAndGet()),
            monoMs = SystemClock.elapsedRealtime(),
            type = type,
            payloadRawJson = payloadRawJson,
            replyTo = replyTo,
        )
}
