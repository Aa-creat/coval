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
    private class PendingInboundSas(
        val client: LanTlsClient,
        val sasCode: String,
        val closed: AtomicBoolean = AtomicBoolean(false)
    )

    companion object {
        private val activeInboundClients = ConcurrentHashMap<String, LanTlsClient>()
        private val pendingInboundSas = ConcurrentHashMap<String, PendingInboundSas>()

        fun hasActiveInbound(peerDeviceId: String): Boolean = activeInboundClients.containsKey(peerDeviceId)

        internal fun shouldKeepExistingOutbound(localDeviceId: String, peerId: String): Boolean {
            val existing = ConnectionDescriptor(localDeviceId, peerId, "", 1uL)
            val incoming = ConnectionDescriptor(peerId, localDeviceId, "", 1uL)
            return SessionArbitrator.arbitrate(existing, incoming) ==
                ArbitrationDecision.KEEP_EXISTING_CLOSE_INCOMING_DUPLICATE
        }

        fun confirmInboundPairing(peerDeviceId: String, sasCode: String) {
            val entry = pendingInboundSas[peerDeviceId] ?: return
            if (entry.sasCode != sasCode) return
            synchronized(entry) {
                if (entry.closed.get()) return
                if (!pendingInboundSas.remove(peerDeviceId, entry)) return
                activeInboundClients[peerDeviceId] = entry.client
            }
            Thread({
                runCatching {
                    entry.client.sendControlJson(
                        JSONObject().apply {
                            put("v", 5)
                            put("id", "pconf-${SystemClock.elapsedRealtime()}")
                            put("monoMs", SystemClock.elapsedRealtime())
                            put("type", "pairing_confirm")
                            put("payload", JSONObject().put("sasCode", sasCode))
                        }.toString()
                    )
                }.onFailure {
                    activeInboundClients.remove(peerDeviceId, entry.client)
                    runCatching { entry.client.close() }
                }
            }, "coval-sas-confirm").apply { isDaemon = true; start() }
        }

        fun rejectInboundPairing(peerDeviceId: String, reason: String = "user_rejected") {
            val entry = pendingInboundSas.remove(peerDeviceId) ?: return
            entry.closed.set(true)
            Thread({
                runCatching {
                    entry.client.sendControlJson(
                        JSONObject().apply {
                            put("v", 5)
                            put("id", "prej-${SystemClock.elapsedRealtime()}")
                            put("monoMs", SystemClock.elapsedRealtime())
                            put("type", "pairing_reject")
                            put("payload", JSONObject().put("reason", reason))
                        }.toString()
                    )
                }
                runCatching { entry.client.close() }
            }, "coval-sas-reject").apply { isDaemon = true; start() }
        }

        /** Drops every inbound LAN link silently (used when this device's Wi-Fi changed). */
        fun closeAllInbound() {
            val pending = pendingInboundSas.values.toList()
            pendingInboundSas.clear()
            pending.forEach { entry ->
                synchronized(entry) { entry.closed.set(true) }
                runCatching { entry.client.close() }
            }
            val all = activeInboundClients.values.toList()
            activeInboundClients.clear()
            all.forEach { runCatching { it.close() } }
        }

        fun disconnectInbound(peerDeviceId: String, sendDisconnectFrame: Boolean = true) {
            val client = activeInboundClients.remove(peerDeviceId)
            if (!UsbHandshakeRunner.hasActiveClient(peerDeviceId)) {
                CvdtDataClientPool.unregisterEndpoint(peerDeviceId)
            }
            if (client == null) return
            if (sendDisconnectFrame) {
                runCatching {
                    client.sendControlJson(
                        JSONObject().apply {
                            put("v", 5)
                            put("id", "disc-${SystemClock.elapsedRealtime()}")
                            put("monoMs", SystemClock.elapsedRealtime())
                            put("type", "disconnect")
                            put("payload", JSONObject().put("reason", "user_disconnect"))
                        }.toString()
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
                    isRevoked = { id -> AndroidTrustStore.isRevoked(context, id) }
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
        val peerId = live.peer.remoteDeviceId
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

                val localManifest = JSONObject().apply {
                    put("deviceId", localDeviceId)
                    put("deviceName", dev.coval.app.security.AndroidDeviceInfo.getDeviceName(context))
                    put("platform", dev.coval.app.security.AndroidDeviceInfo.getPlatformTag(context))
                    put("protocolVersion", 5)
                    put("activeTier", 1)
                    put("powerScore", 60)
                    put("features", JSONObject().apply {
                        put("cloudFilesVfs", false)
                        put("thumbnails", false)
                        put("clipboardAutoPush", dev.coval.app.ime.CovalGboardBridgeService.isBridgeReady())
                        put("notificationsInlineReply", false)
                        put("sctpScreenCast", false)
                        put("virtualWebcam", false)
                        put("tier2MultiWindow", false)
                    })
                }
                val ackPayload = JSONObject().apply {
                    put("protocolVersion", 5)
                    put("minSupportedVersion", 5)
                    put("effectiveVersion", 5)
                    put("deviceId", localDeviceId)
                    put("bootId", bootId)
                    put("connSeq", connSeq.incrementAndGet())
                    put("powerScore", 60)
                    put("capabilityManifest", localManifest)
                }
                conn.sendControlJson(envelope("hello_ack", ackPayload, replyTo = helloEnv.optString("id")))

                val isTrusted = AndroidTrustStore.isTrusted(context, peerId)
                val isMobilePeer = remotePlatform == "android" || remotePlatform == "tablet"
                if (isTrusted) {
                    dev.coval.app.network.WanAutoDialCoordinator.closeRelay(peerId)
                    UsbHandshakeRunner.clearUserDisconnected(peerId)
                    AndroidTrustStore.saveOrUpdate(context, dev.coval.app.security.TrustedPeer(peerId, peerName, remotePlatform, remoteHost, 47820))
                    if (isMobilePeer && UsbHandshakeRunner.hasActiveClient(peerId)) {
                        if (shouldKeepExistingOutbound(localDeviceId, peerId)) {
                            // Spec §2.2 / SessionArbitrator: lower deviceId keeps its outbound connection; close duplicate inbound.
                            return@use
                        } else {
                            // Register inbound before closing outbound so outbound finally never wipes CVDT.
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
                val salt = if (bootId <= remoteBootId) "$bootId:$remoteBootId" else "$remoteBootId:$bootId"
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
                var connPendingSas: PendingInboundSas? = null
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
                                        conn.sendControlJson(
                                            envelope("pong", JSONObject().put("origin", "android"), replyTo = pingId)
                                        )
                                    }
                                    else -> nonPingAttempts++
                                }
                            }
                            if (revealEnv == null) break
                            val nonceInitHex = revealEnv.getJSONObject("payload").getString("nonceInitiatorHex")
                            val sasCode = responder.verifyRevealAndDerive(nonceInitHex).getOrThrow()
                            // Spec §2.1: do NOT auto-send pairing_confirm before local user explicitly confirms.
                            blackBox.log(
                                SystemClock.elapsedRealtime(),
                                "info",
                                "pairing",
                                "inbound_sas_prompt_shown",
                                peerDeviceId = peerId,
                                details = mapOf("peerName" to peerName, "platform" to remotePlatform)
                            )
                            val pendingEntry = PendingInboundSas(conn, sasCode)
                            connPendingSas = pendingEntry
                            pendingInboundSas[peerId] = pendingEntry
                            LivePeerRegistry.showSasPrompt(
                                PendingSasPrompt(peerId, peerName, remotePlatform, remoteHost, 47820, sasCode)
                            )
                        }
                        "pairing_reject" -> {
                            break
                        }
                        "ping" -> {
                            val pingId = env.optString("id").takeIf { it.isNotBlank() }
                            withShortWakeLock("coval:srv_pong", 5_000L) {
                                conn.sendControlJson(
                                    envelope("pong", JSONObject().put("origin", "android"), replyTo = pingId)
                                )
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
                    connPendingSas?.let { entry ->
                        synchronized(entry) { entry.closed.set(true) }
                        pendingInboundSas.remove(peerId, entry)
                    }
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

    private fun envelope(type: String, payload: JSONObject, replyTo: String? = null): String =
        JSONObject().apply {
            put("v", 5)
            put("id", "srv-%08d".format(msgSeq.incrementAndGet()))
            if (!replyTo.isNullOrBlank()) put("replyTo", replyTo)
            put("monoMs", SystemClock.elapsedRealtime())
            put("type", type)
            put("payload", payload)
        }.toString()
}
