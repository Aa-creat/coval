package dev.coval.app.network

import android.os.SystemClock
import android.util.Log
import dev.coval.app.service.AndroidPeerServer
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.UsbHandshakeRunner
import dev.coval.core.media.CovalRtcNative
import dev.coval.core.media.RtcDataChannelCallback
import dev.coval.core.media.RtcPeerCallback
import dev.coval.core.transport.EdgeDoorbellClient
import dev.coval.core.transport.EdgeRequestPopSigner
import dev.coval.core.transport.EdgeSignalBoxClient
import dev.coval.core.transport.WanBackoffScheduler
import org.json.JSONArray
import org.json.JSONObject
import java.io.Closeable
import java.io.File
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Manages one Android P2P WebRTC DataChannel session (libcoval_rtc.so / libdatachannel)
 * signaled via E2EE RAM-only SignalBoxDO with ICE/STUN/TURN credentials and
 * WanBackoffScheduler 32 KiB backoff. Gracefully returns null whenever the native library
 * is unavailable, no offer is present, or ICE fails (Symmetric NAT), letting
 * WanAutoDialCoordinator fall back to WSS 443 relay.
 */
class WanWebRtcSession private constructor(
    private val peerId: String,
    private val peerName: String,
    private val pcId: Int,
    @Volatile private var ctrlDcId: Int,
    private val videoDcId: Int,
    private val audioDcId: Int,
    private val backoff: WanBackoffScheduler,
    private val onClosed: (String) -> Unit
) : Closeable {

    private val closed = AtomicBoolean(false)
    @Volatile private var ctrlOpen = true
    private val sendLock = Any()
    private val senderFn: (String) -> Unit = { json -> sendControl(json) }

    val isOpen: Boolean get() = !closed.get() && ctrlOpen

    private fun attachCallbacks(bufferedMessages: ConcurrentLinkedQueue<ByteArray>, earlyClosed: AtomicBoolean) {
        val dc = ctrlDcId
        if (dc >= 0) {
            CovalRtcNative.registerDataChannelCallback(dc, object : RtcDataChannelCallback {
                override fun onOpen(dcId: Int) { ctrlOpen = true }
                override fun onClosed(dcId: Int) { close() }
                override fun onMessage(dcId: Int, payload: ByteArray, isBinary: Boolean) {
                    handleIncomingMessage(payload)
                }
            })
        }
        CovalRtcNative.registerPeerCallback(pcId, object : RtcPeerCallback {
            override fun onLocalDescription(pcId: Int, sdp: String, type: String) {}
            override fun onLocalCandidate(pcId: Int, candidate: String, mid: String) {}
            override fun onStateChange(pcId: Int, state: Int) {
                if (state in intArrayOf(3, 4, 5)) close()
            }
            override fun onIncomingDataChannel(pcId: Int, dcId: Int, label: String) {
                if (label == "media-ctrl") {
                    ctrlDcId = dcId
                    ctrlOpen = true
                    CovalRtcNative.registerDataChannelCallback(dcId, object : RtcDataChannelCallback {
                        override fun onOpen(dcId: Int) { ctrlOpen = true }
                        override fun onClosed(dcId: Int) { close() }
                        override fun onMessage(dcId: Int, payload: ByteArray, isBinary: Boolean) {
                            handleIncomingMessage(payload)
                        }
                    })
                }
            }
        })
        AndroidSynergyHub.registerSender(peerId, senderFn)
        while (true) {
            val pending = bufferedMessages.poll() ?: break
            handleIncomingMessage(pending)
        }
        if (earlyClosed.get()) {
            close()
        }
    }

    private fun handleIncomingMessage(payload: ByteArray) {
        if (closed.get() || payload.isEmpty()) return
        runCatching {
            val env = JSONObject(String(payload, Charsets.UTF_8))
            val type = env.optString("type")
            val appCtx = dev.coval.app.security.AndroidTrustStore.appContextOrNull()
            val isTrusted = appCtx?.let { dev.coval.app.security.AndroidTrustStore.isTrusted(it, peerId) } ?: false
            when (dev.coval.core.transport.WanSessionControlPolicy.classifyInboundEnvelope(type, isTrusted)) {
                dev.coval.core.transport.WanInboundControlAction.DROP_UNTRUSTED -> close()
                dev.coval.core.transport.WanInboundControlAction.HANDLE_REMOTE_UNPAIR -> {
                    appCtx?.let { dev.coval.app.service.AndroidSasCoordinator.handleRemoteUnpair(it, peerId) }
                    close()
                }
                dev.coval.core.transport.WanInboundControlAction.HANDLE_REMOTE_DISCONNECT -> {
                    UsbHandshakeRunner.markRemoteDisconnected(peerId)
                    close()
                }
                dev.coval.core.transport.WanInboundControlAction.HANDLE_PING -> {
                    val pong = JSONObject().apply {
                        put("v", 5)
                        put("id", "p2p-pong-${System.nanoTime()}")
                        put("replyTo", env.optString("id"))
                        put("monoMs", SystemClock.elapsedRealtime())
                        put("type", "pong")
                        put("payload", JSONObject().put("origin", "android-p2p"))
                    }.toString()
                    sendControl(pong)
                }
                dev.coval.core.transport.WanInboundControlAction.IGNORE_PONG -> Unit
                dev.coval.core.transport.WanInboundControlAction.FORWARD_TO_SYNERGY -> {
                    AndroidSynergyHub.handleIncomingControl(peerId, peerName, env, senderFn)
                }
            }
        }
    }

    fun sendControl(plaintextJson: String): Boolean {
        if (closed.get() || !ctrlOpen) return false
        val dc = ctrlDcId
        if (dc < 0) return false
        val bytes = plaintextJson.toByteArray(Charsets.UTF_8)
        synchronized(sendLock) {
            var waited = 0
            while (waited < 12 && backoff.shouldPauseBulkData(safeBufferedBytes(dc))) {
                runCatching { Thread.sleep(25L) }
                waited++
            }
            return runCatching {
                // Control envelopes are atomic; pace above during congestion, then send without 32 KiB bulk chunk drop.
                CovalRtcNative.nativeSendBinary(dc, bytes, bytes.size) >= 0
            }.getOrDefault(false)
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        ctrlOpen = false
        runCatching { AndroidSynergyHub.unregisterSender(peerId, senderFn) }
        val dc = ctrlDcId
        if (dc >= 0) {
            runCatching { CovalRtcNative.unregisterDataChannelCallback(dc) }
            runCatching { CovalRtcNative.nativeCloseDataChannel(dc) }
        }
        if (videoDcId >= 0) runCatching { CovalRtcNative.nativeCloseDataChannel(videoDcId) }
        if (audioDcId >= 0) runCatching { CovalRtcNative.nativeCloseDataChannel(audioDcId) }
        runCatching { CovalRtcNative.unregisterPeerCallback(pcId) }
        runCatching { CovalRtcNative.nativeClosePeerConnection(pcId) }
        onClosed(peerId)
    }

    private fun safeBufferedBytes(dcId: Int): Long =
        runCatching { CovalRtcNative.nativeGetBufferedAmount(dcId).toLong().coerceAtLeast(0L) }.getOrDefault(0L)

    companion object {
        private const val TAG = "CovalWanP2p"

        internal fun activateOpenedSession(
            peerId: String,
            peerName: String,
            pcId: Int,
            ctrlDcId: Int,
            videoDcId: Int = -1,
            audioDcId: Int = -1,
            earlyMessages: ConcurrentLinkedQueue<ByteArray>,
            earlyClosed: AtomicBoolean,
            backoff: WanBackoffScheduler,
            onClosed: (String) -> Unit
        ): WanWebRtcSession = WanWebRtcSession(
            peerId = peerId,
            peerName = peerName,
            pcId = pcId,
            ctrlDcId = ctrlDcId,
            videoDcId = videoDcId,
            audioDcId = audioDcId,
            backoff = backoff,
            onClosed = onClosed
        ).also {
            it.attachCallbacks(earlyMessages, earlyClosed)
            if (it.isOpen) {
                if (!UsbHandshakeRunner.hasActiveClient(peerId) && !AndroidPeerServer.hasActiveInbound(peerId)) {
                    LivePeerRegistry.markConnected(peerId, "已通过 P2P 直连「$peerName」", linkKind = "跨网 P2P")
                }
                Log.i(TAG, "P2P WebRTC CONNECTED peer=${peerId.take(8)}")
            }
        }

        private fun isNativeReady(): Boolean =
            runCatching {
                CovalRtcNative.nativeInitLowLatencySctp()
                true
            }.getOrElse {
                Log.w(TAG, "libcoval_rtc unavailable, falling back to WSS 443: ${it.message}")
                false
            }

        fun tryAcceptIncomingOffer(
            peerId: String,
            peerName: String,
            pairKey32: ByteArray,
            baseUrl: String,
            bearerToken: String?,
            clientPfxFile: File?,
            backoff: WanBackoffScheduler,
            onClosed: (String) -> Unit,
            popSigner: EdgeRequestPopSigner? = null
        ): WanWebRtcSession? {
            if (!isNativeReady()) return null
            val bucket = EdgeSignalBoxClient.computeTimeBucket(System.currentTimeMillis() / 1000L)
            val rvCurrent = EdgeSignalBoxClient.deriveRendezvousId(pairKey32, bucket)
            val rvPrev = EdgeSignalBoxClient.deriveRendezvousId(pairKey32, bucket - 1L)

            val offerPair = runCatching {
                EdgeSignalBoxClient.waitForSignal(
                    baseUrl = baseUrl,
                    rendezvousId = rvCurrent,
                    role = "offer",
                    pairKey32 = pairKey32,
                    timeoutMs = 6_000,
                    bearerToken = bearerToken,
                    clientPfxFile = clientPfxFile,
                    fallbackRendezvousId = rvPrev,
                    popSigner = popSigner
                )
            }.getOrNull() ?: return null

            val (rvId, offerJson) = offerPair
            val offerEnv = runCatching { JSONObject(offerJson) }.getOrNull() ?: return null
            val offerSdp = offerEnv.optString("sdp")
            if (offerSdp.isBlank()) return null

            val iceServers = runCatching {
                EdgeDoorbellClient.fetchTurnIceUrls(baseUrl, bearerToken, clientPfxFile, popSigner = popSigner)
            }.getOrDefault(emptyArray())

            val pcId = runCatching { CovalRtcNative.nativeCreatePeerConnection(null, iceServers) }.getOrDefault(-1)
            if (pcId < 0) return null

            val answerLatch = CountDownLatch(1)
            val outcomeLatch = CountDownLatch(1)
            val openedFlag = AtomicBoolean(false)
            val earlyClosed = AtomicBoolean(false)
            val earlyMessages = ConcurrentLinkedQueue<ByteArray>()
            val candArray = JSONArray()
            val answerSdp = AtomicReference<String?>(null)
            val ctrlDcId = AtomicInteger(-1)

            CovalRtcNative.registerPeerCallback(pcId, object : RtcPeerCallback {
                override fun onLocalDescription(pcId: Int, sdp: String, type: String) {
                    if (type.equals("answer", ignoreCase = true) && sdp.isNotBlank()) {
                        answerSdp.set(sdp)
                        answerLatch.countDown()
                    }
                }
                override fun onLocalCandidate(pcId: Int, candidate: String, mid: String) {
                    synchronized(candArray) {
                        if (candArray.length() < 24 && candidate.isNotBlank()) {
                            candArray.put(JSONObject().put("candidate", candidate).put("mid", mid))
                        }
                    }
                }
                override fun onStateChange(pcId: Int, state: Int) {
                    if (state in intArrayOf(4, 5)) {
                        earlyClosed.set(true)
                        outcomeLatch.countDown()
                    }
                }
                override fun onIncomingDataChannel(pcId: Int, dcId: Int, label: String) {
                    if (label == "media-ctrl") {
                        ctrlDcId.set(dcId)
                        CovalRtcNative.registerDataChannelCallback(dcId, object : RtcDataChannelCallback {
                            override fun onOpen(dcId: Int) {
                                openedFlag.set(true)
                                outcomeLatch.countDown()
                            }
                            override fun onClosed(dcId: Int) {
                                earlyClosed.set(true)
                                outcomeLatch.countDown()
                            }
                            override fun onMessage(dcId: Int, payload: ByteArray, isBinary: Boolean) {
                                if (earlyMessages.size < 64 && payload.isNotEmpty()) {
                                    earlyMessages.add(payload.copyOf())
                                }
                            }
                        })
                    }
                }
            })

            val setOfferOk = runCatching {
                CovalRtcNative.nativeSetRemoteDescription(pcId, offerSdp, "offer") == 0
            }.getOrDefault(false)
            if (!setOfferOk) {
                CovalRtcNative.unregisterPeerCallback(pcId)
                CovalRtcNative.nativeClosePeerConnection(pcId)
                return null
            }

            val remoteCands = offerEnv.optJSONArray("candidates")
            if (remoteCands != null) {
                for (i in 0 until remoteCands.length()) {
                    val c = remoteCands.optJSONObject(i) ?: continue
                    val cand = c.optString("candidate")
                    val mid = c.optString("mid")
                    if (cand.isNotBlank()) runCatching { CovalRtcNative.nativeAddRemoteCandidate(pcId, cand, mid) }
                }
            }

            runCatching { answerLatch.await(5, TimeUnit.SECONDS) }
            val resolvedAnswer = answerSdp.get() ?: run {
                CovalRtcNative.unregisterPeerCallback(pcId)
                CovalRtcNative.nativeClosePeerConnection(pcId)
                return null
            }
            runCatching { Thread.sleep(1_000L) }

            val answerPayload = JSONObject().apply {
                put("type", "answer")
                put("sdp", resolvedAnswer)
                put("candidates", synchronized(candArray) { JSONArray(candArray.toString()) })
            }.toString()

            val posted = runCatching {
                EdgeSignalBoxClient.postSignal(baseUrl, rvId, "answer", pairKey32, answerPayload, bearerToken, clientPfxFile, popSigner = popSigner)
            }.getOrDefault(false)
            if (!posted) {
                CovalRtcNative.unregisterPeerCallback(pcId)
                CovalRtcNative.nativeClosePeerConnection(pcId)
                return null
            }

            val completed = runCatching { outcomeLatch.await(5, TimeUnit.SECONDS) }.getOrDefault(false)
            val resolvedDcId = ctrlDcId.get()
            if (!completed || !openedFlag.get() || earlyClosed.get() || resolvedDcId < 0) {
                Log.w(TAG, "P2P ICE failed/timed out peer=${peerId.take(8)}, falling back to WSS 443")
                CovalRtcNative.unregisterPeerCallback(pcId)
                CovalRtcNative.nativeClosePeerConnection(pcId)
                return null
            }

            return activateOpenedSession(
                peerId = peerId,
                peerName = peerName,
                pcId = pcId,
                ctrlDcId = resolvedDcId,
                earlyMessages = earlyMessages,
                earlyClosed = earlyClosed,
                backoff = backoff,
                onClosed = onClosed
            )
        }
    }
}
