package dev.coval.app.network

import android.util.Log
import dev.coval.core.media.CovalRtcNative
import dev.coval.core.media.RtcDataChannelCallback
import dev.coval.core.media.RtcPeerCallback
import dev.coval.core.transport.EdgeDoorbellClient
import dev.coval.core.transport.EdgeRequestPopSigner
import dev.coval.core.transport.EdgeSignalBoxClient
import dev.coval.core.transport.WanBackoffScheduler
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

data class WanIceCandidate(val candidate: String, val mid: String)

data class WanSignalPayload(
    val type: String,
    val sdp: String,
    val candidates: List<WanIceCandidate> = emptyList()
)

/**
 * Pure-Kotlin RFC 8259 JSON codec for SignalBoxDO offer/answer payloads
 * (wire-compatible with Windows WanSignalEnvelope and Android org.json.JSONObject,
 * runnable in plain JVM unit tests without android.jar org.json stubs).
 */
object WanSignalCodec {
    fun encode(payload: WanSignalPayload): String = buildString {
        append("{\"type\":")
        appendJsonString(payload.type)
        append(",\"sdp\":")
        appendJsonString(payload.sdp)
        append(",\"candidates\":[")
        payload.candidates.forEachIndexed { idx, c ->
            if (idx > 0) append(',')
            append("{\"candidate\":")
            appendJsonString(c.candidate)
            append(",\"mid\":")
            appendJsonString(c.mid)
            append('}')
        }
        append("]}")
    }

    fun decode(json: String): WanSignalPayload? {
        val parser = MiniJsonParser(json)
        val root = parser.parseObject() ?: return null
        val type = root["type"] as? String ?: ""
        val sdp = root["sdp"] as? String ?: ""
        if (sdp.isBlank()) return null
        val rawCands = root["candidates"] as? List<*> ?: emptyList<Any>()
        val candidates = ArrayList<WanIceCandidate>(rawCands.size)
        for (item in rawCands) {
            val map = item as? Map<*, *> ?: continue
            val cand = map["candidate"] as? String ?: continue
            if (cand.isBlank()) continue
            val mid = map["mid"] as? String ?: ""
            candidates.add(WanIceCandidate(cand, mid))
        }
        return WanSignalPayload(type = type, sdp = sdp, candidates = candidates)
    }

    private fun StringBuilder.appendJsonString(value: String) {
        append('"')
        for (ch in value) {
            when (ch) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\b' -> append("\\b")
                '\u000C' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (ch.code < 0x20) {
                    append("\\u%04x".format(ch.code))
                } else {
                    append(ch)
                }
            }
        }
        append('"')
    }

    private class MiniJsonParser(private val src: String) {
        private var pos = 0

        fun parseObject(): Map<String, Any?>? {
            skipWs()
            if (pos >= src.length || src[pos] != '{') return null
            pos++
            val map = LinkedHashMap<String, Any?>()
            skipWs()
            if (pos < src.length && src[pos] == '}') { pos++; return map }
            while (pos < src.length) {
                val key = parseString() ?: return null
                skipWs()
                if (pos >= src.length || src[pos] != ':') return null
                pos++
                val value = parseValue()
                map[key] = value
                skipWs()
                if (pos < src.length && src[pos] == ',') { pos++; continue }
                if (pos < src.length && src[pos] == '}') { pos++; return map }
                return null
            }
            return null
        }

        private fun parseArray(): List<Any?>? {
            if (pos >= src.length || src[pos] != '[') return null
            pos++
            val list = ArrayList<Any?>()
            skipWs()
            if (pos < src.length && src[pos] == ']') { pos++; return list }
            while (pos < src.length) {
                list.add(parseValue())
                skipWs()
                if (pos < src.length && src[pos] == ',') { pos++; continue }
                if (pos < src.length && src[pos] == ']') { pos++; return list }
                return null
            }
            return null
        }

        private fun parseValue(): Any? {
            skipWs()
            if (pos >= src.length) return null
            return when (src[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> if (src.startsWith("true", pos)) { pos += 4; true } else null
                'f' -> if (src.startsWith("false", pos)) { pos += 5; false } else null
                'n' -> if (src.startsWith("null", pos)) { pos += 4; null } else null
                else -> parseNumber()
            }
        }

        private fun parseString(): String? {
            skipWs()
            if (pos >= src.length || src[pos] != '"') return null
            pos++
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                if (ch == '"') return sb.toString()
                if (ch == '\\') {
                    if (pos >= src.length) return null
                    when (val esc = src[pos++]) {
                        '"', '\\', '/' -> sb.append(esc)
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 > src.length) return null
                            val hex = src.substring(pos, pos + 4)
                            sb.append(hex.toIntOrNull(16)?.toChar() ?: return null)
                            pos += 4
                        }
                        else -> return null
                    }
                } else {
                    sb.append(ch)
                }
            }
            return null
        }

        private fun parseNumber(): String? {
            val start = pos
            while (pos < src.length && src[pos] in "0123456789+-eE.") pos++
            return if (pos > start) src.substring(start, pos) else null
        }

        private fun skipWs() {
            while (pos < src.length && src[pos].isWhitespace()) pos++
        }
    }
}

interface WanRtcOfferDriver {
    fun isNativeReady(): Boolean
    fun createPeerConnection(bindAddress: String?, iceServers: Array<String>): Int
    fun registerPeerCallback(pcId: Int, cb: RtcPeerCallback)
    fun unregisterPeerCallback(pcId: Int)
    fun createDataChannel(pcId: Int, label: String, unordered: Boolean, maxRetransmits: Int): Int
    fun registerDataChannelCallback(dcId: Int, cb: RtcDataChannelCallback)
    fun unregisterDataChannelCallback(dcId: Int)
    fun setLocalDescription(pcId: Int, type: String?): Int
    fun setRemoteDescription(pcId: Int, sdp: String, type: String): Int
    fun addRemoteCandidate(pcId: Int, candidate: String, mid: String): Int
    fun closeDataChannel(dcId: Int): Int
    fun closePeerConnection(pcId: Int): Int
}

interface WanSignalGateway {
    fun currentTimeBucket(): Long
    fun deriveRendezvousId(pairKey32: ByteArray, bucket: Long): String
    fun fetchTurnIceUrls(): Array<String>
    fun postSignal(rendezvousId: String, role: String, pairKey32: ByteArray, plaintextJson: String): Boolean
    fun waitForSignal(rendezvousId: String, role: String, pairKey32: ByteArray, timeoutMs: Int): Pair<String, String>?
}

data class WanWebRtcOfferResult(
    val pcId: Int,
    val ctrlDcId: Int,
    val videoDcId: Int,
    val audioDcId: Int,
    val earlyMessages: ConcurrentLinkedQueue<ByteArray>,
    val earlyClosed: AtomicBoolean
)

/**
 * Monotonic per-peer cooldown gate preventing SignalBoxDO polling storms when a peer is
 * behind symmetric NAT while allowing immediate retry after network changes.
 */
class WanP2pDialPolicy(private val cooldownMs: Long = DEFAULT_COOLDOWN_MS) {
    private val nextAttemptAtMs = ConcurrentHashMap<String, Long>()

    fun canAttempt(peerId: String, nowMonoMs: Long): Boolean {
        val blockedUntil = nextAttemptAtMs[peerId] ?: return true
        return nowMonoMs >= blockedUntil
    }

    fun recordFailure(peerId: String, nowMonoMs: Long) {
        nextAttemptAtMs[peerId] = nowMonoMs + cooldownMs
    }

    fun recordSuccess(peerId: String) {
        nextAttemptAtMs.remove(peerId)
    }

    fun resetPeer(peerId: String) {
        nextAttemptAtMs.remove(peerId)
    }

    fun resetAll() {
        nextAttemptAtMs.clear()
    }

    companion object {
        const val DEFAULT_COOLDOWN_MS = 45_000L
    }
}

/**
 * Android WebRTC P2P Offerer matching Windows WanWebRtcSession.TryConnectOfferAsync:
 * creates the 3 PR-SCTP channels (media-ctrl, video-main, audio-main), posts an E2EE
 * SignalBoxDO offer with gathered ICE candidates, applies the remote answer, and waits
 * for media-ctrl to open before returning a live WanWebRtcSession.
 */
object WanWebRtcOfferer {
    private const val TAG = "CovalWanP2pOffer"
    private const val MAX_LOCAL_CANDIDATES = 24
    private const val MAX_EARLY_MESSAGES = 64

    fun executeHandshake(
        pairKey32: ByteArray,
        driver: WanRtcOfferDriver,
        gateway: WanSignalGateway,
        explicitIceServers: Array<String> = emptyArray(),
        offerTimeoutMs: Long = 5_000L,
        iceGatherDelayMs: Long = 1_000L,
        answerTimeoutMs: Int = 10_000,
        connectTimeoutMs: Long = 6_000L,
        logWarn: (String) -> Unit = {}
    ): WanWebRtcOfferResult? {
        if (!driver.isNativeReady()) return null
        val fetchedIce = runCatching { gateway.fetchTurnIceUrls() }.getOrDefault(emptyArray())
        val mergedIce = (explicitIceServers.asSequence() + fetchedIce.asSequence())
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .toList()
            .toTypedArray()

        val pcId = runCatching { driver.createPeerConnection(null, mergedIce) }.getOrDefault(-1)
        if (pcId < 0) return null

        var ctrlDcId = -1
        var videoDcId = -1
        var audioDcId = -1
        fun cleanup() {
            if (ctrlDcId >= 0) {
                runCatching { driver.unregisterDataChannelCallback(ctrlDcId) }
                runCatching { driver.closeDataChannel(ctrlDcId) }
            }
            if (videoDcId >= 0) runCatching { driver.closeDataChannel(videoDcId) }
            if (audioDcId >= 0) runCatching { driver.closeDataChannel(audioDcId) }
            runCatching { driver.unregisterPeerCallback(pcId) }
            runCatching { driver.closePeerConnection(pcId) }
        }

        val offerLatch = CountDownLatch(1)
        val outcomeLatch = CountDownLatch(1)
        val openedFlag = AtomicBoolean(false)
        val earlyClosed = AtomicBoolean(false)
        val earlyMessages = ConcurrentLinkedQueue<ByteArray>()
        val localCandidates = ArrayList<WanIceCandidate>()
        val offerSdp = AtomicReference<String?>(null)

        driver.registerPeerCallback(pcId, object : RtcPeerCallback {
            override fun onLocalDescription(pcId: Int, sdp: String, type: String) {
                if (type.equals("offer", ignoreCase = true) && sdp.isNotBlank()) {
                    offerSdp.set(sdp)
                    offerLatch.countDown()
                }
            }

            override fun onLocalCandidate(pcId: Int, candidate: String, mid: String) {
                synchronized(localCandidates) {
                    if (localCandidates.size < MAX_LOCAL_CANDIDATES && candidate.isNotBlank()) {
                        localCandidates.add(WanIceCandidate(candidate, mid))
                    }
                }
            }

            override fun onStateChange(pcId: Int, state: Int) {
                if (state in intArrayOf(4, 5)) {
                    earlyClosed.set(true)
                    outcomeLatch.countDown()
                }
            }

            override fun onIncomingDataChannel(pcId: Int, dcId: Int, label: String) {}
        })

        ctrlDcId = runCatching { driver.createDataChannel(pcId, "media-ctrl", false, -1) }.getOrDefault(-1)
        if (ctrlDcId < 0) {
            cleanup()
            return null
        }
        driver.registerDataChannelCallback(ctrlDcId, object : RtcDataChannelCallback {
            override fun onOpen(dcId: Int) {
                openedFlag.set(true)
                outcomeLatch.countDown()
            }

            override fun onClosed(dcId: Int) {
                earlyClosed.set(true)
                outcomeLatch.countDown()
            }

            override fun onMessage(dcId: Int, payload: ByteArray, isBinary: Boolean) {
                if (earlyMessages.size < MAX_EARLY_MESSAGES && payload.isNotEmpty()) {
                    earlyMessages.add(payload.copyOf())
                }
            }
        })

        videoDcId = runCatching { driver.createDataChannel(pcId, "video-main", false, 2) }.getOrDefault(-1)
        audioDcId = runCatching { driver.createDataChannel(pcId, "audio-main", true, 0) }.getOrDefault(-1)

        val setLocalOk = runCatching { driver.setLocalDescription(pcId, "offer") == 0 }.getOrDefault(false)
        if (!setLocalOk) {
            logWarn("setLocalDescription(offer) failed")
            cleanup()
            return null
        }

        runCatching { offerLatch.await(offerTimeoutMs, TimeUnit.MILLISECONDS) }
        val resolvedOffer = offerSdp.get()
        if (resolvedOffer.isNullOrBlank()) {
            logWarn("local offer SDP timed out")
            cleanup()
            return null
        }
        if (iceGatherDelayMs > 0L) {
            runCatching { Thread.sleep(iceGatherDelayMs) }
        }

        val bucket = gateway.currentTimeBucket()
        val rvId = gateway.deriveRendezvousId(pairKey32, bucket)
        val candsSnapshot = synchronized(localCandidates) { localCandidates.toList() }
        val offerJson = WanSignalCodec.encode(WanSignalPayload("offer", resolvedOffer, candsSnapshot))
        val posted = runCatching { gateway.postSignal(rvId, "offer", pairKey32, offerJson) }.getOrDefault(false)
        if (!posted) {
            logWarn("SignalBoxDO offer post failed")
            cleanup()
            return null
        }

        val answerPair = runCatching {
            gateway.waitForSignal(rvId, "answer", pairKey32, answerTimeoutMs)
        }.getOrNull()
        val answerPayload = answerPair?.second?.let { WanSignalCodec.decode(it) }
        if (answerPayload == null) {
            logWarn("SignalBoxDO answer timed out or invalid")
            cleanup()
            return null
        }

        val setRemoteOk = runCatching {
            driver.setRemoteDescription(pcId, answerPayload.sdp, "answer") == 0
        }.getOrDefault(false)
        if (!setRemoteOk) {
            logWarn("setRemoteDescription(answer) failed")
            cleanup()
            return null
        }
        for (c in answerPayload.candidates) {
            runCatching { driver.addRemoteCandidate(pcId, c.candidate, c.mid) }
        }

        val completed = runCatching { outcomeLatch.await(connectTimeoutMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)
        if (!completed || !openedFlag.get() || earlyClosed.get()) {
            logWarn("P2P DataChannel open timed out or closed early")
            cleanup()
            return null
        }

        return WanWebRtcOfferResult(
            pcId = pcId,
            ctrlDcId = ctrlDcId,
            videoDcId = videoDcId,
            audioDcId = audioDcId,
            earlyMessages = earlyMessages,
            earlyClosed = earlyClosed
        )
    }

    fun tryConnectAsOfferer(
        peerId: String,
        peerName: String,
        pairKey32: ByteArray,
        baseUrl: String,
        bearerToken: String?,
        clientPfxFile: File?,
        backoff: WanBackoffScheduler,
        onClosed: (String) -> Unit,
        explicitIceServers: Array<String> = emptyArray(),
        popSigner: EdgeRequestPopSigner? = null
    ): WanWebRtcSession? {
        val result = executeHandshake(
            pairKey32 = pairKey32,
            driver = NativeWanRtcOfferDriver,
            gateway = EdgeWanSignalGateway(baseUrl, bearerToken, clientPfxFile, popSigner),
            explicitIceServers = explicitIceServers,
            logWarn = { msg -> Log.w(TAG, "peer=${peerId.take(8)}: $msg") }
        ) ?: return null
        return WanWebRtcSession.activateOpenedSession(
            peerId = peerId,
            peerName = peerName,
            pcId = result.pcId,
            ctrlDcId = result.ctrlDcId,
            videoDcId = result.videoDcId,
            audioDcId = result.audioDcId,
            earlyMessages = result.earlyMessages,
            earlyClosed = result.earlyClosed,
            backoff = backoff,
            onClosed = onClosed
        )
    }

    private object NativeWanRtcOfferDriver : WanRtcOfferDriver {
        override fun isNativeReady(): Boolean = runCatching {
            CovalRtcNative.nativeInitLowLatencySctp()
            true
        }.getOrElse {
            Log.w(TAG, "libcoval_rtc unavailable, falling back to WSS 443: ${it.message}")
            false
        }

        override fun createPeerConnection(bindAddress: String?, iceServers: Array<String>): Int =
            CovalRtcNative.nativeCreatePeerConnection(bindAddress, iceServers)

        override fun registerPeerCallback(pcId: Int, cb: RtcPeerCallback) =
            CovalRtcNative.registerPeerCallback(pcId, cb)

        override fun unregisterPeerCallback(pcId: Int) =
            CovalRtcNative.unregisterPeerCallback(pcId)

        override fun createDataChannel(pcId: Int, label: String, unordered: Boolean, maxRetransmits: Int): Int =
            CovalRtcNative.nativeCreateDataChannel(pcId, label, unordered, maxRetransmits)

        override fun registerDataChannelCallback(dcId: Int, cb: RtcDataChannelCallback) =
            CovalRtcNative.registerDataChannelCallback(dcId, cb)

        override fun unregisterDataChannelCallback(dcId: Int) =
            CovalRtcNative.unregisterDataChannelCallback(dcId)

        override fun setLocalDescription(pcId: Int, type: String?): Int =
            CovalRtcNative.nativeSetLocalDescription(pcId, type)

        override fun setRemoteDescription(pcId: Int, sdp: String, type: String): Int =
            CovalRtcNative.nativeSetRemoteDescription(pcId, sdp, type)

        override fun addRemoteCandidate(pcId: Int, candidate: String, mid: String): Int =
            CovalRtcNative.nativeAddRemoteCandidate(pcId, candidate, mid)

        override fun closeDataChannel(dcId: Int): Int =
            CovalRtcNative.nativeCloseDataChannel(dcId)

        override fun closePeerConnection(pcId: Int): Int =
            CovalRtcNative.nativeClosePeerConnection(pcId)
    }

    private class EdgeWanSignalGateway(
        private val baseUrl: String,
        private val bearerToken: String?,
        private val clientPfxFile: File?,
        private val popSigner: EdgeRequestPopSigner?
    ) : WanSignalGateway {
        override fun currentTimeBucket(): Long =
            EdgeSignalBoxClient.computeTimeBucket(System.currentTimeMillis() / 1000L)

        override fun deriveRendezvousId(pairKey32: ByteArray, bucket: Long): String =
            EdgeSignalBoxClient.deriveRendezvousId(pairKey32, bucket)

        override fun fetchTurnIceUrls(): Array<String> =
            EdgeDoorbellClient.fetchTurnIceUrls(baseUrl, bearerToken, clientPfxFile, popSigner = popSigner)

        override fun postSignal(rendezvousId: String, role: String, pairKey32: ByteArray, plaintextJson: String): Boolean =
            EdgeSignalBoxClient.postSignal(baseUrl, rendezvousId, role, pairKey32, plaintextJson, bearerToken, clientPfxFile, popSigner = popSigner)

        override fun waitForSignal(rendezvousId: String, role: String, pairKey32: ByteArray, timeoutMs: Int): Pair<String, String>? =
            EdgeSignalBoxClient.waitForSignal(baseUrl, rendezvousId, role, pairKey32, timeoutMs, bearerToken, clientPfxFile, popSigner = popSigner)
    }
}
