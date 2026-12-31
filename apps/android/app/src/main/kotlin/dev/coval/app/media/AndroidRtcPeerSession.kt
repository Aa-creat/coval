package dev.coval.app.media

import dev.coval.core.media.CovalRtcNative
import dev.coval.core.media.RtcDataChannelCallback
import dev.coval.core.media.RtcPeerCallback
import dev.coval.core.media.RtcSignalPayload
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Manages a single peer's zero-fork libdatachannel PeerConnection with three PR-SCTP channels:
 * - media-ctrl (reliable, ordered)
 * - video-main (ordered, maxRetransmits=2)
 * - audio-main (unordered, maxRetransmits=0)
 */
class AndroidRtcPeerSession(
    val peerId: String,
    val sessionId: String,
    private val bindAddress: String?,
    private val iceServers: Array<String> = emptyArray(),
    private val onLocalSignal: (RtcSignalPayload) -> Unit,
    private val onMediaPacket: (String, ByteArray) -> Unit = { _, _ -> },
    private val onStateChanged: (Int) -> Unit = {},
    private val onControlOpen: () -> Unit = {},
    private val onControlClosed: () -> Unit = {}
) : RtcPeerCallback, RtcDataChannelCallback {
    private val closed = AtomicBoolean(false)
    @Volatile private var pcId: Int = -1
    @Volatile private var ctrlDcId: Int = -1
    @Volatile private var videoDcId: Int = -1
    @Volatile private var audioDcId: Int = -1
    @Volatile private var ctrlOpen: Boolean = false
    @Volatile private var videoOpen: Boolean = false
    @Volatile private var audioOpen: Boolean = false
    private val ctrlOpenNotified = AtomicBoolean(false)
    private val ctrlClosedNotified = AtomicBoolean(false)

    fun openAsOfferer() {
        ensurePeerConnection()
        val pc = pcId
        if (pc < 0) return
        ctrlDcId = CovalRtcNative.nativeCreateDataChannel(pc, "media-ctrl", false, -1)
        videoDcId = CovalRtcNative.nativeCreateDataChannel(pc, "video-main", false, 2)
        audioDcId = CovalRtcNative.nativeCreateDataChannel(pc, "audio-main", true, 0)
        listOf(ctrlDcId, videoDcId, audioDcId).filter { it >= 0 }.forEach {
            CovalRtcNative.registerDataChannelCallback(it, this)
        }
        CovalRtcNative.nativeSetLocalDescription(pc, "offer")
    }

    fun acceptRemoteOffer(sdp: String) {
        ensurePeerConnection()
        val pc = pcId
        if (pc < 0) return
        CovalRtcNative.nativeSetRemoteDescription(pc, sdp, "offer")
    }

    fun acceptRemoteAnswer(sdp: String) {
        ensurePeerConnection()
        val pc = pcId
        if (pc < 0) return
        CovalRtcNative.nativeSetRemoteDescription(pc, sdp, "answer")
    }

    fun addRemoteCandidate(candidate: String, mid: String) {
        val pc = pcId
        if (pc < 0) return
        CovalRtcNative.nativeAddRemoteCandidate(pc, candidate, mid)
    }

    fun sendControl(payload: ByteArray): Boolean {
        val dc = ctrlDcId
        if (dc < 0 || !ctrlOpen || closed.get()) return false
        return CovalRtcNative.nativeSendBinary(dc, payload, payload.size) >= 0
    }

    fun sendVideoFragment(packet: ByteArray): Boolean {
        val dc = videoDcId
        if (dc < 0 || !videoOpen || closed.get()) return false
        return CovalRtcNative.nativeSendBinary(dc, packet, packet.size) >= 0
    }

    fun sendAudioFragment(packet: ByteArray): Boolean {
        val dc = audioDcId
        if (dc < 0 || !audioOpen || closed.get()) return false
        return CovalRtcNative.nativeSendBinary(dc, packet, packet.size) >= 0
    }

    fun getVideoBufferedBytes(): Long {
        val dc = videoDcId
        if (dc < 0 || closed.get()) return 0L
        return CovalRtcNative.nativeGetBufferedAmount(dc).coerceAtLeast(0).toLong()
    }

    fun close() {
        if (!closed.compareAndSet(false, true)) return
        val wasCtrlOpen = ctrlOpen
        ctrlOpen = false
        videoOpen = false
        audioOpen = false
        if (wasCtrlOpen && ctrlClosedNotified.compareAndSet(false, true)) runCatching { onControlClosed() }
        listOf(ctrlDcId, videoDcId, audioDcId).filter { it >= 0 }.forEach { dc ->
            CovalRtcNative.unregisterDataChannelCallback(dc)
            runCatching { CovalRtcNative.nativeCloseDataChannel(dc) }
        }
        ctrlDcId = -1
        videoDcId = -1
        audioDcId = -1
        val pc = pcId
        pcId = -1
        if (pc >= 0) {
            CovalRtcNative.unregisterPeerCallback(pc)
            runCatching { CovalRtcNative.nativeClosePeerConnection(pc) }
        }
    }

    override fun onLocalDescription(pcId: Int, sdp: String, type: String) {
        if (closed.get() || sdp.isBlank()) return
        onLocalSignal(RtcSignalPayload(sessionId = sessionId, kind = type, sdp = sdp))
    }

    override fun onLocalCandidate(pcId: Int, candidate: String, mid: String) {
        if (closed.get() || candidate.isBlank()) return
        onLocalSignal(RtcSignalPayload(sessionId = sessionId, kind = "ice", candidate = candidate, mid = mid))
    }

    override fun onStateChange(pcId: Int, state: Int) {
        if (!closed.get()) onStateChanged(state)
    }

    override fun onIncomingDataChannel(pcId: Int, dcId: Int, label: String) {
        if (closed.get()) return
        when {
            label == "media-ctrl" -> ctrlDcId = dcId
            label.startsWith("video-") -> videoDcId = dcId
            label == "audio-main" -> audioDcId = dcId
        }
        CovalRtcNative.registerDataChannelCallback(dcId, this)
    }

    override fun onOpen(dcId: Int) {
        if (closed.get()) return
        when (dcId) {
            ctrlDcId -> {
                ctrlOpen = true
                if (ctrlOpenNotified.compareAndSet(false, true)) runCatching { onControlOpen() }
            }
            videoDcId -> videoOpen = true
            audioDcId -> audioOpen = true
        }
    }

    override fun onClosed(dcId: Int) {
        when (dcId) {
            ctrlDcId -> {
                ctrlOpen = false
                if (ctrlOpenNotified.get() && ctrlClosedNotified.compareAndSet(false, true)) runCatching { onControlClosed() }
            }
            videoDcId -> videoOpen = false
            audioDcId -> audioOpen = false
        }
    }

    override fun onMessage(dcId: Int, payload: ByteArray, isBinary: Boolean) {
        if (closed.get() || payload.isEmpty()) return
        val channelName = when (dcId) {
            videoDcId -> "video-main"
            audioDcId -> "audio-main"
            else -> "media-ctrl"
        }
        // Accept both binary and UTF-8 text frames on media-ctrl; keep media channels strictly binary.
        if (!isBinary && channelName != "media-ctrl") return
        onMediaPacket(channelName, payload)
    }

    private fun ensurePeerConnection() {
        if (pcId >= 0 || closed.get()) return
        CovalRtcNative.nativeInitLowLatencySctp()
        val created = CovalRtcNative.nativeCreatePeerConnection(bindAddress, iceServers)
        if (created >= 0) {
            pcId = created
            CovalRtcNative.registerPeerCallback(created, this)
        }
    }
}
