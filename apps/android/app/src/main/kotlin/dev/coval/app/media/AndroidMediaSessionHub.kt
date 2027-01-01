package dev.coval.app.media

import android.os.SystemClock
import dev.coval.core.media.InputDeadmanGuard
import dev.coval.core.media.MediaAbrController
import dev.coval.core.media.MediaFrameReassembler
import dev.coval.core.media.MinRttClockSync
import dev.coval.core.media.RtcSignalPayload
import dev.coval.core.transport.WanBackoffScheduler
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

data class ActiveMediaSessionState(
    val peerId: String,
    val sessionId: String,
    val isCastingOut: Boolean,
    val currentBitrateBps: Int,
    val lastSrttMs: Double
)

data class PendingVcamRequest(
    val peerId: String,
    val sessionId: String,
    val useFront: Boolean
)

object AndroidMediaSessionHub {
    private val sessions = ConcurrentHashMap<String, PeerMediaRuntime>()
    private val _activeSession = MutableStateFlow<ActiveMediaSessionState?>(null)
    val activeSession: StateFlow<ActiveMediaSessionState?> = _activeSession.asStateFlow()
    private val _pendingCastRequestPeerId = MutableStateFlow<String?>(null)
    val pendingCastRequestPeerId: StateFlow<String?> = _pendingCastRequestPeerId.asStateFlow()
    private val _isVirtualCamActive = MutableStateFlow(false)
    val isVirtualCamActive: StateFlow<Boolean> = _isVirtualCamActive.asStateFlow()
    private val _pendingVcamRequest = MutableStateFlow<PendingVcamRequest?>(null)
    val pendingVcamRequest: StateFlow<PendingVcamRequest?> = _pendingVcamRequest.asStateFlow()
    private val _vcamStopTick = MutableStateFlow(0L)
    val vcamStopTick: StateFlow<Long> = _vcamStopTick.asStateFlow()
    val wanBackoff = WanBackoffScheduler()
    private val deadmanWatchdog = InputDeadmanWatchdog(
        hasActiveGuards = { sessions.values.any { it.inputGuard.isActive } },
        onTick = { tickDeadmanGuards() }
    )

    fun setVirtualCamActive(active: Boolean) {
        _isVirtualCamActive.value = active
    }

    fun setPendingVcamRequest(peerId: String?, sessionId: String = "", useFront: Boolean = false) {
        _pendingVcamRequest.value = peerId?.let { PendingVcamRequest(it, sessionId, useFront) }
    }

    @Volatile private var pendingCastRequestSessionId: String = ""

    fun currentPendingCastSessionId(): String = pendingCastRequestSessionId

    fun setPendingCastRequest(peerId: String?, sessionId: String = "") {
        pendingCastRequestSessionId = if (peerId.isNullOrBlank()) "" else sessionId
        _pendingCastRequestPeerId.value = peerId?.takeIf { it.isNotBlank() }
    }

    fun consumePendingVcamRequest() {
        _pendingVcamRequest.value = null
        dev.coval.app.service.AndroidSynergyHub.getAppContext()?.let { ctx ->
            runCatching { IncomingMediaRequestNotifier.cancelVirtualCamNotification(ctx) }
        }
    }

    fun sendVcamResponse(peerId: String, sessionId: String, accepted: Boolean, error: String? = null, onComplete: (() -> Unit)? = null): Boolean {
        val env = buildSignalEnvelope(
            RtcSignalPayload(
                sessionId = sessionId.ifBlank { "vcam-${System.nanoTime()}" },
                kind = "vcam_resp",
                accepted = accepted,
                error = error
            )
        )
        return dev.coval.app.service.AndroidSynergyHub.sendRawControl(peerId, env, onComplete)
    }

    fun sendCastResponse(peerId: String, sessionId: String = "", accepted: Boolean, error: String? = null, onComplete: (() -> Unit)? = null): Boolean {
        val env = buildSignalEnvelope(
            RtcSignalPayload(
                sessionId = sessionId.ifBlank { "cast-${System.nanoTime()}" },
                kind = "cast_resp",
                accepted = accepted,
                error = error
            )
        )
        return dev.coval.app.service.AndroidSynergyHub.sendRawControl(peerId, env, onComplete)
    }

    fun onPeerDisconnected(peerId: String) {
        if (_pendingCastRequestPeerId.value == peerId) consumePendingCastRequest()
        if (_pendingVcamRequest.value?.peerId == peerId) consumePendingVcamRequest()
    }

    fun consumePendingCastRequest() {
        _pendingCastRequestPeerId.value = null
        pendingCastRequestSessionId = ""
        dev.coval.app.service.AndroidSynergyHub.getAppContext()?.let { ctx ->
            runCatching { IncomingMediaRequestNotifier.cancelScreenCastNotification(ctx) }
        }
    }

    @Volatile private var activeCastEngine: AndroidScreenCastEngine? = null
    @Volatile private var activeAudioEngine: AndroidAudioCaptureEngine? = null
    @Volatile private var activeCastPeerId: String? = null
    @Volatile private var activeCastSessionId: String? = null

    private class PeerMediaRuntime(
        val reassembler: MediaFrameReassembler = MediaFrameReassembler(),
        val abr: MediaAbrController = MediaAbrController(),
        val clockSync: MinRttClockSync = MinRttClockSync(),
        val inputGuard: InputDeadmanGuard = InputDeadmanGuard(),
        @Volatile var rtcSession: AndroidRtcPeerSession? = null
    )

    fun attachCastEngine(
        peerId: String,
        sessionId: String,
        engine: AndroidScreenCastEngine,
        audioEngine: AndroidAudioCaptureEngine? = null
    ) {
        stopActiveCast()
        activeCastPeerId = peerId
        activeCastSessionId = sessionId
        activeCastEngine = engine
        activeAudioEngine = audioEngine
        wanBackoff.setMediaActive(true)
        val rt = sessions.getOrPut(peerId) { PeerMediaRuntime() }
        _activeSession.value = ActiveMediaSessionState(peerId, sessionId, true, rt.abr.currentBitrateBps, 0.0)
    }

    fun sendVideoFragment(peerId: String, packet: ByteArray): Boolean {
        val rtc = sessions[peerId]?.rtcSession ?: return false
        return rtc.sendVideoFragment(packet)
    }

    fun sendAudioFragment(peerId: String, packet: ByteArray): Boolean {
        val rtc = sessions[peerId]?.rtcSession ?: return false
        return rtc.sendAudioFragment(packet)
    }

    fun getVideoBufferedBytes(peerId: String): Long =
        sessions[peerId]?.rtcSession?.getVideoBufferedBytes() ?: 0L

    fun updateActiveCastBitrate(bitrateBps: Int) {
        activeCastEngine?.applyBitrate(bitrateBps)
        val cur = _activeSession.value ?: return
        _activeSession.value = cur.copy(currentBitrateBps = bitrateBps)
    }

    fun updateActiveCastMaxEdge(maxLongEdge: Int) {
        activeCastEngine?.setMaxLongEdge(maxLongEdge)
    }

    fun startRtcOffer(
        peerId: String,
        sessionId: String,
        bindAddress: String?,
        iceServers: Array<String>,
        signalSender: (String) -> Unit
    ) {
        val rt = sessions.getOrPut(peerId) { PeerMediaRuntime() }
        rt.rtcSession?.close()
        val session = AndroidRtcPeerSession(
            peerId = peerId,
            sessionId = sessionId,
            bindAddress = bindAddress,
            iceServers = iceServers,
            onLocalSignal = { sig -> runCatching { signalSender(buildSignalEnvelope(sig)) } }
        )
        rt.rtcSession = session
        session.openAsOfferer()
    }

    fun stopActiveCast() {
        val engine = activeCastEngine
        val audio = activeAudioEngine
        val peer = activeCastPeerId
        activeCastEngine = null
        activeAudioEngine = null
        activeCastPeerId = null
        activeCastSessionId = null
        wanBackoff.setMediaActive(false)
        engine?.stop()
        audio?.stop()
        if (peer != null) {
            sessions[peer]?.rtcSession?.close()
            sessions[peer]?.rtcSession = null
        }
        _activeSession.value = null
    }

    fun handleIncomingRtcSignal(
        peerId: String,
        payload: JSONObject,
        replySender: (String) -> Unit,
        iceServers: Array<String> = arrayOf("stun:stun.cloudflare.com:3478", "stun:stun.l.google.com:19302"),
        onControlOpen: ((AndroidRtcPeerSession) -> Unit)? = null,
        onControlClosed: (() -> Unit)? = null,
        onControlMessage: ((ByteArray, AndroidRtcPeerSession) -> Unit)? = null
    ) {
        val kind = payload.optString("kind")
        val sessionId = payload.optString("sessionId")
        val rt = sessions.getOrPut(peerId) { PeerMediaRuntime() }

        when (kind) {
            "cast_request" -> {
                pendingCastRequestSessionId = sessionId
                _pendingCastRequestPeerId.value = peerId
                dev.coval.app.service.AndroidSynergyHub.getAppContext()?.let { ctx ->
                    runCatching { IncomingMediaRequestNotifier.notifyScreenCastRequest(ctx, peerId, sessionId) }
                }
            }
            "vcam_start" -> {
                // Explicit consent flow: NEVER auto-start Camera2 silently.
                val useFront = if (payload.has("useFront")) {
                    payload.optBoolean("useFront", false)
                } else {
                    payload.optString("windowId", "back") == "front"
                }
                val req = PendingVcamRequest(peerId, sessionId, useFront)
                _pendingVcamRequest.value = req
                dev.coval.app.service.AndroidSynergyHub.getAppContext()?.let { ctx ->
                    runCatching { IncomingMediaRequestNotifier.notifyVirtualCamRequest(ctx, req) }
                }
            }
            "vcam_switch_facing" -> {
                if (!_isVirtualCamActive.value) return
                val useFront = if (payload.has("useFront")) {
                    payload.optBoolean("useFront", false)
                } else {
                    payload.optString("windowId", "back") == "front"
                }
                val ctx = dev.coval.app.service.AndroidSynergyHub.getAppContext()
                if (ctx != null && dev.coval.app.service.MediaCastForegroundService.isRunning) {
                    runCatching {
                        ctx.startService(
                            android.content.Intent(ctx, dev.coval.app.service.MediaCastForegroundService::class.java).apply {
                                action = dev.coval.app.service.MediaCastForegroundService.ACTION_SWITCH_VCAM_FACING
                                putExtra(dev.coval.app.service.MediaCastForegroundService.EXTRA_USE_FRONT_CAMERA, useFront)
                            }
                        )
                    }
                }
            }
            "vcam_stop" -> {
                _pendingVcamRequest.value = null
                _isVirtualCamActive.value = false
                _vcamStopTick.value = _vcamStopTick.value + 1L
                val ctx = dev.coval.app.service.AndroidSynergyHub.getAppContext()
                if (ctx != null) {
                    runCatching { IncomingMediaRequestNotifier.cancelVirtualCamNotification(ctx) }
                }
                if (ctx != null && dev.coval.app.service.MediaCastForegroundService.isRunning) {
                    runCatching {
                        ctx.startService(
                            android.content.Intent(ctx, dev.coval.app.service.MediaCastForegroundService::class.java).apply {
                                action = dev.coval.app.service.MediaCastForegroundService.ACTION_STOP
                                putExtra(
                                    dev.coval.app.service.MediaCastForegroundService.EXTRA_STOP_TARGET,
                                    dev.coval.app.service.MediaCastForegroundService.STOP_TARGET_VCAM
                                )
                            }
                        )
                    }
                }
            }
            "offer" -> {
                val sdp = payload.optString("sdp")
                if (sdp.isNotBlank()) {
                    rt.rtcSession?.close()
                    lateinit var session: AndroidRtcPeerSession
                    session = AndroidRtcPeerSession(
                        peerId = peerId,
                        sessionId = sessionId,
                        bindAddress = null,
                        iceServers = iceServers,
                        onLocalSignal = { sig -> runCatching { replySender(buildSignalEnvelope(sig)) } },
                        onMediaPacket = { ch, data -> if (ch == "media-ctrl") onControlMessage?.invoke(data, session) },
                        onControlOpen = { onControlOpen?.invoke(session) },
                        onControlClosed = { onControlClosed?.invoke() }
                    )
                    rt.rtcSession = session
                    session.acceptRemoteOffer(sdp)
                } else {
                    val ack = buildSignalEnvelope(
                        RtcSignalPayload(
                            sessionId = sessionId,
                            kind = "telemetry",
                            windowId = payload.optString("windowId").takeIf { it.isNotBlank() },
                            bitrateBps = rt.abr.currentBitrateBps
                        )
                    )
                    runCatching { replySender(ack) }
                }
            }
            "answer" -> {
                val sdp = payload.optString("sdp")
                if (sdp.isNotBlank()) rt.rtcSession?.acceptRemoteAnswer(sdp)
            }
            "ice" -> {
                val cand = payload.optString("candidate")
                val mid = payload.optString("mid")
                if (cand.isNotBlank()) rt.rtcSession?.addRemoteCandidate(cand, mid)
            }
            "pli" -> {
                if (peerId == activeCastPeerId) {
                    activeCastEngine?.requestSyncFrame()
                    val srtt = payload.optDouble("srttMs", 0.0)
                    val nextBps = rt.abr.updateBitrate(getVideoBufferedBytes(peerId), srtt, 0.0, pliTriggered = true)
                    activeCastEngine?.applyBitrate(nextBps)
                    updateState(peerId, sessionId, nextBps, srtt)
                }
            }
            "telemetry" -> {
                val winId = payload.optString("windowId", "")
                if (winId.startsWith("res:") && peerId == activeCastPeerId) {
                    val edge = winId.removePrefix("res:").toIntOrNull() ?: 0
                    activeCastEngine?.setMaxLongEdge(edge)
                }
                val requestedBps = payload.optInt("bitrateBps", 0)
                if (requestedBps > 0 && peerId == activeCastPeerId) {
                    val clamped = requestedBps.coerceIn(MediaAbrController.MIN_BITRATE_BPS, 50_000_000)
                    activeCastEngine?.applyBitrate(clamped)
                    updateState(peerId, sessionId, clamped, 0.0)
                    return
                }
                if (winId.startsWith("res:")) return
                val srtt = payload.optDouble("srttMs", 0.0)
                val minRtt = if (rt.clockSync.minRttUs.isFinite()) rt.clockSync.minRttUs / 1000.0 else 0.0
                wanBackoff.updateRtt(srtt, minRtt)
                val nextBps = rt.abr.updateBitrate(getVideoBufferedBytes(peerId), srtt, minRtt, pliTriggered = false)
                if (peerId == activeCastPeerId) {
                    activeCastEngine?.applyBitrate(nextBps)
                    updateState(peerId, sessionId, nextBps, srtt)
                }
            }
            "stop" -> {
                rt.inputGuard.releaseAll()
                if (peerId == activeCastPeerId) {
                    stopActiveCast()
                } else {
                    rt.rtcSession?.close()
                    rt.rtcSession = null
                }
            }
        }
    }

    fun handleIncomingInputEvent(peerId: String, payload: JSONObject) {
        val rt = sessions.getOrPut(peerId) { PeerMediaRuntime() }
        val nowMs = SystemClock.elapsedRealtime()
        when (payload.optString("kind")) {
            "heartbeat" -> rt.inputGuard.onHeartbeat(nowMs)
            "key_down" -> {
                rt.inputGuard.onKeyState(payload.optInt("code"), true, nowMs)
                dev.coval.app.service.CovalAccessibilityService.onRemoteInput(payload)
            }
            "key_up" -> rt.inputGuard.onKeyState(payload.optInt("code"), false, nowMs)
            "mouse_btn" -> {
                rt.inputGuard.onMouseButton(payload.optInt("code"), payload.optBoolean("down"), nowMs)
                dev.coval.app.service.CovalAccessibilityService.onRemoteInput(payload)
            }
            "mouse_abs", "mouse_wheel" -> dev.coval.app.service.CovalAccessibilityService.onRemoteInput(payload)
            "release_all" -> {
                rt.inputGuard.releaseAll()
                dev.coval.app.service.CovalAccessibilityService.onRemoteInput(payload)
            }
        }
        if (rt.inputGuard.isActive) deadmanWatchdog.wake()
    }

    fun tickDeadmanGuards() {
        val nowMs = SystemClock.elapsedRealtime()
        sessions.values.forEach {
            if (it.inputGuard.checkTimeoutAndRelease(nowMs)) {
                dev.coval.app.service.CovalAccessibilityService.onRemoteInput(JSONObject().put("kind", "release_all"))
            }
        }
    }

    fun buildInputEnvelope(
        kind: String,
        code: Int = 0,
        down: Boolean = false,
        dx: Float = 0f, dy: Float = 0f,
        x: Float = 0f, y: Float = 0f,
        coordSpace: String? = null
    ): String {
        val nanos = SystemClock.elapsedRealtimeNanos()
        return MediaEnvelopeBuilder.buildInputEnvelope(
            kind = kind,
            code = code,
            down = down,
            dx = dx,
            dy = dy,
            x = x,
            y = y,
            coordSpace = coordSpace,
            seq = nanos,
            monoMs = SystemClock.elapsedRealtime()
        )
    }

    private val imeInputSeq = AtomicLong(0L)

    fun buildImeCommitEnvelope(text: String, monoMs: Long = SystemClock.elapsedRealtime()): String =
        MediaEnvelopeBuilder.buildImeCommitEnvelope(text, imeInputSeq.incrementAndGet(), monoMs)

    fun buildImeKeyEnvelope(
        key: String,
        mods: List<String>? = null,
        monoMs: Long = SystemClock.elapsedRealtime()
    ): String = MediaEnvelopeBuilder.buildImeKeyEnvelope(key, mods, imeInputSeq.incrementAndGet(), monoMs)

    fun buildSignalEnvelope(signal: RtcSignalPayload): String =
        MediaEnvelopeBuilder.buildSignalEnvelope(
            signal = signal,
            idNanos = SystemClock.elapsedRealtimeNanos(),
            monoMs = SystemClock.elapsedRealtime()
        )

    private fun updateState(peerId: String, sessionId: String, bitrateBps: Int, srttMs: Double) {
        if (peerId == activeCastPeerId) {
            _activeSession.value = ActiveMediaSessionState(
                peerId = peerId,
                sessionId = sessionId.ifBlank { activeCastSessionId.orEmpty() },
                isCastingOut = true,
                currentBitrateBps = bitrateBps,
                lastSrttMs = srttMs
            )
        }
    }
}
