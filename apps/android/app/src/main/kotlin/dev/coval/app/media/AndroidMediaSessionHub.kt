package dev.coval.app.media

import android.os.SystemClock
import dev.coval.core.media.InputDeadmanGuard
import dev.coval.core.media.MediaAbrController
import dev.coval.core.media.MediaFrameReassembler
import dev.coval.core.media.MinRttClockSync
import dev.coval.core.media.RtcSignalPayload
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap

data class ActiveMediaSessionState(
    val peerId: String,
    val sessionId: String,
    val isCastingOut: Boolean,
    val currentBitrateBps: Int,
    val lastSrttMs: Double
)

object AndroidMediaSessionHub {
    private val sessions = ConcurrentHashMap<String, PeerMediaRuntime>()
    private val _activeSession = MutableStateFlow<ActiveMediaSessionState?>(null)
    val activeSession: StateFlow<ActiveMediaSessionState?> = _activeSession.asStateFlow()

    @Volatile private var activeCastEngine: AndroidScreenCastEngine? = null
    @Volatile private var activeCastPeerId: String? = null
    @Volatile private var activeCastSessionId: String? = null

    private class PeerMediaRuntime(
        val reassembler: MediaFrameReassembler = MediaFrameReassembler(),
        val abr: MediaAbrController = MediaAbrController(),
        val clockSync: MinRttClockSync = MinRttClockSync(),
        val inputGuard: InputDeadmanGuard = InputDeadmanGuard()
    )

    fun attachCastEngine(peerId: String, sessionId: String, engine: AndroidScreenCastEngine) {
        stopActiveCast()
        activeCastPeerId = peerId
        activeCastSessionId = sessionId
        activeCastEngine = engine
        val rt = sessions.getOrPut(peerId) { PeerMediaRuntime() }
        _activeSession.value = ActiveMediaSessionState(peerId, sessionId, true, rt.abr.currentBitrateBps, 0.0)
    }

    fun stopActiveCast() {
        val engine = activeCastEngine
        activeCastEngine = null
        activeCastPeerId = null
        activeCastSessionId = null
        engine?.stop()
        _activeSession.value = null
    }

    fun handleIncomingRtcSignal(
        peerId: String,
        payload: JSONObject,
        replySender: (String) -> Unit
    ) {
        val kind = payload.optString("kind")
        val sessionId = payload.optString("sessionId")
        val rt = sessions.getOrPut(peerId) { PeerMediaRuntime() }

        when (kind) {
            "pli" -> {
                if (peerId == activeCastPeerId) {
                    activeCastEngine?.requestSyncFrame()
                    val nextBps = rt.abr.updateBitrate(0L, payload.optDouble("srttMs", 0.0), 0.0, pliTriggered = true)
                    activeCastEngine?.applyBitrate(nextBps)
                    updateState(peerId, sessionId, nextBps, payload.optDouble("srttMs", 0.0))
                }
            }
            "telemetry" -> {
                val srtt = payload.optDouble("srttMs", 0.0)
                val nextBps = rt.abr.updateBitrate(0L, srtt, if (rt.clockSync.minRttUs.isFinite()) rt.clockSync.minRttUs / 1000.0 else 0.0, pliTriggered = false)
                if (peerId == activeCastPeerId) {
                    activeCastEngine?.applyBitrate(nextBps)
                    updateState(peerId, sessionId, nextBps, srtt)
                }
            }
            "stop" -> {
                if (peerId == activeCastPeerId) {
                    stopActiveCast()
                }
            }
            "offer" -> {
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
    }

    fun handleIncomingInputEvent(peerId: String, payload: JSONObject) {
        val rt = sessions.getOrPut(peerId) { PeerMediaRuntime() }
        val nowMs = SystemClock.elapsedRealtime()
        when (payload.optString("kind")) {
            "heartbeat" -> rt.inputGuard.onHeartbeat(nowMs)
            "key_down" -> rt.inputGuard.onKeyState(payload.optInt("code"), true, nowMs)
            "key_up" -> rt.inputGuard.onKeyState(payload.optInt("code"), false, nowMs)
            "mouse_btn" -> rt.inputGuard.onMouseButton(payload.optInt("code"), payload.optBoolean("down"), nowMs)
            "release_all" -> rt.inputGuard.releaseAll()
        }
    }

    fun tickDeadmanGuards() {
        val nowMs = SystemClock.elapsedRealtime()
        sessions.values.forEach { it.inputGuard.checkTimeoutAndRelease(nowMs) }
    }

    fun buildSignalEnvelope(signal: RtcSignalPayload): String {
        val payload = JSONObject().apply {
            put("sessionId", signal.sessionId)
            put("kind", signal.kind)
            signal.sdp?.let { put("sdp", it) }
            signal.candidate?.let { put("candidate", it) }
            signal.mid?.let { put("mid", it) }
            signal.windowId?.let { put("windowId", it) }
            signal.streamEpoch?.let { put("streamEpoch", it) }
            signal.srttMs?.let { put("srttMs", it) }
            signal.bitrateBps?.let { put("bitrateBps", it) }
        }
        return JSONObject().apply {
            put("v", 5)
            put("id", "rtc-${SystemClock.elapsedRealtimeNanos()}")
            put("monoMs", SystemClock.elapsedRealtime())
            put("type", "rtc_signal")
            put("payload", payload)
        }.toString()
    }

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
