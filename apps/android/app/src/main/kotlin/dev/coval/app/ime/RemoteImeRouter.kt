package dev.coval.app.ime

import android.content.Context
import android.os.Environment
import android.os.SystemClock
import android.util.Base64
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.CovalAccessibilityService
import org.json.JSONObject
import java.io.File
import java.util.concurrent.atomic.AtomicLong

/**
 * 3-tier remote IME & clipboard router:
 * Tier 1: CovalGboardBridgeService (full Unicode/CJK, logical keys, editor actions, hide lease, bg clipboard)
 * Tier 2: BridgeInputMethodService (fallback when user explicitly switched to Coval Bridge IME)
 * Tier 3: CovalAccessibilityService (ACTION_SET_TEXT / ACTION_PASTE best-effort fallback)
 */
object RemoteImeRouter {
    private val hideLeaseManager = ImeHideLeaseManager()
    val imageDedup = ImagePerceptualDedup()
    private val localClipSeq = AtomicLong(1L)

    @Volatile var lastRemoteFocused: Boolean = false
        private set
    @Volatile var lastPrivacyBlocked: Boolean = false
        private set

    fun handleIncomingImeControl(peerId: String, type: String, payload: JSONObject) {
        val nowMono = SystemClock.elapsedRealtime()
        when (type) {
            "ime_commit" -> {
                val text = payload.optString("text", "")
                val seq = payload.optLong("inputSeq", 0L)
                if (text.isEmpty()) return
                renewHideLeaseIfNeeded(peerId, nowMono)
                routeCommitText(text, seq)
            }
            "ime_key" -> {
                val keyName = payload.optString("key", "")
                val logicalKey = CovalGboardBridgeContract.parseLogicalKey(keyName)
                if (logicalKey == 0) return
                val modsArr = payload.optJSONArray("mods") ?: payload.optJSONArray("modifiers")
                val mods = buildList {
                    if (modsArr != null) {
                        for (i in 0 until modsArr.length()) {
                            add(modsArr.optString(i))
                        }
                    }
                }
                val modMask = CovalGboardBridgeContract.parseModifiers(mods)
                val seq = payload.optLong("inputSeq", 0L)
                renewHideLeaseIfNeeded(peerId, nowMono)
                routeDispatchKey(logicalKey, modMask, seq)
            }
            "ime_action" -> {
                val action = CovalGboardBridgeContract.parseEditorAction(payload.optString("action", ""))
                val seq = payload.optLong("inputSeq", 0L)
                if (action == 0) return
                renewHideLeaseIfNeeded(peerId, nowMono)
                if (CovalGboardBridgeService.isBridgeReady()) {
                    CovalGboardBridgeService.performEditorAction(action, seq)
                } else {
                    BridgeInputMethodService.performEditorAction(action)
                }
            }
            "ime_reset" -> {
                val updated = hideLeaseManager.releaseLease(peerId, nowMono)
                if (updated != null && CovalGboardBridgeService.isBridgeReady()) {
                    CovalGboardBridgeService.updateHideLease(updated)
                }
                if (CovalGboardBridgeService.isBridgeReady()) {
                    CovalGboardBridgeService.resetImeSession()
                }
            }
            "clipboard_ack" -> {
                // Origin-Only delivery acknowledgement from peer (available for diagnostics/metrics)
            }
        }
    }

    fun onPeerDisconnected(peerId: String) {
        val updated = hideLeaseManager.releaseLease(peerId, SystemClock.elapsedRealtime())
        if (updated != null && CovalGboardBridgeService.isBridgeReady()) {
            CovalGboardBridgeService.updateHideLease(updated)
        }
    }

    fun onLocalImeStateChanged(focused: Boolean, inputType: Int, imeOptions: Int, privacyBlocked: Boolean) {
        lastRemoteFocused = focused
        lastPrivacyBlocked = privacyBlocked
        val payload = JSONObject().apply {
            put("focused", focused)
            put("inputSensitive", privacyBlocked)
            put("isDefaultIme", false)
            put("hideSoftInput", false)
            put("inputType", inputType)
            put("imeOptions", imeOptions)
            put("bridgeReady", CovalGboardBridgeService.isBridgeReady())
        }
        AndroidSynergyHub.broadcastControlToOnlinePeers("ime_state", payload)
    }

    fun onLocalGboardClipboardText(context: Context, text: String, timestampMs: Long) {
        if (text.isBlank()) return
        val clipSeq = localClipSeq.incrementAndGet()
        AndroidSynergyHub.publishLocalTextFromBridge(context, text, clipSeq)
    }

    fun onLocalGboardClipboardImage(context: Context, bytes: ByteArray, mimeType: String, timestampMs: Long) {
        if (bytes.isEmpty()) return
        if (imageDedup.isDuplicateOrRecordBytes(bytes)) return
        val clipSeq = localClipSeq.incrementAndGet()
        AndroidSynergyHub.publishLocalImageClipboard(context, bytes) { hash, devName ->
            JSONObject().apply {
                put("text", "")
                put("sha256", hash)
                put("sourceDeviceName", devName)
                put("sourcePeerId", dev.coval.app.security.AndroidIdentityStore.loadOrCreate().deviceId)
                put("clipSeq", clipSeq)
                put("isSensitive", false)
                put("imageMime", mimeType)
                if (bytes.size > 256 * 1024) {
                    val ext = if (mimeType.contains("jpeg", true) || mimeType.contains("jpg", true)) "jpg" else "png"
                    val blobDir = File(Environment.getExternalStorageDirectory(), ".coval_clip_blobs").apply { mkdirs() }
                    val blobFile = File(blobDir, "${hash.take(16)}.$ext")
                    runCatching { blobFile.writeBytes(bytes) }
                    put("blobPath", "/.coval_clip_blobs/${blobFile.name}")
                    put("blobSize", bytes.size.toLong())
                } else {
                    put("imageB64", Base64.encodeToString(bytes, Base64.NO_WRAP))
                }
            }
        }
    }

    /**
     * Forwards incoming remote clipboard text to Gboard Bridge when paired & online,
     * returning true if applied via Bridge (and sends clipboard_ack back to sender).
     */
    fun onRemoteClipboardTextReceived(peerId: String, text: String, clipSeq: Long): Boolean {
        if (!CovalGboardBridgeService.isBridgeReady()) return false
        return CovalGboardBridgeService.applyRemoteTextClip(text, clipSeq) { applied ->
            if (clipSeq > 0L) sendClipboardAck(peerId, clipSeq, applied)
        }
    }

    fun onRemoteClipboardImageReceived(peerId: String, bytes: ByteArray, mimeType: String, clipSeq: Long): Boolean {
        if (!CovalGboardBridgeService.isBridgeReady()) return false
        return CovalGboardBridgeService.applyRemoteImageClip(bytes, mimeType, clipSeq) { applied ->
            if (clipSeq > 0L) sendClipboardAck(peerId, clipSeq, applied)
        }
    }

    private fun sendClipboardAck(peerId: String, clipSeq: Long, applied: Boolean) {
        val payload = JSONObject().apply {
            put("clipSeq", clipSeq)
            put("applied", applied)
        }
        AndroidSynergyHub.sendControlToPeer(peerId, "clipboard_ack", payload)
    }

    private fun renewHideLeaseIfNeeded(peerId: String, nowMonoMs: Long) {
        if (!CovalGboardBridgeService.isBridgeReady()) return
        val updated = hideLeaseManager.renewLease(peerId, nowMonoMs)
        if (updated != null) {
            CovalGboardBridgeService.updateHideLease(updated)
        }
    }

    private fun routeCommitText(text: String, seq: Long) {
        if (CovalGboardBridgeService.isBridgeReady()) {
            val status = CovalGboardBridgeService.commitText(text, seq)
            if (status == CovalGboardBridgeContract.STATUS_OK ||
                status == CovalGboardBridgeContract.STATUS_DENIED_PRIVACY_GATE
            ) {
                return
            }
        }
        if (BridgeInputMethodService.commitText(text)) return
        CovalAccessibilityService.injectTextFallback(text)
    }

    private fun routeDispatchKey(logicalKey: Int, modifiers: Int, seq: Long) {
        if (CovalGboardBridgeService.isBridgeReady()) {
            val status = CovalGboardBridgeService.dispatchKey(logicalKey, modifiers, seq)
            if (status == CovalGboardBridgeContract.STATUS_OK ||
                status == CovalGboardBridgeContract.STATUS_DENIED_PRIVACY_GATE
            ) {
                return
            }
        }
        if (BridgeInputMethodService.dispatchLogicalKey(logicalKey)) return
        if (logicalKey == CovalGboardBridgeContract.KEY_PASTE) {
            CovalAccessibilityService.performPasteFallback()
        }
    }
}
