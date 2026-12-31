package dev.coval.core.transport

import java.security.MessageDigest
import java.util.Locale

data class ClipboardValidationResult(
    val allowed: Boolean,
    val normalizedMimeType: String?,
    val contentSha256Hex: String?,
    val rejectReason: String?,
)

/**
 * Validates clipboard payloads and suppresses inbound-to-outbound echo loops.
 * Callers should supply monotonic millisecond timestamps for [nowMs].
 */
class ClipboardPayloadGuard(
    private val echoWindowMs: Long = DEFAULT_ECHO_WINDOW_MS,
    private val maxEchoEntries: Int = DEFAULT_MAX_ECHO_ENTRIES,
) {
    init {
        require(echoWindowMs > 0L) { "echoWindowMs must be positive." }
        require(maxEchoEntries > 0) { "maxEchoEntries must be positive." }
    }

    private val lock = Any()
    private val recentRemoteDigests = LinkedHashMap<String, Long>()

    fun evaluateOutbound(
        mimeType: String?,
        payload: ByteArray,
        isSensitive: Boolean,
        nowMs: Long,
    ): ClipboardValidationResult {
        if (nowMs <= 0L) {
            return ClipboardValidationResult(false, null, null, "invalid_timestamp")
        }
        if (isSensitive) {
            return ClipboardValidationResult(false, null, null, "sensitive_content_blocked")
        }
        val normalized = normalizeAllowedMimeType(mimeType)
            ?: return ClipboardValidationResult(false, null, null, "unsupported_mime_type")
        if (payload.isEmpty()) {
            return ClipboardValidationResult(false, normalized, null, "empty_payload")
        }
        val maxBytes = if (normalized in TEXT_MIME_TYPES) MAX_TEXT_BYTES else MAX_IMAGE_BYTES
        if (payload.size > maxBytes) {
            return ClipboardValidationResult(false, normalized, null, "payload_too_large")
        }

        val digest = computeDigestHex(normalized, payload)
        synchronized(lock) {
            pruneExpiredLocked(nowMs)
            val expiresAt = recentRemoteDigests[digest]
            if (expiresAt != null && expiresAt > nowMs) {
                return ClipboardValidationResult(false, normalized, digest, "echo_suppressed")
            }
        }

        return ClipboardValidationResult(true, normalized, digest, null)
    }

    fun recordInbound(
        mimeType: String?,
        payload: ByteArray,
        nowMs: Long,
    ): ClipboardValidationResult {
        if (nowMs <= 0L) {
            return ClipboardValidationResult(false, null, null, "invalid_timestamp")
        }
        val normalized = normalizeAllowedMimeType(mimeType)
            ?: return ClipboardValidationResult(false, null, null, "unsupported_mime_type")
        if (payload.isEmpty()) {
            return ClipboardValidationResult(false, normalized, null, "empty_payload")
        }
        val maxBytes = if (normalized in TEXT_MIME_TYPES) MAX_TEXT_BYTES else MAX_IMAGE_BYTES
        if (payload.size > maxBytes) {
            return ClipboardValidationResult(false, normalized, null, "payload_too_large")
        }

        val digest = computeDigestHex(normalized, payload)
        val expiresAt = if (nowMs > Long.MAX_VALUE - echoWindowMs) Long.MAX_VALUE else nowMs + echoWindowMs

        synchronized(lock) {
            pruneExpiredLocked(nowMs)
            if (digest in recentRemoteDigests) {
                recentRemoteDigests.remove(digest)
            } else if (recentRemoteDigests.size >= maxEchoEntries) {
                val oldestKey = recentRemoteDigests.keys.firstOrNull()
                if (oldestKey != null) recentRemoteDigests.remove(oldestKey)
            }
            recentRemoteDigests[digest] = expiresAt
        }

        return ClipboardValidationResult(true, normalized, digest, null)
    }

    private fun pruneExpiredLocked(nowMs: Long) {
        val it = recentRemoteDigests.entries.iterator()
        while (it.hasNext()) {
            if (it.next().value <= nowMs) it.remove()
        }
    }

    companion object {
        const val MAX_TEXT_BYTES = 256 * 1024
        const val MAX_IMAGE_BYTES = 8 * 1024 * 1024
        const val DEFAULT_ECHO_WINDOW_MS = 5_000L
        const val DEFAULT_MAX_ECHO_ENTRIES = 64

        private val TEXT_MIME_TYPES = setOf("text/plain", "text/uri-list")
        private val IMAGE_MIME_TYPES = setOf("image/png", "image/jpeg", "image/webp")

        fun normalizeAllowedMimeType(rawMimeType: String?): String? {
            if (rawMimeType.isNullOrBlank()) return null
            for (ch in rawMimeType) {
                if (ch < ' ' || ch == '\u007F') return null
            }
            val baseType = rawMimeType.substringBefore(';').trim().lowercase(Locale.ROOT)
            return if (baseType in TEXT_MIME_TYPES || baseType in IMAGE_MIME_TYPES) baseType else null
        }

        fun computeDigestHex(normalizedMime: String, payload: ByteArray): String {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(normalizedMime.toByteArray(Charsets.UTF_8))
            md.update(0.toByte())
            md.update(payload)
            return md.digest().joinToString("") { "%02x".format(it) }
        }
    }
}
