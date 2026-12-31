package dev.coval.core.transport

import java.security.MessageDigest

data class ClipboardValidationResult(
    val allowed: Boolean,
    val normalizedMimeType: String?,
    val contentSha256Hex: String?,
    val rejectReason: String?,
)

class ClipboardPayloadGuard(
    private val echoWindowMs: Long = DEFAULT_ECHO_WINDOW_MS,
    private val maxEchoEntries: Int = DEFAULT_MAX_ECHO_ENTRIES,
) {
    init {
        require(echoWindowMs > 0L) { "echoWindowMs must be positive." }
        require(maxEchoEntries > 0) { "maxEchoEntries must be positive." }
    }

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
        pruneExpired(nowMs)
        val expiresAt = recentRemoteDigests[digest]
        if (expiresAt != null && expiresAt > nowMs) {
            return ClipboardValidationResult(false, normalized, digest, "echo_suppressed")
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
        pruneExpired(nowMs)
        if (digest !in recentRemoteDigests && recentRemoteDigests.size >= maxEchoEntries) {
            val oldestKey = recentRemoteDigests.keys.firstOrNull()
            if (oldestKey != null) recentRemoteDigests.remove(oldestKey)
        }
        recentRemoteDigests[digest] = nowMs + echoWindowMs
        return ClipboardValidationResult(true, normalized, digest, null)
    }

    private fun pruneExpired(nowMs: Long) {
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
            val baseType = rawMimeType.substringBefore(';').trim().lowercase()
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
