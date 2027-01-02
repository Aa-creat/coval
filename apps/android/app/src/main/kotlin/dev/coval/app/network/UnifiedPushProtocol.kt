package dev.coval.app.network

import dev.coval.core.transport.DoorbellCrypto
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import java.net.URI
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Pure Kotlin UnifiedPush v2/v3 protocol helpers and zero-metadata E2EE wake doorbell matcher.
 * Zero `android.*` dependencies so every parsing, SSRF/endpoint guard, and multi-peer
 * decryption path is directly covered by JVM unit tests (#115 P1-7).
 */
object UnifiedPushProtocol {
    const val ACTION_NEW_ENDPOINT = "org.unifiedpush.android.connector.NEW_ENDPOINT"
    const val ACTION_REGISTRATION_FAILED = "org.unifiedpush.android.connector.REGISTRATION_FAILED"
    const val ACTION_UNREGISTERED = "org.unifiedpush.android.connector.UNREGISTERED"
    const val ACTION_MESSAGE = "org.unifiedpush.android.connector.MESSAGE"

    const val ACTION_DISTRIBUTOR_REGISTER = "org.unifiedpush.android.distributor.REGISTER"
    const val ACTION_DISTRIBUTOR_UNREGISTER = "org.unifiedpush.android.distributor.UNREGISTER"

    const val EXTRA_TOKEN = "token"
    const val EXTRA_ENDPOINT = "endpoint"
    const val EXTRA_BYTES_MESSAGE = "bytesMessage"
    const val EXTRA_MESSAGE = "message"
    const val EXTRA_APPLICATION = "application"
    const val EXTRA_PI = "pi"
    const val EXTRA_REASON = "reason"

    const val DEFAULT_INSTANCE_TOKEN = "coval_wake_v5"
    const val WAKE_PAYLOAD_TYPE = "coval_wake_v5"
    const val MAX_ENDPOINT_LENGTH = 512
    const val MAX_MESSAGE_BYTES = 8 * 1024
    const val MAX_DOORBELL_B64_LEN = 2048

    private val json = Json { ignoreUnknownKeys = true }
    private val ipv4Regex = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    private val numericHostRegex = Regex("""^(0x[0-9a-f]+|\d+)$""", RegexOption.IGNORE_CASE)
    private val base64Regex = Regex("""^[A-Za-z0-9+/=_-]+$""")
    private val hex64Regex = Regex("""^[0-9a-fA-F]{64}$""")

    data class ParsedWakeMessage(
        val e2eeDoorbellB64: String,
        val peerDeviceId: String? = null,
        val tsMs: Long? = null,
    )

    data class MatchedDoorbell(
        val peerDeviceId: String,
        val decryptedUtf8: String,
    )

    /**
     * Validates a UnifiedPush endpoint URL received from a distributor.
     * Mirrors Edge `parseSafeUnifiedPushEndpoint` rules (HTTPS only, public domain host, <= 512 chars).
     */
    fun isValidHttpsPushEndpoint(rawEndpoint: String?): Boolean {
        val trimmed = rawEndpoint?.trim().orEmpty()
        if (trimmed.isEmpty() || trimmed.length > MAX_ENDPOINT_LENGTH) return false
        if (trimmed.any { it.code <= 0x1F || it.code == 0x7F }) return false

        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return false
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        if (!uri.userInfo.isNullOrEmpty()) return false

        val host = uri.host?.lowercase()?.trimEnd('.') ?: return false
        if (host.isEmpty() || host.length > 253) return false
        if (host.startsWith("[") || host.contains(":")) return false
        if (ipv4Regex.matches(host) || numericHostRegex.matches(host)) return false
        if (!host.contains('.')) return false
        if (
            host == "localhost" ||
            host.endsWith(".localhost") ||
            host.endsWith(".local") ||
            host.endsWith(".internal") ||
            host.endsWith(".home.arpa") ||
            host.endsWith(".lan")
        ) {
            return false
        }

        val labels = host.split('.')
        if (labels.any { it.isEmpty() || it.length > 63 || it.startsWith('-') || it.endsWith('-') }) {
            return false
        }
        val tld = labels.last()
        if (tld.all { it.isDigit() }) return false
        return true
    }

    /**
     * Parses a UnifiedPush `MESSAGE` payload sent by Coval `WakeGateDO` (`type = "coval_wake_v5"`).
     */
    fun parseIncomingWakeMessage(rawBytes: ByteArray?): ParsedWakeMessage? {
        if (rawBytes == null || rawBytes.isEmpty() || rawBytes.size > MAX_MESSAGE_BYTES) return null
        val text = runCatching { String(rawBytes, StandardCharsets.UTF_8) }.getOrNull()?.trim() ?: return null
        if (text.isEmpty() || !text.startsWith("{")) return null

        val obj = runCatching { json.parseToJsonElement(text).jsonObject }.getOrNull() ?: return null
        val type = (obj["type"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
        if (type != WAKE_PAYLOAD_TYPE) return null

        val b64 = (obj["e2eeDoorbellB64"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.trim().orEmpty()
        if (b64.isEmpty() || b64.length > MAX_DOORBELL_B64_LEN || !base64Regex.matches(b64)) {
            return null
        }

        val peerId = (obj["peerDeviceId"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
            ?.trim()?.takeIf { hex64Regex.matches(it) }?.lowercase()
        val tsMs = (obj["tsMs"] as? JsonPrimitive)?.contentOrNull?.trim()?.toLongOrNull()
        return ParsedWakeMessage(
            e2eeDoorbellB64 = b64,
            peerDeviceId = peerId,
            tsMs = tsMs,
        )
    }

    /**
     * Decrypts a base64 E2EE wake doorbell blob (`DoorbellCrypto`) using either the explicitly
     * named trusted peer or by trial-decrypting across all trusted peer `pairKey32` entries
     * (supporting zero-metadata WakeGateDO push payloads that omit `peerDeviceId`).
     */
    fun matchAndDecryptDoorbell(
        localDeviceId: String,
        e2eeDoorbellB64: String,
        candidatePeerKeys: Map<String, ByteArray>,
        explicitPeerId: String? = null,
    ): MatchedDoorbell? {
        val normalizedLocal = localDeviceId.trim().lowercase()
        if (normalizedLocal.isEmpty() || candidatePeerKeys.isEmpty()) return null

        val blob = decodeDoorbellBase64(e2eeDoorbellB64) ?: return null
        val aad = normalizedLocal.toByteArray(StandardCharsets.UTF_8)
        val normalizedExplicit = explicitPeerId?.trim()?.takeIf { it.isNotEmpty() }?.lowercase()

        for ((peerId, pairKey) in candidatePeerKeys) {
            if (normalizedExplicit != null && !peerId.equals(normalizedExplicit, ignoreCase = true)) {
                continue
            }
            if (pairKey.size != 32) continue
            val plain = runCatching {
                DoorbellCrypto.decryptDoorbell(pairKey, blob, aad)
            }.getOrNull() ?: continue
            val utf8 = String(plain, StandardCharsets.UTF_8)
            if (utf8.startsWith("wake|")) {
                return MatchedDoorbell(peerDeviceId = peerId.lowercase(), decryptedUtf8 = utf8)
            }
        }
        return null
    }

    private fun decodeDoorbellBase64(raw: String): ByteArray? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.length > MAX_DOORBELL_B64_LEN) return null
        return runCatching { Base64.getDecoder().decode(trimmed) }.getOrNull()
            ?: runCatching { Base64.getUrlDecoder().decode(trimmed) }.getOrNull()
    }
}
