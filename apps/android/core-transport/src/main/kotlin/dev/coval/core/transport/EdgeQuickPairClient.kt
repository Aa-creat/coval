package dev.coval.core.transport

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HttpsURLConnection

@Serializable
private data class EdgeQuickPairCreateRequestDto(
    val targetDeviceId: String,
    val ephemeralPubKeyB64: String,
    val alg: String = EdgeQuickPairClient.ALG_X25519,
    val ttlSec: Int? = null,
    val initiatorLabel: String? = null,
)

@Serializable
private data class EdgeQuickPairAcceptRequestDto(
    val requestId: String,
    val responderEphemeralPubKeyB64: String,
    val alg: String = EdgeQuickPairClient.ALG_X25519,
    val kemCiphertextB64: String? = null,
)

@Serializable
private data class EdgeQuickPairRejectRequestDto(
    val requestId: String,
    val action: String,
)

@Serializable
data class EdgeQuickPairItem(
    val requestId: String,
    val initiatorDeviceId: String,
    val targetDeviceId: String,
    val alg: String,
    val status: String,
    val createdAtMs: Long,
    val expiresAtMs: Long,
    val initiatorLabel: String? = null,
    val initiatorEphemeralPubKeyB64: String? = null,
    val responderEphemeralPubKeyB64: String? = null,
    val kemCiphertextB64: String? = null,
)

@Serializable
private data class EdgeQuickPairCreateResponseDto(
    val ok: Boolean = false,
    val requestId: String? = null,
    val expiresAtMs: Long? = null,
    val error: String? = null,
)

@Serializable
private data class EdgeQuickPairPendingResponseDto(
    val ok: Boolean = false,
    val requests: List<EdgeQuickPairItem> = emptyList(),
    val error: String? = null,
)

@Serializable
private data class EdgeQuickPairStatusResponseDto(
    val ok: Boolean = false,
    val request: EdgeQuickPairItem? = null,
    val status: String? = null,
    val error: String? = null,
)

data class EdgeQuickPairCreateOutcome(
    val statusCode: Int,
    val ok: Boolean,
    val requestId: String? = null,
    val expiresAtMs: Long? = null,
    val error: String? = null,
)

data class EdgeQuickPairPendingOutcome(
    val statusCode: Int,
    val ok: Boolean,
    val requests: List<EdgeQuickPairItem> = emptyList(),
    val error: String? = null,
)

data class EdgeQuickPairStatusOutcome(
    val statusCode: Int,
    val ok: Boolean,
    val request: EdgeQuickPairItem? = null,
    val status: String? = null,
    val error: String? = null,
)

data class EdgeQuickPairHttpRawResponse(
    val statusCode: Int,
    val bodyText: String,
)

fun interface EdgeQuickPairHttpTransport {
    fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        bodyBytes: ByteArray?,
    ): EdgeQuickPairHttpRawResponse
}

/**
 * HTTPS-only client for same-account cross-network quick-pairing routes
 * (/v1/pair/request, /v1/pair/pending, /v1/pair/accept, /v1/pair/reject, /v1/pair/status)
 * supporting X25519 and hybrid post-quantum X25519MLKEM768 key exchange.
 */
class EdgeQuickPairClient(
    private val defaultPopSigner: EdgeRequestPopSigner? = null,
    private val transport: EdgeQuickPairHttpTransport = DefaultHttpsTransport,
) {
    fun createRequest(
        baseUrl: String,
        targetDeviceId: String,
        ephemeralPubKeyB64: String,
        alg: String = ALG_X25519,
        ttlSec: Int? = null,
        initiatorLabel: String? = null,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeQuickPairCreateOutcome {
        val endpoint = buildEndpointUrl(baseUrl, REQUEST_PATH)
        val signer = resolveSigner(popSigner)
        val normTarget = validateHex64(targetDeviceId)
        val cleanAlg = validateAlg(alg)
        val cleanPub = validateB64Field(ephemeralPubKeyB64, "ephemeralPubKeyB64", 32, 4096)
        val cleanLabel = validateOptionalLabel(initiatorLabel)
        if (ttlSec != null) {
            require(ttlSec in 10..180) { "ttlSec must be in [10, 180]." }
        }
        val payload = EdgeQuickPairCreateRequestDto(normTarget, cleanPub, cleanAlg, ttlSec, cleanLabel)
        val body = json.encodeToString(EdgeQuickPairCreateRequestDto.serializer(), payload)
            .toByteArray(Charsets.UTF_8)
        val resp = sendSigned("POST", endpoint, REQUEST_PATH, body, signer)
        val dto = parseOrNull(resp.bodyText, EdgeQuickPairCreateResponseDto.serializer())
        val ok = resp.statusCode in 200..299 && (dto?.ok == true)
        return EdgeQuickPairCreateOutcome(
            statusCode = resp.statusCode,
            ok = ok,
            requestId = dto?.requestId,
            expiresAtMs = dto?.expiresAtMs,
            error = if (ok) null else dto?.error ?: "http_${resp.statusCode}",
        )
    }

    fun listPending(
        baseUrl: String,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeQuickPairPendingOutcome {
        val endpoint = buildEndpointUrl(baseUrl, PENDING_PATH)
        val signer = resolveSigner(popSigner)
        val resp = sendSigned("GET", endpoint, PENDING_PATH, null, signer)
        val dto = parseOrNull(resp.bodyText, EdgeQuickPairPendingResponseDto.serializer())
        val ok = resp.statusCode in 200..299 && (dto?.ok == true)
        return EdgeQuickPairPendingOutcome(
            statusCode = resp.statusCode,
            ok = ok,
            requests = dto?.requests.orEmpty(),
            error = if (ok) null else dto?.error ?: "http_${resp.statusCode}",
        )
    }

    fun acceptRequest(
        baseUrl: String,
        requestId: String,
        responderEphemeralPubKeyB64: String,
        alg: String = ALG_X25519,
        kemCiphertextB64: String? = null,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeQuickPairStatusOutcome {
        val endpoint = buildEndpointUrl(baseUrl, ACCEPT_PATH)
        val signer = resolveSigner(popSigner)
        val cleanId = validateRequestId(requestId)
        val cleanAlg = validateAlg(alg)
        val cleanPub = validateB64Field(responderEphemeralPubKeyB64, "responderEphemeralPubKeyB64", 32, 4096)
        val cleanCt = kemCiphertextB64?.let { validateB64Field(it, "kemCiphertextB64", 32, 8192) }
        val payload = EdgeQuickPairAcceptRequestDto(cleanId, cleanPub, cleanAlg, cleanCt)
        val body = json.encodeToString(EdgeQuickPairAcceptRequestDto.serializer(), payload)
            .toByteArray(Charsets.UTF_8)
        val resp = sendSigned("POST", endpoint, ACCEPT_PATH, body, signer)
        val dto = parseOrNull(resp.bodyText, EdgeQuickPairStatusResponseDto.serializer())
        val ok = resp.statusCode in 200..299 && (dto?.ok == true)
        return EdgeQuickPairStatusOutcome(
            statusCode = resp.statusCode,
            ok = ok,
            request = dto?.request,
            status = dto?.status ?: dto?.request?.status,
            error = if (ok) null else dto?.error ?: "http_${resp.statusCode}",
        )
    }

    fun rejectOrCancel(
        baseUrl: String,
        requestId: String,
        action: String,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeQuickPairStatusOutcome {
        val endpoint = buildEndpointUrl(baseUrl, REJECT_PATH)
        val signer = resolveSigner(popSigner)
        val cleanId = validateRequestId(requestId)
        require(action == "reject" || action == "cancel") { "action must be 'reject' or 'cancel'." }
        val payload = EdgeQuickPairRejectRequestDto(cleanId, action)
        val body = json.encodeToString(EdgeQuickPairRejectRequestDto.serializer(), payload)
            .toByteArray(Charsets.UTF_8)
        val resp = sendSigned("POST", endpoint, REJECT_PATH, body, signer)
        val dto = parseOrNull(resp.bodyText, EdgeQuickPairStatusResponseDto.serializer())
        val ok = resp.statusCode in 200..299 && (dto?.ok == true)
        return EdgeQuickPairStatusOutcome(
            statusCode = resp.statusCode,
            ok = ok,
            request = dto?.request,
            status = dto?.status ?: dto?.request?.status,
            error = if (ok) null else dto?.error ?: "http_${resp.statusCode}",
        )
    }

    fun getStatus(
        baseUrl: String,
        requestId: String,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeQuickPairStatusOutcome {
        val cleanId = validateRequestId(requestId)
        val encoded = URLEncoder.encode(cleanId, "UTF-8")
        val endpoint = buildEndpointUrl(baseUrl, "$STATUS_PATH?requestId=$encoded")
        val signer = resolveSigner(popSigner)
        // Per coval-edge-req-v1, PoP signs the canonical path without query string.
        val resp = sendSigned("GET", endpoint, STATUS_PATH, null, signer)
        val dto = parseOrNull(resp.bodyText, EdgeQuickPairStatusResponseDto.serializer())
        val ok = resp.statusCode in 200..299 && (dto?.ok == true)
        return EdgeQuickPairStatusOutcome(
            statusCode = resp.statusCode,
            ok = ok,
            request = dto?.request,
            status = dto?.status ?: dto?.request?.status,
            error = if (ok) null else dto?.error ?: "http_${resp.statusCode}",
        )
    }

    private fun sendSigned(
        method: String,
        endpoint: String,
        canonicalPath: String,
        bodyBytes: ByteArray?,
        signer: EdgeRequestPopSigner,
    ): EdgeQuickPairHttpRawResponse {
        val headers = LinkedHashMap<String, String>()
        headers.putAll(signer(method, canonicalPath, bodyBytes ?: ByteArray(0)).toHeaderMap())
        if (bodyBytes != null) {
            headers["Content-Type"] = JSON_CONTENT_TYPE
        }
        return transport.execute(method, endpoint, headers, bodyBytes)
    }

    private fun resolveSigner(popSigner: EdgeRequestPopSigner?): EdgeRequestPopSigner =
        requireNotNull(popSigner ?: defaultPopSigner) { "A per-device popSigner is required." }

    private fun <T> parseOrNull(raw: String, serializer: kotlinx.serialization.KSerializer<T>): T? {
        if (raw.isBlank()) return null
        return runCatching { json.decodeFromString(serializer, raw) }.getOrNull()
    }

    companion object {
        const val ALG_X25519 = "X25519"
        const val ALG_X25519_MLKEM768 = "X25519MLKEM768"
        const val REQUEST_PATH = "/v1/pair/request"
        const val PENDING_PATH = "/v1/pair/pending"
        const val ACCEPT_PATH = "/v1/pair/accept"
        const val REJECT_PATH = "/v1/pair/reject"
        const val STATUS_PATH = "/v1/pair/status"
        private const val JSON_CONTENT_TYPE = "application/json; charset=utf-8"

        private val json = Json {
            ignoreUnknownKeys = true
            explicitNulls = false
        }

        private fun buildEndpointUrl(baseUrl: String, pathAndQuery: String): String {
            val trimmed = baseUrl.trim()
            val uri = runCatching { URI(trimmed) }.getOrNull()
            require(uri != null && uri.scheme.equals("https", ignoreCase = true) && !uri.host.isNullOrBlank()) {
                "Edge baseUrl must be a valid https:// URL."
            }
            return trimmed.trimEnd('/') + pathAndQuery
        }

        private fun validateAlg(alg: String): String {
            require(alg == ALG_X25519 || alg == ALG_X25519_MLKEM768) {
                "Unsupported quick-pair algorithm: $alg"
            }
            return alg
        }

        private fun validateHex64(deviceId: String): String {
            val norm = deviceId.trim().lowercase()
            require(norm.length == 64 && norm.all { it in '0'..'9' || it in 'a'..'f' }) {
                "deviceId must be 64 lowercase hex characters."
            }
            return norm
        }

        private fun validateRequestId(requestId: String): String {
            val trimmed = requestId.trim()
            require(
                trimmed.length in 8..128 &&
                    trimmed.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' || it == '_' },
            ) { "requestId contains invalid characters." }
            return trimmed
        }

        private fun validateB64Field(value: String, name: String, minLen: Int, maxLen: Int): String {
            val trimmed = value.trim()
            require(
                trimmed.length in minLen..maxLen &&
                    trimmed.all {
                        it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' ||
                            it == '-' || it == '_' || it == '+' || it == '/' || it == '='
                    },
            ) { "$name has invalid length or encoding." }
            return trimmed
        }

        private fun validateOptionalLabel(label: String?): String? {
            if (label == null) return null
            require(label.length <= 64 && label.none { it.code < 0x20 || it.code == 0x7F }) {
                "initiatorLabel is too long or contains control characters."
            }
            return label.trim().ifEmpty { null }
        }

        private val DefaultHttpsTransport = EdgeQuickPairHttpTransport { method, url, headers, bodyBytes ->
            val conn = (URL(url).openConnection() as HttpsURLConnection).apply {
                requestMethod = method
                connectTimeout = 8_000
                readTimeout = 10_000
                useCaches = false
                instanceFollowRedirects = false
                headers.forEach { (k, v) -> setRequestProperty(k, v) }
                if (bodyBytes != null) {
                    doOutput = true
                    setFixedLengthStreamingMode(bodyBytes.size)
                }
            }
            try {
                if (bodyBytes != null) {
                    conn.outputStream.use { it.write(bodyBytes) }
                }
                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                EdgeQuickPairHttpRawResponse(code, text)
            } finally {
                conn.disconnect()
            }
        }
    }
}
