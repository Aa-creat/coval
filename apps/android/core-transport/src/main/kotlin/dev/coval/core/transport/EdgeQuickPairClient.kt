package dev.coval.core.transport

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HttpsURLConnection

@Serializable
private data class EdgeQuickPairCreateRequestDto(
    val requestId: String,
    val targetDeviceId: String,
    val callerEphemeralPubKeyB64: String,
    val alg: String = EdgeQuickPairClient.ALG_X25519,
    val ttlMs: Int? = null,
    val callerLabel: String? = null,
)

@Serializable
private data class EdgeQuickPairAcceptRequestDto(
    val requestId: String,
    val responderEphemeralPubKeyB64: String,
    val alg: String = EdgeQuickPairClient.ALG_X25519,
    val kemCiphertextB64: String? = null,
)

@Serializable
private data class EdgeQuickPairActionRequestDto(
    val requestId: String,
)

@Serializable
data class EdgeQuickPairItem(
    val requestId: String,
    val callerDeviceId: String,
    val targetDeviceId: String,
    val alg: String,
    val status: String,
    val createdAtMs: Long,
    val expiresAtMs: Long,
    val callerLabel: String? = null,
    val callerEphemeralPubKeyB64: String? = null,
    val responderEphemeralPubKeyB64: String? = null,
    val kemCiphertextB64: String? = null,
)

@Serializable
private data class EdgeQuickPairCreateResponseDto(
    val ok: Boolean = false,
    val request: EdgeQuickPairItem? = null,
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
    val request: EdgeQuickPairItem? = null,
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
 * (/v1/pair/request, /v1/pair/pending, /v1/pair/accept, /v1/pair/reject, /v1/pair/cancel, /v1/pair/status)
 * aligned with spec/edge-doorbell.md §2.7 and quick-pair-store.ts.
 */
class EdgeQuickPairClient(
    private val defaultPopSigner: EdgeRequestPopSigner? = null,
    private val transport: EdgeQuickPairHttpTransport = DefaultHttpsTransport,
) {
    fun createRequest(
        baseUrl: String,
        requestId: String,
        targetDeviceId: String,
        callerEphemeralPubKeyB64: String,
        alg: String = ALG_X25519,
        ttlMs: Int? = null,
        callerLabel: String? = null,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeQuickPairCreateOutcome {
        val endpoint = buildEndpointUrl(baseUrl, REQUEST_PATH)
        val signer = resolveSigner(popSigner)
        val cleanId = validateRequestId(requestId)
        val normTarget = validateHex64(targetDeviceId)
        val cleanAlg = validateAlg(alg)
        val cleanPub = validateBase64UrlField(callerEphemeralPubKeyB64, "callerEphemeralPubKeyB64", 32, 4096)
        val cleanLabel = validateOptionalLabel(callerLabel)
        if (ttlMs != null) {
            require(ttlMs in MIN_TTL_MS..MAX_TTL_MS) { "ttlMs must be in [$MIN_TTL_MS, $MAX_TTL_MS]." }
        }
        val payload = EdgeQuickPairCreateRequestDto(cleanId, normTarget, cleanPub, cleanAlg, ttlMs, cleanLabel)
        val body = json.encodeToString(EdgeQuickPairCreateRequestDto.serializer(), payload)
            .toByteArray(Charsets.UTF_8)
        val resp = sendSigned("POST", endpoint, REQUEST_PATH, body, signer)
        val dto = parseOrNull(resp.bodyText, EdgeQuickPairCreateResponseDto.serializer())
        val ok = resp.statusCode in 200..299 && (dto?.ok == true)
        return EdgeQuickPairCreateOutcome(
            statusCode = resp.statusCode,
            ok = ok,
            requestId = dto?.request?.requestId ?: dto?.requestId,
            expiresAtMs = dto?.request?.expiresAtMs ?: dto?.expiresAtMs,
            request = dto?.request,
            error = if (ok) null else resolveError(resp.statusCode, dto != null, dto?.error),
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
            error = if (ok) null else resolveError(resp.statusCode, dto != null, dto?.error),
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
        val cleanPub = validateBase64UrlField(responderEphemeralPubKeyB64, "responderEphemeralPubKeyB64", 32, 4096)
        val cleanCt = validateKemCiphertext(cleanAlg, kemCiphertextB64)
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
            error = if (ok) null else resolveError(resp.statusCode, dto != null, dto?.error),
        )
    }

    fun rejectOrCancel(
        baseUrl: String,
        requestId: String,
        action: String,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeQuickPairStatusOutcome {
        require(action == "reject" || action == "cancel") { "action must be 'reject' or 'cancel'." }
        val routePath = if (action == "reject") REJECT_PATH else CANCEL_PATH
        val endpoint = buildEndpointUrl(baseUrl, routePath)
        val signer = resolveSigner(popSigner)
        val cleanId = validateRequestId(requestId)
        val payload = EdgeQuickPairActionRequestDto(cleanId)
        val body = json.encodeToString(EdgeQuickPairActionRequestDto.serializer(), payload)
            .toByteArray(Charsets.UTF_8)
        val resp = sendSigned("POST", endpoint, routePath, body, signer)
        val dto = parseOrNull(resp.bodyText, EdgeQuickPairStatusResponseDto.serializer())
        val ok = resp.statusCode in 200..299 && (dto?.ok == true)
        return EdgeQuickPairStatusOutcome(
            statusCode = resp.statusCode,
            ok = ok,
            request = dto?.request,
            status = dto?.status ?: dto?.request?.status,
            error = if (ok) null else resolveError(resp.statusCode, dto != null, dto?.error),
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
            error = if (ok) null else resolveError(resp.statusCode, dto != null, dto?.error),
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
        const val CANCEL_PATH = "/v1/pair/cancel"
        const val STATUS_PATH = "/v1/pair/status"
        const val MIN_TTL_MS = 10_000
        const val MAX_TTL_MS = 180_000
        private const val MAX_ERROR_LENGTH = 128
        private const val JSON_CONTENT_TYPE = "application/json; charset=utf-8"

        private val json = Json {
            ignoreUnknownKeys = true
            explicitNulls = false
        }

        private fun buildEndpointUrl(baseUrl: String, pathAndQuery: String): String {
            val root = EdgeEnrollmentHttpClient.validateBaseUrl(baseUrl, allowLoopbackHttp = false)
            val uri = URI(root)
            require(uri.rawPath == "/") {
                "Edge baseUrl must be a root HTTPS origin without a path prefix."
            }
            return root + pathAndQuery.removePrefix("/")
        }

        private fun validateAlg(alg: String): String {
            require(alg == ALG_X25519 || alg == ALG_X25519_MLKEM768) {
                "Unsupported quick-pair algorithm: $alg"
            }
            return alg
        }

        private fun validateKemCiphertext(alg: String, kemCiphertextB64: String?): String? {
            if (kemCiphertextB64 == null) return null
            require(alg != ALG_X25519) { "kemCiphertextB64 is not allowed when alg is X25519." }
            return validateBase64UrlField(kemCiphertextB64, "kemCiphertextB64", 32, 8192)
        }

        private fun validateHex64(deviceId: String): String {
            val norm = deviceId.trim().lowercase()
            require(norm.length == 64 && norm.all { it in '0'..'9' || it in 'a'..'f' }) {
                "deviceId must be 64 lowercase hex characters."
            }
            return norm
        }

        private fun validateRequestId(requestId: String): String {
            val norm = requestId.trim().lowercase()
            require(norm.length in 32..64 && norm.all { it in '0'..'9' || it in 'a'..'f' }) {
                "requestId must be 32..64 lowercase hex characters."
            }
            return norm
        }

        private fun validateBase64UrlField(value: String, name: String, minLen: Int, maxLen: Int): String {
            val trimmed = value.trim()
            require(
                trimmed.length in minLen..maxLen &&
                    trimmed.all {
                        it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' || it == '_'
                    },
            ) { "$name must be unpadded base64url with length in [$minLen, $maxLen]." }
            return trimmed
        }

        private fun validateOptionalLabel(label: String?): String? {
            if (label == null) return null
            require(label.length <= 64 && label.none { it.code < 0x20 || it.code == 0x7F }) {
                "callerLabel is too long or contains control characters."
            }
            return label.trim().ifEmpty { null }
        }

        private fun resolveError(statusCode: Int, parsedDto: Boolean, rawError: String?): String {
            val cleaned = rawError?.trim()
                ?.filter { it.code >= 0x20 && it.code != 0x7F }
                ?.take(MAX_ERROR_LENGTH)
                ?.trim()
                ?.ifEmpty { null }
            if (cleaned != null) return cleaned
            if (statusCode in 200..299 && !parsedDto) return "invalid_json_response"
            return "http_$statusCode"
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
                val text = stream?.use {
                    EdgeEnrollmentHttpClient.readBoundedUtf8(it, EdgeEnrollmentHttpClient.MAX_RESPONSE_BODY_BYTES)
                }.orEmpty()
                EdgeQuickPairHttpRawResponse(code, text)
            } finally {
                conn.disconnect()
            }
        }
    }
}
