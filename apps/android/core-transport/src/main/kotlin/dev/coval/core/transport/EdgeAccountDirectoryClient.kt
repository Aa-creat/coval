package dev.coval.core.transport

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.net.URI
import java.net.URL
import javax.net.ssl.HttpsURLConnection

@Serializable
data class EdgeDirectoryEnrollRequest(
    val deviceId: String,
    val alg: String,
    val devicePubKeyB64: String,
    val timestampMs: Long,
    val nonceHex: String,
    val popSignatureB64Url: String,
    val label: String? = null,
)

@Serializable
private data class EdgeDirectoryEnrollResponseDto(
    val ok: Boolean = false,
    val deviceId: String? = null,
    val alg: String? = null,
    val enrolledAtMs: Long? = null,
    val error: String? = null,
)

@Serializable
data class EdgeEnrolledDeviceRecord(
    val deviceId: String,
    val alg: String,
    val spkiBase64: String,
    val subject: String,
    val enrolledAtMs: Long,
    val revokedAtMs: Long? = null,
    val revokeReason: String? = null,
    val label: String? = null,
) {
    val isRevoked: Boolean
        get() = revokedAtMs != null
}

@Serializable
private data class EdgeDeviceListResponseDto(
    val ok: Boolean = false,
    val subject: String? = null,
    val devices: List<EdgeEnrolledDeviceRecord> = emptyList(),
    val error: String? = null,
    val retryAfterSec: Int? = null,
)

@Serializable
private data class EdgeRevokeDeviceRequestDto(
    val deviceId: String,
    val reason: String? = null,
)

@Serializable
private data class EdgeRevokeDeviceResponseDto(
    val ok: Boolean = false,
    val record: EdgeEnrolledDeviceRecord? = null,
    val error: String? = null,
)

@Serializable
private data class EdgeRotateDeviceResponseDto(
    val ok: Boolean = false,
    val oldDeviceId: String? = null,
    val newDeviceId: String? = null,
    val alg: String? = null,
    val rotatedAtMs: Long? = null,
    val record: EdgeEnrolledDeviceRecord? = null,
    val error: String? = null,
    val retryAfterSec: Int? = null,
)

data class EdgeDirectoryEnrollOutcome(
    val statusCode: Int,
    val ok: Boolean,
    val deviceId: String? = null,
    val alg: String? = null,
    val enrolledAtMs: Long? = null,
    val error: String? = null,
)

data class EdgeDeviceListOutcome(
    val statusCode: Int,
    val ok: Boolean,
    val subject: String? = null,
    val devices: List<EdgeEnrolledDeviceRecord> = emptyList(),
    val error: String? = null,
    val retryAfterSec: Int? = null,
)

data class EdgeRevokeOutcome(
    val statusCode: Int,
    val ok: Boolean,
    val record: EdgeEnrolledDeviceRecord? = null,
    val error: String? = null,
)

data class EdgeDirectoryHttpRawResponse(
    val statusCode: Int,
    val bodyText: String,
    val retryAfterSec: Int? = null,
)

fun interface EdgeDirectoryHttpTransport {
    fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        bodyBytes: ByteArray?,
    ): EdgeDirectoryHttpRawResponse
}

/**
 * HTTPS-only client for Coval Edge DeviceRegistryDO / AccountDirectoryDO routes:
 * POST /v1/enroll, GET /v1/devices, and POST /v1/devices/revoke.
 */
class EdgeAccountDirectoryClient(
    private val defaultPopSigner: EdgeRequestPopSigner? = null,
    private val transport: EdgeDirectoryHttpTransport = DefaultHttpsTransport,
) {
    fun enroll(
        baseUrl: String,
        accessJwt: String,
        request: EdgeDirectoryEnrollRequest,
    ): EdgeDirectoryEnrollOutcome {
        val endpoint = buildEndpointUrl(baseUrl, ENROLL_PATH)
        val cleanJwt = validateAccessJwt(accessJwt)
        val normalizedRequest = validateEnrollRequest(request)
        val bodyBytes = json.encodeToString(EdgeDirectoryEnrollRequest.serializer(), normalizedRequest)
            .toByteArray(Charsets.UTF_8)
        val headers = mapOf(
            ACCESS_JWT_HEADER to cleanJwt,
            "Content-Type" to JSON_CONTENT_TYPE,
        )
        val resp = transport.execute("POST", endpoint, headers, bodyBytes)
        val dto = parseOrNull(resp.bodyText, EdgeDirectoryEnrollResponseDto.serializer())
        val ok = resp.statusCode in 200..299 && (dto?.ok == true)
        return EdgeDirectoryEnrollOutcome(
            statusCode = resp.statusCode,
            ok = ok,
            deviceId = dto?.deviceId,
            alg = dto?.alg,
            enrolledAtMs = dto?.enrolledAtMs,
            error = if (ok) null else resolveError(resp.statusCode, dto != null, dto?.error),
        )
    }

    fun listDevices(
        baseUrl: String,
        accessJwt: String? = null,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeDeviceListOutcome {
        val endpoint = buildEndpointUrl(baseUrl, DEVICES_PATH)
        val effectiveSigner = popSigner ?: defaultPopSigner
        ensureAuthProvided(accessJwt, effectiveSigner)
        val headers = buildAuthHeaders("GET", DEVICES_PATH, ByteArray(0), accessJwt, effectiveSigner)
        val resp = transport.execute("GET", endpoint, headers, null)
        val dto = parseOrNull(resp.bodyText, EdgeDeviceListResponseDto.serializer())
        val ok = resp.statusCode in 200..299 && (dto?.ok == true)
        val retryAfterSec = dto?.retryAfterSec?.takeIf { it > 0 } ?: resp.retryAfterSec?.takeIf { it > 0 }
        return EdgeDeviceListOutcome(
            statusCode = resp.statusCode,
            ok = ok,
            subject = dto?.subject,
            devices = dto?.devices.orEmpty(),
            error = if (ok) null else resolveError(resp.statusCode, dto != null, dto?.error),
            retryAfterSec = if (ok) null else retryAfterSec,
        )
    }

    fun revokeDevice(
        baseUrl: String,
        deviceId: String,
        reason: String? = null,
        accessJwt: String? = null,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeRevokeOutcome {
        val endpoint = buildEndpointUrl(baseUrl, REVOKE_PATH)
        val normalizedDeviceId = validateHex64(deviceId)
        val cleanReason = validateReason(reason)
        val effectiveSigner = popSigner ?: defaultPopSigner
        ensureAuthProvided(accessJwt, effectiveSigner)

        val payload = EdgeRevokeDeviceRequestDto(deviceId = normalizedDeviceId, reason = cleanReason)
        val bodyBytes = json.encodeToString(EdgeRevokeDeviceRequestDto.serializer(), payload)
            .toByteArray(Charsets.UTF_8)
        val headers = buildAuthHeaders("POST", REVOKE_PATH, bodyBytes, accessJwt, effectiveSigner) +
            ("Content-Type" to JSON_CONTENT_TYPE)
        val resp = transport.execute("POST", endpoint, headers, bodyBytes)
        val dto = parseOrNull(resp.bodyText, EdgeRevokeDeviceResponseDto.serializer())
        val ok = resp.statusCode in 200..299 && (dto?.ok == true)
        return EdgeRevokeOutcome(
            statusCode = resp.statusCode,
            ok = ok,
            record = dto?.record,
            error = if (ok) null else resolveError(resp.statusCode, dto != null, dto?.error),
        )
    }

    fun rotateDeviceKey(
        baseUrl: String,
        request: EdgeRotateDeviceRequest,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeRotateDeviceOutcome {
        val endpoint = buildEndpointUrl(baseUrl, ROTATE_PATH)
        val normalized = EdgeDeviceRotationCodec.validateRequest(request)
        val effectiveSigner = popSigner ?: defaultPopSigner
        requireNotNull(effectiveSigner) {
            "POST /v1/devices/rotate requires single-device PoP authentication (popSigner)."
        }

        val bodyBytes = json.encodeToString(EdgeRotateDeviceRequest.serializer(), normalized)
            .toByteArray(Charsets.UTF_8)
        val popHeaders = effectiveSigner("POST", ROTATE_PATH, bodyBytes)
        require(popHeaders.deviceId.trim().equals(normalized.oldDeviceId, ignoreCase = true)) {
            "Outer PoP X-Coval-Device-Id must match request.oldDeviceId."
        }
        val headers = popHeaders.toHeaderMap() + ("Content-Type" to JSON_CONTENT_TYPE)
        val resp = transport.execute("POST", endpoint, headers, bodyBytes)
        val dto = parseOrNull(resp.bodyText, EdgeRotateDeviceResponseDto.serializer())
        val rawOk = resp.statusCode in 200..299 && (dto?.ok == true)
        val newIdMatches = dto?.newDeviceId?.trim().equals(normalized.newDeviceId, ignoreCase = true)
        val ok = rawOk && newIdMatches
        val error = when {
            ok -> null
            rawOk -> "response_new_device_id_mismatch"
            else -> resolveError(resp.statusCode, dto != null, dto?.error)
        }
        val retryAfterSec = dto?.retryAfterSec?.takeIf { it > 0 } ?: resp.retryAfterSec?.takeIf { it > 0 }
        return EdgeRotateDeviceOutcome(
            statusCode = resp.statusCode,
            ok = ok,
            oldDeviceId = dto?.oldDeviceId,
            newDeviceId = dto?.newDeviceId,
            alg = dto?.alg,
            rotatedAtMs = dto?.rotatedAtMs,
            record = dto?.record,
            error = error,
            retryAfterSec = if (ok) null else retryAfterSec,
        )
    }

    private fun buildAuthHeaders(
        method: String,
        path: String,
        bodyBytes: ByteArray,
        accessJwt: String?,
        popSigner: EdgeRequestPopSigner?,
    ): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        if (!accessJwt.isNullOrBlank()) {
            out[ACCESS_JWT_HEADER] = validateAccessJwt(accessJwt)
        }
        if (popSigner != null) {
            out.putAll(popSigner(method, path, bodyBytes).toHeaderMap())
        }
        return out
    }

    private fun <T> parseOrNull(
        raw: String,
        serializer: kotlinx.serialization.KSerializer<T>,
    ): T? {
        if (raw.isBlank()) return null
        return runCatching { json.decodeFromString(serializer, raw) }.getOrNull()
    }

    companion object {
        const val ACCESS_JWT_HEADER = "Cf-Access-Jwt-Assertion"
        const val ENROLL_PATH = "/v1/enroll"
        const val DEVICES_PATH = "/v1/devices"
        const val REVOKE_PATH = "/v1/devices/revoke"
        const val ROTATE_PATH = "/v1/devices/rotate"
        const val MAX_REASON_LENGTH = 128
        const val MAX_LABEL_LENGTH = 64
        private const val MAX_ERROR_LENGTH = 128
        private const val JSON_CONTENT_TYPE = "application/json; charset=utf-8"
        private val SUPPORTED_ENROLL_ALGS = setOf("ES256", "ML-DSA-65", "ML-DSA-87")

        private val json = Json {
            ignoreUnknownKeys = true
            explicitNulls = false
        }

        internal fun buildEndpointUrl(baseUrl: String, path: String): String {
            val root = EdgeEnrollmentHttpClient.validateBaseUrl(baseUrl, allowLoopbackHttp = false)
            val uri = URI(root)
            require(uri.rawPath == "/") {
                "Edge baseUrl must be a root HTTPS origin without a path prefix."
            }
            return root + path.removePrefix("/")
        }

        internal fun validateEnrollRequest(request: EdgeDirectoryEnrollRequest): EdgeDirectoryEnrollRequest {
            val normDeviceId = validateHex64(request.deviceId)
            require(request.alg in SUPPORTED_ENROLL_ALGS) {
                "Unsupported enrollment algorithm: ${request.alg}"
            }
            val normNonce = request.nonceHex.trim().lowercase()
            require(normNonce.length in 32..64 && normNonce.all { it in '0'..'9' || it in 'a'..'f' }) {
                "nonceHex must be 32..64 lowercase hex characters."
            }
            require(request.devicePubKeyB64.isNotBlank() && request.devicePubKeyB64.none { it.code < 0x20 || it.code == 0x7F }) {
                "devicePubKeyB64 must be non-blank without control characters."
            }
            require(request.popSignatureB64Url.isNotBlank() && request.popSignatureB64Url.none { it.code < 0x20 || it.code == 0x7F }) {
                "popSignatureB64Url must be non-blank without control characters."
            }
            val cleanLabel = request.label?.let { label ->
                require(label.length <= MAX_LABEL_LENGTH && label.none { it.code < 0x20 || it.code == 0x7F }) {
                    "Device label exceeds $MAX_LABEL_LENGTH characters or contains control characters."
                }
                label.trim().ifEmpty { null }
            }
            return request.copy(
                deviceId = normDeviceId,
                nonceHex = normNonce,
                label = cleanLabel,
            )
        }

        internal fun validateAccessJwt(accessJwt: String): String {
            val trimmed = accessJwt.trim()
            require(trimmed.isNotEmpty()) { "Cloudflare Access JWT must not be blank." }
            require(trimmed.all { it.code in 0x21..0x7E }) {
                "Cloudflare Access JWT contains invalid header characters."
            }
            return trimmed
        }

        internal fun validateHex64(deviceId: String): String {
            val normalized = deviceId.trim().lowercase()
            require(normalized.length == 64 && normalized.all { it in '0'..'9' || it in 'a'..'f' }) {
                "deviceId must be 64 lowercase hex characters."
            }
            return normalized
        }

        internal fun validateReason(reason: String?): String? {
            if (reason == null) return null
            require(reason.length <= MAX_REASON_LENGTH) {
                "Revoke reason must not exceed $MAX_REASON_LENGTH characters."
            }
            require(reason.none { it.code < 0x20 || it.code == 0x7F }) {
                "Revoke reason must not contain control characters."
            }
            val trimmed = reason.trim()
            return trimmed.ifEmpty { null }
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

        private fun ensureAuthProvided(accessJwt: String?, popSigner: EdgeRequestPopSigner?) {
            require(!accessJwt.isNullOrBlank() || popSigner != null) {
                "Either accessJwt or popSigner must be provided."
            }
        }

        private val DefaultHttpsTransport = EdgeDirectoryHttpTransport { method, url, headers, bodyBytes ->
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
                val retryAfterSec = conn.getHeaderField("Retry-After")?.trim()?.toIntOrNull()?.takeIf { it > 0 }
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.use {
                    EdgeEnrollmentHttpClient.readBoundedUtf8(it, EdgeEnrollmentHttpClient.MAX_RESPONSE_BODY_BYTES)
                }.orEmpty()
                EdgeDirectoryHttpRawResponse(code, text, retryAfterSec)
            } finally {
                conn.disconnect()
            }
        }
    }
}
