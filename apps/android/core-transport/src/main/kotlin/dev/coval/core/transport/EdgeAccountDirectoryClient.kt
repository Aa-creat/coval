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
        val bodyBytes = json.encodeToString(EdgeDirectoryEnrollRequest.serializer(), request)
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
            error = if (ok) null else dto?.error ?: "http_${resp.statusCode}",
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
        return EdgeDeviceListOutcome(
            statusCode = resp.statusCode,
            ok = ok,
            subject = dto?.subject,
            devices = dto?.devices.orEmpty(),
            error = if (ok) null else dto?.error ?: "http_${resp.statusCode}",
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
            error = if (ok) null else dto?.error ?: "http_${resp.statusCode}",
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
        const val MAX_REASON_LENGTH = 256
        private const val JSON_CONTENT_TYPE = "application/json; charset=utf-8"

        private val json = Json {
            ignoreUnknownKeys = true
            explicitNulls = false
        }

        internal fun buildEndpointUrl(baseUrl: String, path: String): String {
            val trimmed = baseUrl.trim()
            val uri = runCatching { URI(trimmed) }.getOrNull()
            require(uri != null && uri.scheme.equals("https", ignoreCase = true) && !uri.host.isNullOrBlank()) {
                "Edge baseUrl must be a valid https:// URL."
            }
            return trimmed.trimEnd('/') + path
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
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                EdgeDirectoryHttpRawResponse(code, text)
            } finally {
                conn.disconnect()
            }
        }
    }
}
