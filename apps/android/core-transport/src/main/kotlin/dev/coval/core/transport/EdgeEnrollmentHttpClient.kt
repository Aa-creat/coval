package dev.coval.core.transport

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.Locale

@Serializable
data class EdgeEnrollWirePayload(
    val deviceId: String,
    val alg: String,
    val devicePubKeyB64: String,
    val timestampMs: Long,
    val nonceHex: String,
    val popSignatureB64Url: String,
    val label: String? = null,
)

@Serializable
data class EdgeEnrollResponseDto(
    val ok: Boolean? = null,
    val deviceId: String? = null,
    val alg: String? = null,
    val enrolledAtMs: Long? = null,
    val error: String? = null,
    val retryAfterSec: Int? = null,
)

data class EdgeEnrollHttpOutcome(
    val isSuccess: Boolean,
    val statusCode: Int,
    val deviceId: String? = null,
    val alg: String? = null,
    val enrolledAtMs: Long? = null,
    val errorCode: String? = null,
    val retryAfterSec: Int? = null,
)

data class PreparedEdgeHttpRequest(
    val method: String,
    val url: String,
    val headers: Map<String, String>,
    val body: ByteArray,
    val contentType: String? = null,
)

data class EdgeRawHttpResponse(
    val statusCode: Int,
    val body: String?,
    val retryAfterHeader: String? = null,
)

fun interface EdgeHttpTransport {
    fun execute(request: PreparedEdgeHttpRequest): EdgeRawHttpResponse
}

/**
 * HTTPS-only HTTP request builder and response parser for Cloudflare Access device enrollment
 * (POST /v1/enroll) and per-device PoP signed Edge API requests (coval-edge-req-v1).
 */
object EdgeEnrollmentHttpClient {
    const val HEADER_ACCESS_JWT = "Cf-Access-Jwt-Assertion"
    const val ENROLL_PATH = "/v1/enroll"
    const val MAX_LABEL_LENGTH = 64
    const val MAX_RESPONSE_BODY_BYTES = 64 * 1024

    private val json = Json {
        ignoreUnknownKeys = true
        explicitNulls = false
    }

    fun validateBaseUrl(baseUrl: String, allowLoopbackHttp: Boolean = false): String {
        require(!containsControlChars(baseUrl)) { "Edge base URL contains control characters." }
        val trimmed = baseUrl.trim()
        require(trimmed.isNotEmpty()) { "Edge base URL cannot be empty." }

        val uri = try {
            URI(trimmed)
        } catch (e: Exception) {
            throw IllegalArgumentException("Edge base URL must be a valid absolute URI.", e)
        }
        require(uri.isAbsolute && !uri.host.isNullOrEmpty()) {
            "Edge base URL must be a valid absolute URI."
        }
        require(uri.rawUserInfo.isNullOrEmpty()) { "Edge base URL must not contain userinfo." }
        require(uri.rawQuery.isNullOrEmpty() && uri.rawFragment.isNullOrEmpty()) {
            "Edge base URL must not contain query or fragment."
        }

        val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: ""
        val host = uri.host.lowercase(Locale.ROOT)
        val isLoopback = host == "localhost" || host == "127.0.0.1" || host == "[::1]" || host == "::1"
        val allowed = scheme == "https" || (allowLoopbackHttp && scheme == "http" && isLoopback)
        require(allowed) { "Edge base URL must use HTTPS." }

        val normalized = uri.toASCIIString()
        return if (normalized.endsWith("/")) normalized else "$normalized/"
    }

    fun buildEnrollRequest(
        baseUrl: String,
        accessJwt: String,
        enrollRequest: EdgeEnrollmentRequest,
        label: String? = null,
        allowLoopbackHttp: Boolean = false,
    ): PreparedEdgeHttpRequest {
        val root = validateBaseUrl(baseUrl, allowLoopbackHttp)
        require(!containsControlChars(accessJwt)) { "Cloudflare Access JWT contains control characters." }
        val trimmedJwt = accessJwt.trim()
        require(trimmedJwt.isNotEmpty()) { "Cloudflare Access JWT cannot be empty." }

        val normalizedLabel = validateOptionalLabel(label)
        val payload = EdgeEnrollWirePayload(
            deviceId = enrollRequest.deviceId,
            alg = enrollRequest.alg,
            devicePubKeyB64 = enrollRequest.devicePubKeyB64,
            timestampMs = enrollRequest.timestampMs,
            nonceHex = enrollRequest.nonceHex,
            popSignatureB64Url = enrollRequest.popSignatureB64Url,
            label = normalizedLabel,
        )
        val bodyBytes = json.encodeToString(payload).toByteArray(Charsets.UTF_8)
        return PreparedEdgeHttpRequest(
            method = "POST",
            url = root + ENROLL_PATH.removePrefix("/"),
            headers = mapOf(
                HEADER_ACCESS_JWT to trimmedJwt,
                "Accept" to "application/json",
            ),
            body = bodyBytes,
            contentType = "application/json; charset=utf-8",
        )
    }

    fun buildSignedDeviceRequest(
        baseUrl: String,
        method: String,
        path: String,
        body: ByteArray,
        signedHeaders: EdgeDeviceRequestHeaders,
        contentType: String? = "application/json; charset=utf-8",
        allowLoopbackHttp: Boolean = false,
    ): PreparedEdgeHttpRequest {
        val root = validateBaseUrl(baseUrl, allowLoopbackHttp)
        require(EdgeDeviceAuthSigner.isValidMethod(method)) { "Unsupported HTTP method: $method" }
        require(EdgeDeviceAuthSigner.isValidPath(path)) { "Invalid Edge request path: $path" }

        val headerMap = signedHeaders.toHeaderMap()
        for ((k, v) in headerMap) {
            require(!containsControlChars(v)) { "Header $k contains control characters." }
        }
        return PreparedEdgeHttpRequest(
            method = method,
            url = root + path.removePrefix("/"),
            headers = headerMap,
            body = body.copyOf(),
            contentType = if (body.isNotEmpty()) contentType else null,
        )
    }

    fun parseEnrollResponse(
        statusCode: Int,
        responseBody: String?,
        retryAfterHeader: String? = null,
    ): EdgeEnrollHttpOutcome {
        val dto = if (!responseBody.isNullOrBlank()) {
            runCatching { json.decodeFromString(EdgeEnrollResponseDto.serializer(), responseBody) }.getOrNull()
        } else {
            null
        }
        val retryAfter = dto?.retryAfterSec?.takeIf { it >= 0 }
            ?: retryAfterHeader?.trim()?.toIntOrNull()?.takeIf { it >= 0 }

        if ((statusCode == 200 || statusCode == 201) && dto?.ok != false) {
            return EdgeEnrollHttpOutcome(
                isSuccess = true,
                statusCode = statusCode,
                deviceId = dto?.deviceId,
                alg = dto?.alg,
                enrolledAtMs = dto?.enrolledAtMs,
            )
        }

        val fallback = when (statusCode) {
            400 -> "bad_request"
            401 -> "unauthorized"
            403 -> "forbidden"
            409 -> "conflict"
            413 -> "payload_too_large"
            415 -> "unsupported_media_type"
            429 -> "rate_limited"
            501 -> "not_implemented"
            503 -> "service_unavailable"
            else -> "http_error"
        }
        return EdgeEnrollHttpOutcome(
            isSuccess = false,
            statusCode = statusCode,
            errorCode = dto?.error?.takeIf { it.isNotBlank() } ?: fallback,
            retryAfterSec = retryAfter,
        )
    }

    fun sendEnroll(
        baseUrl: String,
        accessJwt: String,
        enrollRequest: EdgeEnrollmentRequest,
        label: String? = null,
        allowLoopbackHttp: Boolean = false,
        transport: EdgeHttpTransport = defaultTransport(),
    ): EdgeEnrollHttpOutcome {
        val req = buildEnrollRequest(baseUrl, accessJwt, enrollRequest, label, allowLoopbackHttp)
        val raw = transport.execute(req)
        return parseEnrollResponse(raw.statusCode, raw.body, raw.retryAfterHeader)
    }

    fun defaultTransport(connectTimeoutMs: Int = 10_000, readTimeoutMs: Int = 10_000): EdgeHttpTransport =
        EdgeHttpTransport { req ->
            val conn = (URL(req.url).openConnection() as HttpURLConnection).apply {
                requestMethod = req.method
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                instanceFollowRedirects = false
                for ((k, v) in req.headers) {
                    setRequestProperty(k, v)
                }
                if (req.body.isNotEmpty()) {
                    doOutput = true
                    req.contentType?.let { setRequestProperty("Content-Type", it) }
                }
            }
            try {
                if (req.body.isNotEmpty()) {
                    conn.outputStream.use { it.write(req.body) }
                }
                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val body = stream?.use { readBoundedUtf8(it, MAX_RESPONSE_BODY_BYTES) }
                EdgeRawHttpResponse(
                    statusCode = code,
                    body = body,
                    retryAfterHeader = conn.getHeaderField("Retry-After"),
                )
            } finally {
                conn.disconnect()
            }
        }

    internal fun readBoundedUtf8(stream: InputStream, maxBytes: Int = MAX_RESPONSE_BODY_BYTES): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(minOf(8192, maxBytes + 1))
        var total = 0
        while (true) {
            val read = stream.read(buf)
            if (read <= 0) break
            total += read
            if (total > maxBytes) {
                throw IOException("Edge response body exceeds $maxBytes bytes.")
            }
            out.write(buf, 0, read)
        }
        return out.toString(Charsets.UTF_8.name())
    }

    private fun validateOptionalLabel(label: String?): String? {
        if (label == null) return null
        require(!containsControlChars(label)) { "Device label contains control characters." }
        val trimmed = label.trim()
        if (trimmed.isEmpty()) return null
        require(trimmed.length <= MAX_LABEL_LENGTH) { "Device label exceeds $MAX_LABEL_LENGTH characters." }
        return trimmed
    }

    private fun containsControlChars(s: String): Boolean = s.any { it.code < 0x20 || it.code == 0x7F }
}
