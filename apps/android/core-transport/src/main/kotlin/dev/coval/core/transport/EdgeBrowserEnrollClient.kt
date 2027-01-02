package dev.coval.core.transport

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.net.URI
import java.net.URL
import java.security.PrivateKey
import javax.net.ssl.HttpsURLConnection

@Serializable
data class EdgeBrowserEnrollRequest(
    val code: String,
    val codeVerifier: String,
    val redirectUri: String,
    val deviceId: String,
    val alg: String,
    val devicePubKeyB64: String,
    val timestampMs: Long,
    val nonceHex: String,
    val popSignatureB64Url: String,
    val label: String? = null,
)

@Serializable
private data class EdgeBrowserEnrollResponseDto(
    val ok: Boolean = false,
    val deviceId: String? = null,
    val alg: String? = null,
    val enrolledAtMs: Long? = null,
    val subject: String? = null,
    val email: String? = null,
    val error: String? = null,
    val retryAfterSec: Int? = null,
)

/**
 * HTTPS-only client for PKCE browser enrollment completion (`POST /v1/auth/enroll/complete`),
 * exchanging a one-time Cloudflare Access callback authorization code + RFC 7636 verifier +
 * ES256 hardware key proof-of-possession without ever asking the user to copy/paste a JWT (#116).
 */
class EdgeBrowserEnrollClient(
    private val transport: EdgeDirectoryHttpTransport = defaultHttpsTransport(),
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    fun completeEs256(
        baseUrl: String,
        authorizationCode: String,
        codeVerifier: String,
        redirectUri: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        deviceLabel: String? = null,
    ): EdgeDirectoryEnrollOutcome {
        require(spkiBytes.isNotEmpty()) { "spkiBytes must not be empty." }
        return complete(
            baseUrl = baseUrl,
            authorizationCode = authorizationCode,
            codeVerifier = codeVerifier,
            redirectUri = redirectUri,
            identity = PrivateKeyEs256IdentityKeyProvider(privateKey, spkiBytes),
            deviceLabel = deviceLabel,
        )
    }

    fun complete(
        baseUrl: String,
        authorizationCode: String,
        codeVerifier: String,
        redirectUri: String,
        identity: IdentityKeyProvider,
        deviceLabel: String? = null,
    ): EdgeDirectoryEnrollOutcome {
        require(authorizationCode.isNotBlank()) { "Authorization code must not be empty." }
        require(EdgeAccessAuthFlow.isValidCodeVerifier(codeVerifier)) {
            "Code verifier does not conform to RFC 7636."
        }
        require(EdgeAccessAuthFlow.isAllowedRedirectUri(redirectUri)) {
            "Redirect URI is not allowed."
        }

        val endpoint = buildEndpointUrl(baseUrl, COMPLETE_PATH)
        val signed = EdgeEnrollmentCodec.createEnrollRequest(
            identity = identity,
            timestampMs = clockMs(),
        )
        val trimmedLabel = deviceLabel?.trim()?.takeIf { it.isNotEmpty() }
        val payload = EdgeBrowserEnrollRequest(
            code = authorizationCode.trim(),
            codeVerifier = codeVerifier,
            redirectUri = redirectUri,
            deviceId = signed.deviceId,
            alg = signed.alg,
            devicePubKeyB64 = signed.devicePubKeyB64,
            timestampMs = signed.timestampMs,
            nonceHex = signed.nonceHex,
            popSignatureB64Url = signed.popSignatureB64Url,
            label = trimmedLabel,
        )
        val bodyBytes = json.encodeToString(EdgeBrowserEnrollRequest.serializer(), payload)
            .toByteArray(Charsets.UTF_8)
        val headers = mapOf("Content-Type" to "application/json; charset=utf-8")
        val raw = transport.execute("POST", endpoint, headers, bodyBytes)
        val dto = runCatching {
            if (raw.bodyText.isBlank()) null
            else json.decodeFromString(EdgeBrowserEnrollResponseDto.serializer(), raw.bodyText)
        }.getOrNull()

        val is2xx = raw.statusCode in 200..299
        val ok = is2xx && (dto?.ok == true)
        val err = if (ok) {
            null
        } else {
            val dtoErr = dto?.error?.trim()?.takeIf { it.isNotEmpty() }?.take(MAX_ERROR_LENGTH)
            dtoErr ?: if (is2xx && dto == null) "invalid_response_json" else "http_${raw.statusCode}"
        }
        return EdgeDirectoryEnrollOutcome(
            statusCode = raw.statusCode,
            ok = ok,
            deviceId = dto?.deviceId,
            alg = dto?.alg,
            enrolledAtMs = dto?.enrolledAtMs,
            error = err,
        )
    }

    companion object {
        const val COMPLETE_PATH = "/v1/auth/enroll/complete"
        private const val MAX_ERROR_LENGTH = 128
        private const val MAX_RESPONSE_BYTES = 64 * 1024
        private val json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = false
        }

        private fun buildEndpointUrl(baseUrl: String, path: String): String {
            val trimmed = baseUrl.trim()
            val uri = runCatching { URI(trimmed) }.getOrNull()
                ?: throw IllegalArgumentException("Invalid edge base URL.")
            require(
                uri.scheme.equals("https", ignoreCase = true) &&
                    !uri.host.isNullOrBlank() &&
                    uri.userInfo.isNullOrEmpty() &&
                    uri.rawQuery.isNullOrEmpty() &&
                    uri.rawFragment.isNullOrEmpty() &&
                    (uri.rawPath.isNullOrEmpty() || uri.rawPath == "/")
            ) { "Edge base URL must be a valid HTTPS root origin." }
            val portPart = if (uri.port > 0) ":${uri.port}" else ""
            return "${uri.scheme.lowercase()}://${uri.host}$portPart$path"
        }

        private fun defaultHttpsTransport(): EdgeDirectoryHttpTransport =
            EdgeDirectoryHttpTransport { method, url, headers, bodyBytes ->
                val conn = (URL(url).openConnection() as? HttpsURLConnection)
                    ?: throw IllegalArgumentException("HTTPS transport required.")
                try {
                    conn.instanceFollowRedirects = false
                    conn.connectTimeout = 15_000
                    conn.readTimeout = 15_000
                    conn.requestMethod = method
                    headers.forEach { (k, v) -> conn.setRequestProperty(k, v) }
                    if (bodyBytes != null) {
                        conn.doOutput = true
                        conn.outputStream.use { it.write(bodyBytes) }
                    }
                    val code = conn.responseCode
                    val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                    val text = stream?.use { input ->
                        val buf = ByteArray(MAX_RESPONSE_BYTES)
                        var readTotal = 0
                        while (readTotal < buf.size) {
                            val n = input.read(buf, readTotal, buf.size - readTotal)
                            if (n <= 0) break
                            readTotal += n
                        }
                        String(buf, 0, readTotal, Charsets.UTF_8)
                    }.orEmpty()
                    val retryAfter = conn.getHeaderField("Retry-After")?.trim()?.toIntOrNull()
                    EdgeDirectoryHttpRawResponse(code, text, retryAfter)
                } finally {
                    conn.disconnect()
                }
            }
    }
}
