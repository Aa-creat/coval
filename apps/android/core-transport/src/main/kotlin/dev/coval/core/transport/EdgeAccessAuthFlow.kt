package dev.coval.core.transport

import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean

enum class EdgeAccessCallbackStatus {
    OK,
    EXPIRED,
    REPLAY_DETECTED,
    INVALID_REDIRECT_URI,
    STATE_MISMATCH,
    MISSING_CODE,
    PROVIDER_ERROR,
}

data class EdgeAccessCallbackResult(
    val status: EdgeAccessCallbackStatus,
    val authorizationCode: String? = null,
    val codeVerifier: String? = null,
    val redirectUri: String? = null,
    val errorCode: String? = null,
    val errorDescription: String? = null,
) {
    val isSuccess: Boolean get() = status == EdgeAccessCallbackStatus.OK
}

/**
 * RFC 7636 PKCE (S256) + CSRF state browser enrollment flow for Cloudflare Access edge onboarding.
 * Supports Android App Links (`coval://edge-enroll`) and Windows loopback callbacks
 * (`http://127.0.0.1:<port>/cb`) with monotonic TTL and atomic single-use replay protection.
 */
object EdgeAccessAuthFlow {
    const val ANDROID_APP_LINK_REDIRECT_URI = "coval://edge-enroll"
    const val ENROLL_START_PATH = "/v1/auth/enroll/start"
    const val DEFAULT_SESSION_TTL_MS = 300_000L
    const val DEFAULT_ENTROPY_BYTES = 32
    private const val MIN_VERIFIER_LENGTH = 43
    private const val MAX_VERIFIER_LENGTH = 128
    private const val MAX_AUTH_CODE_LENGTH = 2048

    private val uniqueQueryKeys = setOf("state", "code", "error", "error_description")
    private val secureRandom = SecureRandom()

    fun buildWindowsLoopbackRedirectUri(port: Int): String {
        require(port in 1..65535) { "Loopback port must be in 1..65535." }
        return "http://127.0.0.1:$port/cb"
    }

    fun generateCodeVerifier(entropyBytes: Int = DEFAULT_ENTROPY_BYTES): String {
        require(entropyBytes in 32..96) { "Entropy bytes must be in 32..96." }
        val raw = ByteArray(entropyBytes)
        secureRandom.nextBytes(raw)
        return toBase64Url(raw)
    }

    fun generateState(entropyBytes: Int = DEFAULT_ENTROPY_BYTES): String {
        require(entropyBytes in 16..64) { "State entropy bytes must be in 16..64." }
        val raw = ByteArray(entropyBytes)
        secureRandom.nextBytes(raw)
        return toBase64Url(raw)
    }

    fun isValidCodeVerifier(codeVerifier: String?): Boolean {
        if (codeVerifier.isNullOrEmpty() ||
            codeVerifier.length !in MIN_VERIFIER_LENGTH..MAX_VERIFIER_LENGTH
        ) {
            return false
        }
        return codeVerifier.all { c ->
            (c in 'A'..'Z') || (c in 'a'..'z') || (c in '0'..'9') ||
                c == '-' || c == '.' || c == '_' || c == '~'
        }
    }

    fun computeCodeChallengeS256(codeVerifier: String): String {
        require(isValidCodeVerifier(codeVerifier)) { "Code verifier does not conform to RFC 7636." }
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(codeVerifier.toByteArray(StandardCharsets.US_ASCII))
        return toBase64Url(digest)
    }

    fun buildAuthorizeUrl(
        edgeBaseUrl: String,
        redirectUri: String,
        state: String,
        codeChallenge: String,
        deviceId: String? = null,
    ): String {
        val baseUri = runCatching { URI(edgeBaseUrl) }.getOrNull()
            ?: throw IllegalArgumentException("Invalid edge base URL.")
        require(
            baseUri.scheme.equals("https", ignoreCase = true) &&
                !baseUri.host.isNullOrBlank() &&
                baseUri.userInfo.isNullOrEmpty() &&
                baseUri.rawQuery.isNullOrEmpty() &&
                baseUri.rawFragment.isNullOrEmpty() &&
                (baseUri.rawPath.isNullOrEmpty() || baseUri.rawPath == "/")
        ) { "Edge base URL must be a valid HTTPS root origin without userinfo, path, query, or fragment." }
        require(isAllowedRedirectUri(redirectUri)) {
            "Redirect URI must be coval://edge-enroll or http://127.0.0.1:<port>/cb."
        }
        require(state.isNotBlank()) { "State must not be empty." }
        require(codeChallenge.isNotBlank()) { "Code challenge must not be empty." }

        val portPart = if (baseUri.port > 0) ":${baseUri.port}" else ""
        val origin = "${baseUri.scheme.lowercase()}://${baseUri.host}$portPart"
        val sb = StringBuilder()
            .append(origin).append(ENROLL_START_PATH)
            .append("?response_type=code")
            .append("&redirect_uri=").append(urlEncode(redirectUri))
            .append("&state=").append(urlEncode(state))
            .append("&code_challenge=").append(urlEncode(codeChallenge))
            .append("&code_challenge_method=S256")
        if (!deviceId.isNullOrBlank()) {
            sb.append("&device_id=").append(urlEncode(deviceId.trim()))
        }
        return sb.toString()
    }

    fun createSession(
        edgeBaseUrl: String,
        redirectUri: String = ANDROID_APP_LINK_REDIRECT_URI,
        nowMonoMs: Long,
        ttlMs: Long = DEFAULT_SESSION_TTL_MS,
        deviceId: String? = null,
    ): EdgeAccessAuthSession {
        require(ttlMs > 0L) { "Session TTL must be positive." }
        val verifier = generateCodeVerifier()
        val challenge = computeCodeChallengeS256(verifier)
        val state = generateState()
        val authorizeUrl = buildAuthorizeUrl(edgeBaseUrl, redirectUri, state, challenge, deviceId)
        return EdgeAccessAuthSession(
            edgeBaseUrl = edgeBaseUrl,
            redirectUri = redirectUri,
            state = state,
            codeVerifier = verifier,
            codeChallenge = challenge,
            authorizeUrl = authorizeUrl,
            createdAtMonoMs = nowMonoMs,
            expiresAtMonoMs = nowMonoMs + ttlMs,
        )
    }

    fun isAllowedRedirectUri(redirectUri: String?): Boolean {
        if (redirectUri.isNullOrBlank()) return false
        val uri = runCatching { URI(redirectUri) }.getOrNull() ?: return false
        if (!uri.userInfo.isNullOrEmpty() || !uri.rawQuery.isNullOrEmpty() || !uri.rawFragment.isNullOrEmpty()) {
            return false
        }
        val rawPath = uri.rawPath.orEmpty()
        if (rawPath.contains("..")) return false
        if (uri.scheme.equals("coval", ignoreCase = true) &&
            uri.host.equals("edge-enroll", ignoreCase = true) &&
            uri.port == -1 &&
            (rawPath.isEmpty() || rawPath == "/")
        ) {
            return true
        }
        if (uri.scheme.equals("http", ignoreCase = true) &&
            uri.host.equals("127.0.0.1", ignoreCase = true) &&
            uri.port in 1..65535 &&
            rawPath == "/cb"
        ) {
            return true
        }
        return false
    }

    internal fun fixedTimeEqualsUtf8(a: String, b: String): Boolean {
        val ba = a.toByteArray(StandardCharsets.UTF_8)
        val bb = b.toByteArray(StandardCharsets.UTF_8)
        return MessageDigest.isEqual(ba, bb)
    }

    internal fun parseQueryOrNull(rawQuery: String?): Map<String, String>? {
        if (rawQuery.isNullOrEmpty()) return emptyMap()
        val map = LinkedHashMap<String, String>()
        for (part in rawQuery.split('&')) {
            if (part.isEmpty()) continue
            val eq = part.indexOf('=')
            val key = try {
                URLDecoder.decode(if (eq < 0) part else part.substring(0, eq), StandardCharsets.UTF_8.name())
            } catch (_: IllegalArgumentException) {
                return null
            }
            val value = try {
                if (eq < 0) "" else URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8.name())
            } catch (_: IllegalArgumentException) {
                return null
            }
            if (key in uniqueQueryKeys && map.containsKey(key)) return null
            map[key] = value
        }
        return map
    }

    internal fun matchesRedirectTarget(expected: URI, actual: URI): Boolean {
        if (!actual.userInfo.isNullOrEmpty() || !actual.rawFragment.isNullOrEmpty()) return false
        val actualPath = actual.rawPath.orEmpty()
        if (actualPath.contains("..")) return false
        return expected.scheme.equals(actual.scheme, ignoreCase = true) &&
            expected.host.equals(actual.host, ignoreCase = true) &&
            expected.port == actual.port &&
            expected.rawPath.orEmpty() == actualPath
    }

    internal fun isValidAuthCode(code: String?): Boolean =
        !code.isNullOrBlank() && code.length <= MAX_AUTH_CODE_LENGTH

    private fun toBase64Url(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun urlEncode(value: String): String =
        URLEncoder.encode(value, StandardCharsets.UTF_8.name()).replace("+", "%20")
}

class EdgeAccessAuthSession internal constructor(
    val edgeBaseUrl: String,
    val redirectUri: String,
    val state: String,
    val codeVerifier: String,
    val codeChallenge: String,
    val authorizeUrl: String,
    val createdAtMonoMs: Long,
    val expiresAtMonoMs: Long,
) {
    private val expectedRedirect = URI(redirectUri)
    private val consumed = AtomicBoolean(false)

    val isConsumed: Boolean get() = consumed.get()

    fun validateAndConsumeCallback(callbackUri: String, nowMonoMs: Long): EdgeAccessCallbackResult {
        if (consumed.get()) {
            return EdgeAccessCallbackResult(EdgeAccessCallbackStatus.REPLAY_DETECTED)
        }
        if (nowMonoMs > expiresAtMonoMs) {
            return EdgeAccessCallbackResult(EdgeAccessCallbackStatus.EXPIRED)
        }
        val actualUri = runCatching { URI(callbackUri) }.getOrNull()
            ?: return EdgeAccessCallbackResult(EdgeAccessCallbackStatus.INVALID_REDIRECT_URI)
        if (!EdgeAccessAuthFlow.matchesRedirectTarget(expectedRedirect, actualUri)) {
            return EdgeAccessCallbackResult(EdgeAccessCallbackStatus.INVALID_REDIRECT_URI)
        }

        val query = EdgeAccessAuthFlow.parseQueryOrNull(actualUri.rawQuery)
            ?: return EdgeAccessCallbackResult(EdgeAccessCallbackStatus.INVALID_REDIRECT_URI)
        val actualState = query["state"]
        if (actualState == null || !EdgeAccessAuthFlow.fixedTimeEqualsUtf8(state, actualState)) {
            return EdgeAccessCallbackResult(EdgeAccessCallbackStatus.STATE_MISMATCH)
        }

        val errorCode = query["error"]
        if (!errorCode.isNullOrBlank()) {
            if (!consumed.compareAndSet(false, true)) {
                return EdgeAccessCallbackResult(EdgeAccessCallbackStatus.REPLAY_DETECTED)
            }
            return EdgeAccessCallbackResult(
                status = EdgeAccessCallbackStatus.PROVIDER_ERROR,
                errorCode = errorCode,
                errorDescription = query["error_description"],
            )
        }

        val code = query["code"]
        if (!EdgeAccessAuthFlow.isValidAuthCode(code)) {
            return EdgeAccessCallbackResult(EdgeAccessCallbackStatus.MISSING_CODE)
        }

        if (!consumed.compareAndSet(false, true)) {
            return EdgeAccessCallbackResult(EdgeAccessCallbackStatus.REPLAY_DETECTED)
        }
        return EdgeAccessCallbackResult(
            status = EdgeAccessCallbackStatus.OK,
            authorizationCode = code,
            codeVerifier = codeVerifier,
            redirectUri = redirectUri,
        )
    }
}
