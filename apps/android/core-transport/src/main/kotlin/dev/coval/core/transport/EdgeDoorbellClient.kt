package dev.coval.core.transport

import java.io.File
import java.net.URL
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

data class EdgeWakeOutcome(
    val statusCode: Int,
    val accepted: Boolean,
    val retryAfterSec: Int?
)

data class EdgeHealthOutcome(
    val ok: Boolean,
    val statusCode: Int,
    val errorMessage: String? = null
)

/**
 * Optional self-hosted Cloudflare Edge doorbell client (HTTPS-only, zero hardcoded endpoints).
 */
object EdgeDoorbellClient {
    private data class CachedTurnEntry(val iceUrls: Array<String>, val expiresAtNanos: Long)

    private val secureRandom = SecureRandom()
    private val turnCache = ConcurrentHashMap<String, CachedTurnEntry>()
    private val fcmFalseRegex = Regex("\"fcmDispatched\"\\s*:\\s*false", RegexOption.IGNORE_CASE)
    private val iceUrlsArrayRegex = Regex("\"iceUrls\"\\s*:\\s*\\[([^\\]]*)\\]")
    private val quotedStringRegex = Regex("\"([^\"]+)\"")
    private val ttlSecRegex = Regex("\"ttlSec\"\\s*:\\s*(\\d+)")

    /**
     * Optional platform hook for decrypting/migrating protected client PFX files
     * (e.g., AndroidKeyStore CVKS1 wrapper) before PKCS12 parsing.
     */
    @Volatile
    var clientCertBytesLoader: ((File) -> ByteArray)? = null

    internal fun clearTurnCacheForTests() {
        turnCache.clear()
    }

    internal fun isWakeAccepted(statusCode: Int, responseBody: String?): Boolean {
        if (statusCode !in 200..299) return false
        if (!responseBody.isNullOrBlank() && fcmFalseRegex.containsMatchIn(responseBody)) {
            return false
        }
        return true
    }

    internal fun parseTurnResponse(body: String): Pair<Array<String>, Int> {
        val arrMatch = iceUrlsArrayRegex.find(body) ?: return emptyArray<String>() to 3600
        val urls = quotedStringRegex.findAll(arrMatch.groupValues[1])
            .map { it.groupValues[1] }
            .toList()
            .toTypedArray()
        val ttlSec = ttlSecRegex.find(body)?.groupValues?.get(1)?.toIntOrNull()?.takeIf { it > 0 } ?: 3600
        return urls to ttlSec
    }

    fun resolveClientCertFile(filesDir: File): File? =
        File(filesDir, "edge-client.pfx").takeIf { it.exists() }
            ?: File(filesDir, "edge-client.p12").takeIf { it.exists() }

    fun loadClientKeyStore(pfxFile: File): KeyStore {
        val bytes = clientCertBytesLoader?.invoke(pfxFile) ?: pfxFile.readBytes()
        val ks = KeyStore.getInstance("PKCS12")
        bytes.inputStream().use { ks.load(it, charArrayOf()) }
        return ks
    }

    fun computeCallerProofHex(
        callerAuthPubHashHex: String,
        targetDeviceIdHex: String,
        timestampMs: Long,
        nonceHex: String
    ): String {
        val keyBytes = hexToBytes(callerAuthPubHashHex)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(keyBytes, "HmacSHA256"))
        val payload = "coval-wake-v5|${targetDeviceIdHex.lowercase()}|$timestampMs|${nonceHex.lowercase()}"
        return bytesToHex(mac.doFinal(payload.toByteArray(Charsets.UTF_8)))
    }

    fun checkHealth(baseUrl: String, bearerToken: String? = null, clientPfxFile: File? = null): Boolean =
        checkHealthDetailed(baseUrl, bearerToken, clientPfxFile).ok

    fun checkHealthDetailed(baseUrl: String, bearerToken: String? = null, clientPfxFile: File? = null): EdgeHealthOutcome {
        val normalized = requireHttpsBaseUrl(baseUrl)
        val conn = (URL("${normalized}health").openConnection() as HttpsURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 12_000
            readTimeout = 12_000
            if (!bearerToken.isNullOrBlank()) {
                setRequestProperty("Authorization", "Bearer ${bearerToken.trim()}")
            }
            applyOptionalClientCert(this, clientPfxFile)
        }
        return try {
            val code = conn.responseCode
            EdgeHealthOutcome(code in 200..299, code, null)
        } catch (t: Throwable) {
            EdgeHealthOutcome(false, 0, t.message ?: t.javaClass.simpleName)
        } finally {
            conn.disconnect()
        }
    }

    fun fetchTurnIceUrls(baseUrl: String, bearerToken: String? = null, clientPfxFile: File? = null): Array<String> {
        val normalized = requireHttpsBaseUrl(baseUrl)
        val cacheKey = buildTurnCacheKey(normalized, bearerToken)
        val nowNanos = System.nanoTime()
        turnCache[cacheKey]?.let { cached ->
            if (cached.expiresAtNanos - nowNanos > 0L) {
                return cached.iceUrls.copyOf()
            }
        }

        val conn = (URL("${normalized}v1/turn-credentials").openConnection() as HttpsURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 10_000
            readTimeout = 10_000
            if (!bearerToken.isNullOrBlank()) {
                setRequestProperty("Authorization", "Bearer ${bearerToken.trim()}")
            }
            applyOptionalClientCert(this, clientPfxFile)
        }
        return try {
            if (conn.responseCode !in 200..299) return emptyArray()
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val (urls, ttlSec) = parseTurnResponse(body)
            if (urls.isNotEmpty()) {
                val cacheSec = (ttlSec - 600).coerceIn(60, 3000).toLong()
                turnCache[cacheKey] = CachedTurnEntry(urls.copyOf(), System.nanoTime() + cacheSec * 1_000_000_000L)
            }
            urls
        } catch (_: Throwable) {
            emptyArray()
        } finally {
            conn.disconnect()
        }
    }

    private fun buildTurnCacheKey(normalizedBaseUrl: String, bearerToken: String?): String {
        val trimmed = bearerToken?.trim().orEmpty()
        val tokenId = if (trimmed.isEmpty()) {
            "anon"
        } else {
            bytesToHex(MessageDigest.getInstance("SHA-256").digest(trimmed.toByteArray(Charsets.UTF_8)))
        }
        return "$normalizedBaseUrl|$tokenId"
    }

    fun sendWake(
        baseUrl: String,
        targetDeviceIdHex: String,
        callerAuthPubHashHex: String,
        wakeTicket: String,
        e2eeDoorbellB64: String,
        timestampMs: Long = System.currentTimeMillis(),
        bearerToken: String? = null,
        clientPfxFile: File? = null
    ): EdgeWakeOutcome {
        val normalized = requireHttpsBaseUrl(baseUrl)
        val nonceBytes = ByteArray(16).also { secureRandom.nextBytes(it) }
        val nonceHex = bytesToHex(nonceBytes)
        val proofHex = computeCallerProofHex(callerAuthPubHashHex, targetDeviceIdHex, timestampMs, nonceHex)
        val bodyJson = buildString {
            append('{')
            append("\"targetDeviceId\":\"").append(escapeJson(targetDeviceIdHex.lowercase())).append("\",")
            append("\"wakeTicket\":\"").append(escapeJson(wakeTicket)).append("\",")
            append("\"timestampMs\":").append(timestampMs).append(',')
            append("\"nonceHex\":\"").append(nonceHex).append("\",")
            append("\"callerProofHex\":\"").append(proofHex).append("\",")
            append("\"e2eeDoorbellB64\":\"").append(escapeJson(e2eeDoorbellB64)).append("\"")
            append('}')
        }

        val conn = (URL("${normalized}v1/wake").openConnection() as HttpsURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 8_000
            readTimeout = 8_000
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            if (!bearerToken.isNullOrBlank()) {
                setRequestProperty("Authorization", "Bearer ${bearerToken.trim()}")
            }
            applyOptionalClientCert(this, clientPfxFile)
        }
        return try {
            conn.outputStream.use { it.write(bodyJson.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val responseBody = if (code in 200..299) {
                runCatching { conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() } }.getOrNull()
            } else {
                null
            }
            val retryAfter = conn.getHeaderField("Retry-After")?.toIntOrNull()
            EdgeWakeOutcome(code, isWakeAccepted(code, responseBody), retryAfter)
        } finally {
            conn.disconnect()
        }
    }

    private fun applyOptionalClientCert(conn: HttpsURLConnection, pfxFile: File?) {
        if (pfxFile == null || !pfxFile.exists()) return
        val ks = loadClientKeyStore(pfxFile)
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, charArrayOf())
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(kmf.keyManagers, null, secureRandom)
        conn.sslSocketFactory = ctx.socketFactory
    }

    internal fun requireHttpsBaseUrl(baseUrl: String): String {
        val trimmed = baseUrl.trim()
        require(trimmed.startsWith("https://", ignoreCase = true)) {
            "Edge endpoint must use HTTPS."
        }
        return if (trimmed.endsWith("/")) trimmed else "$trimmed/"
    }

    private fun escapeJson(value: String): String =
        value.replace("\\", "\\\\").replace("\"", "\\\"")

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Invalid hex length" }
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }
}
