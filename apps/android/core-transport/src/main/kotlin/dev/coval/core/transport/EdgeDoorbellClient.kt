package dev.coval.core.transport

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.net.URL
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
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

@Serializable
private data class EdgeWakeResponseDto(
    val status: String? = null,
    val fcmDispatched: Boolean? = null
)

@Serializable
private data class EdgeTurnCredentialsDto(
    val iceUrls: List<String> = emptyList(),
    val ttlSec: Int? = null
)

typealias EdgeRequestPopSigner = (method: String, path: String, body: ByteArray) -> EdgeDeviceRequestHeaders

/**
 * Optional self-hosted Cloudflare Edge doorbell client (HTTPS-only, zero hardcoded endpoints).
 */
object EdgeDoorbellClient {
    private const val MAX_TURN_CACHE_ENTRIES = 64
    private data class CachedTurnEntry(val iceUrls: Array<String>, val expiresAtNanos: Long)

    private val json = Json { ignoreUnknownKeys = true }
    private val secureRandom = SecureRandom()
    private val turnCache = ConcurrentHashMap<String, CachedTurnEntry>()

    /**
     * Optional platform hook for decrypting/migrating protected client PFX files
     * (e.g., AndroidKeyStore CVKS1 wrapper) before PKCS12 parsing.
     */
    @Volatile
    var clientCertBytesLoader: ((File) -> ByteArray)? = null

    fun clearTurnCache() {
        turnCache.clear()
    }

    internal fun computeTurnCacheTtlSec(ttlSec: Int?): Long {
        val ttl = ttlSec ?: 3600
        if (ttl <= 0) return 0L
        val cacheSec = minOf(3000, ttl - 600)
        return if (cacheSec > 0) cacheSec.toLong() else 0L
    }

    internal fun isWakeAccepted(statusCode: Int, responseBody: String?): Boolean {
        if (statusCode !in 200..299) return false
        if (responseBody.isNullOrBlank()) return true
        val parsed = runCatching {
            json.decodeFromString(EdgeWakeResponseDto.serializer(), responseBody)
        }.getOrNull()
        return parsed?.fcmDispatched != false
    }

    internal fun parseTurnResponse(body: String): Pair<Array<String>, Int?> {
        val parsed = runCatching {
            json.decodeFromString(EdgeTurnCredentialsDto.serializer(), body)
        }.getOrNull() ?: return emptyArray<String>() to null
        return parsed.iceUrls.toTypedArray() to parsed.ttlSec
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

    data class AsymmetricWakeProof(
        val alg: String,
        val callerPubKeyB64: String,
        val callerProofHex: String,
    )

    fun buildWakeTranscript(
        targetDeviceIdHex: String,
        timestampMs: Long,
        nonceHex: String,
        alg: String? = null,
    ): String {
        val base = "coval-wake-v5|${targetDeviceIdHex.lowercase()}|$timestampMs|${nonceHex.lowercase()}"
        return if (alg.isNullOrEmpty() || alg == "HMAC-SHA256") base else "$base|$alg"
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
        val payload = buildWakeTranscript(targetDeviceIdHex, timestampMs, nonceHex)
        return bytesToHex(mac.doFinal(payload.toByteArray(Charsets.UTF_8)))
    }

    fun computeAsymmetricCallerProofHex(
        callerIdentity: IdentityKeyProvider,
        targetDeviceIdHex: String,
        timestampMs: Long,
        nonceHex: String,
    ): AsymmetricWakeProof {
        val alg = callerIdentity.wireAlgorithm
        require(EdgeEnrollmentCodec.isSupportedAlgorithm(alg)) {
            "Unsupported wake proof algorithm: $alg"
        }
        val spkiBytes = callerIdentity.exportSubjectPublicKeyInfo()
        val spkiDeviceId = EdgeEnrollmentCodec.computeDeviceIdFromSpki(spkiBytes)
        require(spkiDeviceId == callerIdentity.deviceId) {
            "Identity provider deviceId does not match SHA-256(SPKI)."
        }
        val transcript = buildWakeTranscript(targetDeviceIdHex, timestampMs, nonceHex, alg)
            .toByteArray(Charsets.UTF_8)
        val sig = callerIdentity.signData(transcript)
        require(sig.isNotEmpty()) { "Identity provider returned an empty wake proof signature." }
        return AsymmetricWakeProof(
            alg = alg,
            callerPubKeyB64 = Base64.getEncoder().encodeToString(spkiBytes),
            callerProofHex = bytesToHex(sig),
        )
    }

    internal fun buildWakeRequestJson(
        targetDeviceIdHex: String,
        wakeTicket: String,
        timestampMs: Long,
        nonceHex: String,
        callerProofHex: String,
        e2eeDoorbellB64: String,
        alg: String? = null,
        callerPubKeyB64: String? = null,
    ): String = buildString {
        append('{')
        append("\"targetDeviceId\":\"").append(escapeJson(targetDeviceIdHex.lowercase())).append("\",")
        append("\"wakeTicket\":\"").append(escapeJson(wakeTicket)).append("\",")
        append("\"timestampMs\":").append(timestampMs).append(',')
        append("\"nonceHex\":\"").append(nonceHex.lowercase()).append("\",")
        if (!alg.isNullOrEmpty()) {
            append("\"alg\":\"").append(escapeJson(alg)).append("\",")
        }
        if (!callerPubKeyB64.isNullOrEmpty()) {
            append("\"callerPubKeyB64\":\"").append(escapeJson(callerPubKeyB64)).append("\",")
        }
        append("\"callerProofHex\":\"").append(callerProofHex).append("\",")
        append("\"e2eeDoorbellB64\":\"").append(escapeJson(e2eeDoorbellB64)).append("\"")
        append('}')
    }

    fun checkHealth(
        baseUrl: String,
        bearerToken: String? = null,
        clientPfxFile: File? = null,
        popSigner: EdgeRequestPopSigner? = null
    ): Boolean = checkHealthDetailed(baseUrl, bearerToken, clientPfxFile, popSigner).ok

    fun checkHealthDetailed(
        baseUrl: String,
        bearerToken: String? = null,
        clientPfxFile: File? = null,
        popSigner: EdgeRequestPopSigner? = null
    ): EdgeHealthOutcome {
        val normalized = requireHttpsBaseUrl(baseUrl)
        val url = URL("${normalized}health")
        val conn = (url.openConnection() as HttpsURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 12_000
            readTimeout = 12_000
            applyAuthHeaders(this, "GET", url.path, ByteArray(0), bearerToken, popSigner)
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

    fun fetchTurnIceUrls(
        baseUrl: String,
        bearerToken: String? = null,
        clientPfxFile: File? = null,
        popSigner: EdgeRequestPopSigner? = null,
        popCacheIdentity: String? = null
    ): Array<String> {
        val normalized = requireHttpsBaseUrl(baseUrl)
        val cacheKey = buildTurnCacheKey(normalized, bearerToken, clientPfxFile, popSigner, popCacheIdentity)
        val nowNanos = System.nanoTime()
        turnCache[cacheKey]?.let { cached ->
            if (cached.expiresAtNanos - nowNanos > 0L) {
                return cached.iceUrls.copyOf()
            }
            turnCache.remove(cacheKey, cached)
        }

        val url = URL("${normalized}v1/turn-credentials")
        val conn = (url.openConnection() as HttpsURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 10_000
            readTimeout = 10_000
            applyAuthHeaders(this, "GET", url.path, ByteArray(0), bearerToken, popSigner)
            applyOptionalClientCert(this, clientPfxFile)
        }
        return try {
            if (conn.responseCode !in 200..299) return emptyArray()
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val (urls, ttlSec) = parseTurnResponse(body)
            val cacheSec = computeTurnCacheTtlSec(ttlSec)
            if (urls.isNotEmpty() && cacheSec > 0L) {
                val writeNow = System.nanoTime()
                pruneTurnCache(writeNow)
                turnCache[cacheKey] = CachedTurnEntry(urls.copyOf(), writeNow + cacheSec * 1_000_000_000L)
            }
            urls
        } catch (_: Throwable) {
            emptyArray()
        } finally {
            conn.disconnect()
        }
    }

    private fun pruneTurnCache(nowNanos: Long) {
        val it = turnCache.entries.iterator()
        while (it.hasNext()) {
            if (it.next().value.expiresAtNanos - nowNanos <= 0L) {
                it.remove()
            }
        }
        if (turnCache.size < MAX_TURN_CACHE_ENTRIES) return
        val evictIt = turnCache.keys.iterator()
        while (turnCache.size >= MAX_TURN_CACHE_ENTRIES && evictIt.hasNext()) {
            turnCache.remove(evictIt.next())
        }
    }

    internal fun buildTurnCacheKey(
        normalizedBaseUrl: String,
        bearerToken: String?,
        clientPfxFile: File?,
        popSigner: EdgeRequestPopSigner? = null,
        popCacheIdentity: String? = null
    ): String {
        val trimmed = bearerToken?.trim().orEmpty()
        val tokenId = when {
            popSigner != null -> {
                val id = popCacheIdentity?.trim().orEmpty()
                if (id.isNotEmpty()) {
                    "pop:${bytesToHex(MessageDigest.getInstance("SHA-256").digest(id.toByteArray(Charsets.UTF_8)))}"
                } else {
                    "pop:signer:${System.identityHashCode(popSigner).toString(16)}"
                }
            }
            trimmed.isEmpty() -> "anon"
            else -> bytesToHex(MessageDigest.getInstance("SHA-256").digest(trimmed.toByteArray(Charsets.UTF_8)))
        }
        val certId = if (clientPfxFile != null && clientPfxFile.exists()) {
            runCatching {
                bytesToHex(MessageDigest.getInstance("SHA-256").digest(clientPfxFile.readBytes()))
            }.getOrElse { clientPfxFile.absolutePath }
        } else {
            "nocert"
        }
        return "$normalizedBaseUrl|$tokenId|$certId"
    }

    internal fun buildAuthHeaders(
        method: String,
        path: String,
        body: ByteArray,
        bearerToken: String?,
        popSigner: EdgeRequestPopSigner?
    ): Map<String, String> {
        if (popSigner != null) {
            return popSigner(method, path, body).toHeaderMap()
        }
        val trimmed = bearerToken?.trim().orEmpty()
        return if (trimmed.isNotEmpty()) mapOf("Authorization" to "Bearer $trimmed") else emptyMap()
    }

    private fun applyAuthHeaders(
        conn: HttpsURLConnection,
        method: String,
        path: String,
        body: ByteArray,
        bearerToken: String?,
        popSigner: EdgeRequestPopSigner?
    ) {
        buildAuthHeaders(method, path, body, bearerToken, popSigner).forEach { (k, v) ->
            conn.setRequestProperty(k, v)
        }
    }

    fun sendWake(
        baseUrl: String,
        targetDeviceIdHex: String,
        callerAuthPubHashHex: String,
        wakeTicket: String,
        e2eeDoorbellB64: String,
        timestampMs: Long = System.currentTimeMillis(),
        bearerToken: String? = null,
        clientPfxFile: File? = null,
        popSigner: EdgeRequestPopSigner? = null
    ): EdgeWakeOutcome {
        val normalized = requireHttpsBaseUrl(baseUrl)
        val nonceBytes = ByteArray(16).also { secureRandom.nextBytes(it) }
        val nonceHex = bytesToHex(nonceBytes)
        val proofHex = computeCallerProofHex(callerAuthPubHashHex, targetDeviceIdHex, timestampMs, nonceHex)
        val bodyJson = buildWakeRequestJson(
            targetDeviceIdHex = targetDeviceIdHex,
            wakeTicket = wakeTicket,
            timestampMs = timestampMs,
            nonceHex = nonceHex,
            callerProofHex = proofHex,
            e2eeDoorbellB64 = e2eeDoorbellB64,
        )
        return postWakeJson(normalized, bodyJson, bearerToken, clientPfxFile, popSigner)
    }

    fun sendWake(
        baseUrl: String,
        targetDeviceIdHex: String,
        callerIdentity: IdentityKeyProvider,
        wakeTicket: String,
        e2eeDoorbellB64: String,
        timestampMs: Long = System.currentTimeMillis(),
        bearerToken: String? = null,
        clientPfxFile: File? = null,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeWakeOutcome {
        val normalized = requireHttpsBaseUrl(baseUrl)
        val nonceHex = bytesToHex(ByteArray(16).also { secureRandom.nextBytes(it) })
        val proof = computeAsymmetricCallerProofHex(callerIdentity, targetDeviceIdHex, timestampMs, nonceHex)
        val bodyJson = buildWakeRequestJson(
            targetDeviceIdHex = targetDeviceIdHex,
            wakeTicket = wakeTicket,
            timestampMs = timestampMs,
            nonceHex = nonceHex,
            callerProofHex = proof.callerProofHex,
            e2eeDoorbellB64 = e2eeDoorbellB64,
            alg = proof.alg,
            callerPubKeyB64 = proof.callerPubKeyB64,
        )
        return postWakeJson(normalized, bodyJson, bearerToken, clientPfxFile, popSigner)
    }

    private fun postWakeJson(
        normalizedBaseUrl: String,
        bodyJson: String,
        bearerToken: String?,
        clientPfxFile: File?,
        popSigner: EdgeRequestPopSigner?,
    ): EdgeWakeOutcome {
        val bodyBytes = bodyJson.toByteArray(Charsets.UTF_8)
        val url = URL("${normalizedBaseUrl}v1/wake")
        val conn = (url.openConnection() as HttpsURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 8_000
            readTimeout = 8_000
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            applyAuthHeaders(this, "POST", url.path, bodyBytes, bearerToken, popSigner)
            applyOptionalClientCert(this, clientPfxFile)
        }
        return try {
            conn.outputStream.use { it.write(bodyBytes) }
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
