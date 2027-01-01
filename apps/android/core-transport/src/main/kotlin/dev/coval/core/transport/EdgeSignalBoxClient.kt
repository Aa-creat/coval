package dev.coval.core.transport

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

@Serializable
private data class SignalBoxPostDto(
    val role: String,
    val blob: String
)

@Serializable
private data class SignalBoxGetDto(
    val role: String? = null,
    val blob: String? = null
)

/**
 * E2EE ephemeral signaling client for Cloudflare RAM-only SignalBoxDO (/v1/signal/{rendezvousId}).
 * Wire-compatible with Windows EdgeSignalBoxClient (AES-256-GCM: nonce[12] || tag[16] || ciphertext).
 */
object EdgeSignalBoxClient {
    const val MAX_SIGNAL_BLOB_BYTES = 16 * 1024
    const val BUCKET_WINDOW_SECONDS = 60L
    private const val NONCE_SIZE = 12
    private const val TAG_SIZE = 16

    private val secureRandom = SecureRandom()
    private val json = Json { ignoreUnknownKeys = true }

    fun computeTimeBucket(unixTimeSeconds: Long): Long = unixTimeSeconds / BUCKET_WINDOW_SECONDS

    fun deriveRendezvousId(pairKey32: ByteArray, timeBucket: Long): String {
        require(pairKey32.size == 32) { "pairKey must be 32 bytes." }
        val md = MessageDigest.getInstance("SHA-256")
        md.update("coval-rv-v5".toByteArray(Charsets.US_ASCII))
        md.update(pairKey32)
        md.update(timeBucket.toString().toByteArray(Charsets.US_ASCII))
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    fun validateRendezvousId(rendezvousId: String): String {
        val normalized = rendezvousId.lowercase()
        require(normalized.length == 64 && normalized.all { (it in '0'..'9') || (it in 'a'..'f') }) {
            "rendezvousId must be 64 hex characters."
        }
        return normalized
    }

    fun encryptSignalBlobB64(
        pairKey32: ByteArray,
        plaintextJson: String,
        rendezvousId: String,
        role: String
    ): String {
        val normalizedId = validateRendezvousId(rendezvousId)
        validateRole(role)
        require(pairKey32.size == 32) { "pairKey must be 32 bytes." }
        val nonce = ByteArray(NONCE_SIZE).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(pairKey32, "AES"), GCMParameterSpec(TAG_SIZE * 8, nonce))
        cipher.updateAAD(buildAad(normalizedId, role))
        val ctWithTag = cipher.doFinal(plaintextJson.toByteArray(Charsets.UTF_8))
        val ctLen = ctWithTag.size - TAG_SIZE

        // Layout: nonce[12] || tag[16] || ciphertext
        val out = ByteArray(NONCE_SIZE + TAG_SIZE + ctLen)
        System.arraycopy(nonce, 0, out, 0, NONCE_SIZE)
        System.arraycopy(ctWithTag, ctLen, out, NONCE_SIZE, TAG_SIZE)
        System.arraycopy(ctWithTag, 0, out, NONCE_SIZE + TAG_SIZE, ctLen)

        val b64 = Base64.getEncoder().encodeToString(out)
        require(b64.toByteArray(Charsets.UTF_8).size <= MAX_SIGNAL_BLOB_BYTES) {
            "Encrypted signal blob exceeds 16 KiB limit."
        }
        return b64
    }

    fun decryptSignalBlobB64(
        pairKey32: ByteArray,
        blobB64: String,
        rendezvousId: String,
        role: String
    ): String {
        val normalizedId = validateRendezvousId(rendezvousId)
        validateRole(role)
        require(pairKey32.size == 32) { "pairKey must be 32 bytes." }
        require(blobB64.toByteArray(Charsets.UTF_8).size <= MAX_SIGNAL_BLOB_BYTES) {
            "Signal blob exceeds 16 KiB limit."
        }

        val raw = Base64.getDecoder().decode(blobB64)
        require(raw.size >= NONCE_SIZE + TAG_SIZE) { "Signal blob truncated." }
        val nonce = raw.copyOfRange(0, NONCE_SIZE)
        val tag = raw.copyOfRange(NONCE_SIZE, NONCE_SIZE + TAG_SIZE)
        val ctLen = raw.size - NONCE_SIZE - TAG_SIZE
        val ctWithTag = ByteArray(ctLen + TAG_SIZE)
        System.arraycopy(raw, NONCE_SIZE + TAG_SIZE, ctWithTag, 0, ctLen)
        System.arraycopy(tag, 0, ctWithTag, ctLen, TAG_SIZE)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(pairKey32, "AES"), GCMParameterSpec(TAG_SIZE * 8, nonce))
        cipher.updateAAD(buildAad(normalizedId, role))
        return String(cipher.doFinal(ctWithTag), Charsets.UTF_8)
    }

    internal fun encodeSignalPostBody(role: String, blob: String): String {
        validateRole(role)
        return json.encodeToString(SignalBoxPostDto(role = role, blob = blob))
    }

    internal fun parseSignalBlobFromJson(jsonText: String): String? {
        val parsed = runCatching { json.decodeFromString<SignalBoxGetDto>(jsonText) }.getOrNull()
        return parsed?.blob?.takeIf { it.isNotBlank() }
    }

    internal fun buildAuthHeaders(
        method: String,
        path: String,
        body: ByteArray,
        bearerToken: String?,
        popSigner: ((method: String, path: String, body: ByteArray) -> EdgeDeviceRequestHeaders)?
    ): Map<String, String> {
        if (popSigner != null) {
            return popSigner(method, path, body).toHeaderMap()
        }
        val trimmed = bearerToken?.trim().orEmpty()
        return if (trimmed.isNotEmpty()) mapOf("Authorization" to "Bearer $trimmed") else emptyMap()
    }

    fun postSignal(
        baseUrl: String,
        rendezvousId: String,
        role: String,
        pairKey32: ByteArray,
        plaintextJson: String,
        bearerToken: String? = null,
        clientPfxFile: File? = null,
        popSigner: ((method: String, path: String, body: ByteArray) -> EdgeDeviceRequestHeaders)? = null
    ): Boolean {
        val normalizedId = validateRendezvousId(rendezvousId)
        validateRole(role)
        val normalized = EdgeDoorbellClient.requireHttpsBaseUrl(baseUrl)
        val blob = encryptSignalBlobB64(pairKey32, plaintextJson, normalizedId, role)
        val bodyBytes = encodeSignalPostBody(role, blob).toByteArray(Charsets.UTF_8)
        val url = URL("${normalized}v1/signal/$normalizedId")
        val conn = (url.openConnection() as HttpsURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 8_000
            readTimeout = 8_000
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            buildAuthHeaders("POST", url.path, bodyBytes, bearerToken, popSigner).forEach { (k, v) ->
                setRequestProperty(k, v)
            }
            applyOptionalClientCert(this, clientPfxFile)
        }
        return try {
            conn.outputStream.use { it.write(bodyBytes) }
            conn.responseCode in 200..299
        } finally {
            conn.disconnect()
        }
    }

    fun fetchSignal(
        baseUrl: String,
        rendezvousId: String,
        role: String,
        pairKey32: ByteArray,
        bearerToken: String? = null,
        clientPfxFile: File? = null,
        popSigner: ((method: String, path: String, body: ByteArray) -> EdgeDeviceRequestHeaders)? = null
    ): String? {
        val normalizedId = validateRendezvousId(rendezvousId)
        validateRole(role)
        val normalized = EdgeDoorbellClient.requireHttpsBaseUrl(baseUrl)
        val url = URL("${normalized}v1/signal/$normalizedId?role=$role")
        val conn = (url.openConnection() as HttpsURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 8_000
            readTimeout = 8_000
            buildAuthHeaders("GET", url.path, ByteArray(0), bearerToken, popSigner).forEach { (k, v) ->
                setRequestProperty(k, v)
            }
            applyOptionalClientCert(this, clientPfxFile)
        }
        return try {
            if (conn.responseCode !in 200..299) return null
            val text = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val blob = parseSignalBlobFromJson(text) ?: return null
            decryptSignalBlobB64(pairKey32, blob, normalizedId, role)
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Waits for an E2EE signal blob using WebSocket push first (GET /v1/signal/{id}?role=... with Upgrade: websocket)
     * and seamlessly falls back to HTTP GET fetch when WebSocket push is unavailable or interrupted.
     * Returns Pair(matchedRendezvousId, decryptedPlaintextJson) or null.
     */
    fun waitForSignal(
        baseUrl: String,
        rendezvousId: String,
        role: String,
        pairKey32: ByteArray,
        timeoutMs: Int = 6_000,
        bearerToken: String? = null,
        clientPfxFile: File? = null,
        popSigner: ((method: String, path: String, body: ByteArray) -> EdgeDeviceRequestHeaders)? = null,
        fallbackRendezvousId: String? = null,
        wsSubscriber: (
            baseUrl: String,
            rendezvousId: String,
            role: String,
            pairKey32: ByteArray,
            timeoutMs: Int,
            bearerToken: String?,
            clientPfxFile: File?,
            popSigner: ((method: String, path: String, body: ByteArray) -> EdgeDeviceRequestHeaders)?
        ) -> String? = EdgeSignalBoxWebSocketSubscriber::subscribeSignal,
        httpFetcher: (
            baseUrl: String,
            rendezvousId: String,
            role: String,
            pairKey32: ByteArray,
            bearerToken: String?,
            clientPfxFile: File?,
            popSigner: ((method: String, path: String, body: ByteArray) -> EdgeDeviceRequestHeaders)?
        ) -> String? = ::fetchSignal
    ): Pair<String, String>? {
        val normalizedId = validateRendezvousId(rendezvousId)
        validateRole(role)
        EdgeDoorbellClient.requireHttpsBaseUrl(baseUrl)
        val normalizedFallback = fallbackRendezvousId
            ?.takeIf { it.isNotBlank() }
            ?.let { validateRendezvousId(it) }

        if (normalizedFallback != null) {
            val boundary = runCatching {
                httpFetcher(baseUrl, normalizedFallback, role, pairKey32, bearerToken, clientPfxFile, popSigner)
            }.getOrNull()
            if (!boundary.isNullOrBlank()) {
                return normalizedFallback to boundary
            }
        }

        if (timeoutMs > 0) {
            val pushed = runCatching {
                wsSubscriber(baseUrl, normalizedId, role, pairKey32, timeoutMs, bearerToken, clientPfxFile, popSigner)
            }.getOrNull()
            if (!pushed.isNullOrBlank()) {
                return normalizedId to pushed
            }
        }

        val primaryHttp = runCatching {
            httpFetcher(baseUrl, normalizedId, role, pairKey32, bearerToken, clientPfxFile, popSigner)
        }.getOrNull()
        if (!primaryHttp.isNullOrBlank()) {
            return normalizedId to primaryHttp
        }

        if (normalizedFallback != null) {
            val fallbackHttp = runCatching {
                httpFetcher(baseUrl, normalizedFallback, role, pairKey32, bearerToken, clientPfxFile, popSigner)
            }.getOrNull()
            if (!fallbackHttp.isNullOrBlank()) {
                return normalizedFallback to fallbackHttp
            }
        }
        return null
    }

    private fun buildAad(normalizedRendezvousId: String, role: String): ByteArray =
        "coval-sig-v5|$normalizedRendezvousId|$role".toByteArray(Charsets.UTF_8)

    private fun validateRole(role: String) {
        require(role == "offer" || role == "answer") { "Role must be 'offer' or 'answer'." }
    }

    private fun applyOptionalClientCert(conn: HttpsURLConnection, pfxFile: File?) {
        if (pfxFile == null || !pfxFile.exists()) return
        val ks = EdgeDoorbellClient.loadClientKeyStore(pfxFile)
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, charArrayOf())
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(kmf.keyManagers, null, secureRandom)
        conn.sslSocketFactory = ctx.socketFactory
    }
}
