package dev.coval.core.transport

import java.io.File
import java.io.FileInputStream
import java.net.URL
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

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

    fun computeTimeBucket(unixTimeSeconds: Long): Long = unixTimeSeconds / BUCKET_WINDOW_SECONDS

    fun deriveRendezvousId(pairKey32: ByteArray, timeBucket: Long): String {
        require(pairKey32.size == 32) { "pairKey must be 32 bytes." }
        val md = MessageDigest.getInstance("SHA-256")
        md.update("coval-rv-v5".toByteArray(Charsets.US_ASCII))
        md.update(pairKey32)
        md.update(timeBucket.toString().toByteArray(Charsets.US_ASCII))
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    fun encryptSignalBlobB64(
        pairKey32: ByteArray,
        plaintextJson: String,
        rendezvousId: String,
        role: String
    ): String {
        validateRole(role)
        require(pairKey32.size == 32) { "pairKey must be 32 bytes." }
        val nonce = ByteArray(NONCE_SIZE).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(pairKey32, "AES"), GCMParameterSpec(TAG_SIZE * 8, nonce))
        cipher.updateAAD(buildAad(rendezvousId, role))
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
        cipher.updateAAD(buildAad(rendezvousId, role))
        return String(cipher.doFinal(ctWithTag), Charsets.UTF_8)
    }

    fun postSignal(
        baseUrl: String,
        rendezvousId: String,
        role: String,
        pairKey32: ByteArray,
        plaintextJson: String,
        bearerToken: String? = null,
        clientPfxFile: File? = null
    ): Boolean {
        validateRole(role)
        val normalized = EdgeDoorbellClient.requireHttpsBaseUrl(baseUrl)
        val blob = encryptSignalBlobB64(pairKey32, plaintextJson, rendezvousId, role)
        val body = "{\"role\":\"$role\",\"blob\":\"$blob\"}"
        val conn = (URL("${normalized}v1/signal/${rendezvousId.lowercase()}").openConnection() as HttpsURLConnection).apply {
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
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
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
        clientPfxFile: File? = null
    ): String? {
        validateRole(role)
        val normalized = EdgeDoorbellClient.requireHttpsBaseUrl(baseUrl)
        val conn = (URL("${normalized}v1/signal/${rendezvousId.lowercase()}?role=$role").openConnection() as HttpsURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 8_000
            readTimeout = 8_000
            if (!bearerToken.isNullOrBlank()) {
                setRequestProperty("Authorization", "Bearer ${bearerToken.trim()}")
            }
            applyOptionalClientCert(this, clientPfxFile)
        }
        return try {
            if (conn.responseCode !in 200..299) return null
            val text = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val match = Regex("\"blob\"\\s*:\\s*\"([^\"]+)\"").find(text) ?: return null
            decryptSignalBlobB64(pairKey32, match.groupValues[1], rendezvousId, role)
        } finally {
            conn.disconnect()
        }
    }

    private fun buildAad(rendezvousId: String, role: String): ByteArray =
        "coval-sig-v5|${rendezvousId.lowercase()}|$role".toByteArray(Charsets.UTF_8)

    private fun validateRole(role: String) {
        require(role == "offer" || role == "answer") { "Role must be 'offer' or 'answer'." }
    }

    private fun applyOptionalClientCert(conn: HttpsURLConnection, pfxFile: File?) {
        if (pfxFile == null || !pfxFile.exists()) return
        val ks = KeyStore.getInstance("PKCS12")
        FileInputStream(pfxFile).use { ks.load(it, charArrayOf()) }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, charArrayOf())
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(kmf.keyManagers, null, secureRandom)
        conn.sslSocketFactory = ctx.socketFactory
    }
}
