package dev.coval.core.transport

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Zero-dependency RFC 6455 WSS (TLS 443) E2EE relay client with optional PKCS12 mTLS client cert.
 * Wire-compatible with Windows WanAutoDialCoordinator (AES-256-GCM: nonce[12] || tag[16] || ciphertext).
 */
class EdgeRelayWebSocketClient(
    private val baseUrl: String,
    roomId: String,
    private val pairKey32: ByteArray,
    private val bearerToken: String?,
    private val clientPfxFile: File?,
    private val onPlaintextMessage: (String) -> Unit,
    private val onClosed: () -> Unit,
    private val onError: (String) -> Unit = {},
    private val popSigner: ((method: String, path: String, body: ByteArray) -> EdgeDeviceRequestHeaders)? = null
) {
    companion object {
        const val MAX_FRAME_BYTES = 4 * 1024 * 1024
        const val MAX_CONTROL_FRAME_BYTES = 125
        private val secureRandom = SecureRandom()

        fun deriveRoomId(pairKey32: ByteArray): String {
            require(pairKey32.size == 32) { "pairKey must be 32 bytes." }
            val md = MessageDigest.getInstance("SHA-256")
            md.update("coval-relay-v5".toByteArray(Charsets.US_ASCII))
            md.update(pairKey32)
            return md.digest().joinToString("") { "%02x".format(it) }
        }

        fun validateRoomId(roomId: String): String {
            val normalized = roomId.lowercase()
            require(normalized.length == 64 && normalized.all { (it in '0'..'9') || (it in 'a'..'f') }) {
                "roomId must be 64 hex characters."
            }
            return normalized
        }

        internal fun sanitizeBearerHeader(token: String?): String? {
            if (token == null) return null
            require(token.none { it.code < 0x20 || it.code == 0x7f }) {
                "Bearer token cannot contain ASCII control characters."
            }
            val trimmed = token.trim(' ')
            return trimmed.ifEmpty { null }
        }

        internal fun sanitizeHeaderName(name: String): String {
            require(name.isNotEmpty() && name.all { isRfc9110TokenChar(it) }) {
                "Header name must be a non-empty RFC 9110 token."
            }
            return name
        }

        private fun isRfc9110TokenChar(c: Char): Boolean {
            return (c in '0'..'9') ||
                (c in 'A'..'Z') ||
                (c in 'a'..'z') ||
                c in "!#$%&'*+-.^_`|~"
        }

        internal fun sanitizeHeaderValue(value: String): String {
            require(value.none { it.code < 0x20 || it.code >= 0x7f }) {
                "Header value must contain only printable ASCII characters."
            }
            return value
        }

        internal fun isValidIncomingFrameHeader(opcode: Int, fin: Boolean, len: Long): Boolean {
            if (len < 0 || len > MAX_FRAME_BYTES) return false
            if ((opcode and 0x08) != 0 && (!fin || len > MAX_CONTROL_FRAME_BYTES)) return false
            return true
        }

        internal fun validateOutboundPlaintextSize(plainSizeBytes: Int) {
            require(plainSizeBytes in 0..(MAX_FRAME_BYTES - 28)) { "Relay frame exceeds 4 MiB limit." }
        }

        internal fun validateOutboundFrame(opcode: Int, payloadSize: Int) {
            require(payloadSize in 0..MAX_FRAME_BYTES) { "WS frame exceeds 4 MiB limit." }
            if ((opcode and 0x08) != 0) {
                require(payloadSize <= MAX_CONTROL_FRAME_BYTES) { "WS control frame exceeds 125 bytes." }
            }
        }
    }

    private val normalizedRoomId: String = validateRoomId(roomId)
    private val sanitizedBearer: String? = sanitizeBearerHeader(bearerToken)

    init {
        require(pairKey32.size == 32) { "pairKey must be 32 bytes." }
    }

    private val closed = AtomicBoolean(false)
    private val sendLock = Any()
    @Volatile private var socket: SSLSocket? = null
    @Volatile private var outStream: OutputStream? = null

    val isOpen: Boolean get() = !closed.get() && socket?.isClosed == false

    internal fun buildUpgradeRequest(host: String, port: Int, path: String, secKey: String): String = buildString {
        append("GET $path HTTP/1.1\r\n")
        append("Host: $host${if (port != 443) ":$port" else ""}\r\n")
        append("Upgrade: websocket\r\n")
        append("Connection: Upgrade\r\n")
        append("Sec-WebSocket-Key: $secKey\r\n")
        append("Sec-WebSocket-Version: 13\r\n")
        if (popSigner != null) {
            popSigner.invoke("GET", path, ByteArray(0)).toHeaderMap().forEach { (k, v) ->
                append("${sanitizeHeaderName(k)}: ${sanitizeHeaderValue(v)}\r\n")
            }
        } else if (sanitizedBearer != null) {
            append("Authorization: Bearer $sanitizedBearer\r\n")
        }
        append("\r\n")
    }

    fun connectAndRunBlocking() {
        try {
            val normalized = EdgeDoorbellClient.requireHttpsBaseUrl(baseUrl)
            val uri = URI(normalized)
            val host = uri.host ?: error("Missing host")
            val port = if (uri.port > 0) uri.port else 443
            val path = "/v1/relay/$normalizedRoomId"

            val factory = buildSslSocketFactory(clientPfxFile)
            val sock = (factory.createSocket() as SSLSocket).apply {
                soTimeout = 45_000
                val params = sslParameters
                params.serverNames = listOf(SNIHostName(host))
                params.endpointIdentificationAlgorithm = "HTTPS"
                sslParameters = params
                connect(InetSocketAddress(host, port), 10_000)
                startHandshake()
                if (!javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier().verify(host, session)) {
                    close()
                    throw javax.net.ssl.SSLPeerUnverifiedException("TLS hostname verification failed for $host")
                }
            }
            socket = sock
            val out = sock.outputStream
            outStream = out
            val input = DataInputStream(BufferedInputStream(sock.inputStream, 16_384))

            val keyBytes = ByteArray(16).also { secureRandom.nextBytes(it) }
            val secKey = Base64.getEncoder().encodeToString(keyBytes)
            val req = buildUpgradeRequest(host, port, path, secKey)
            out.write(req.toByteArray(Charsets.US_ASCII))
            out.flush()

            val statusLine = readAsciiLine(input) ?: error("EOF during WS upgrade")
            if (!statusLine.contains(" 101 ")) error("WS upgrade failed: $statusLine")
            val expectedAccept = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-1").digest("${secKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11".toByteArray(Charsets.US_ASCII))
            )
            var acceptMatched = false
            var headerCount = 0
            while (true) {
                val hdr = readAsciiLine(input) ?: error("EOF in WS headers")
                if (hdr.isEmpty()) break
                if (++headerCount > 64) error("Too many WS upgrade headers")
                val colon = hdr.indexOf(':')
                if (colon > 0 && hdr.substring(0, colon).trim().equals("Sec-WebSocket-Accept", ignoreCase = true)) {
                    acceptMatched = hdr.substring(colon + 1).trim() == expectedAccept
                }
            }
            if (!acceptMatched) error("Invalid Sec-WebSocket-Accept header")

            // Bound read timeout so half-open sockets after Wi-Fi/5G switches break cleanly
            // instead of wedging forever; WS Ping/Pong keeps idle single-peer rooms alive.
            sock.soTimeout = 60_000
            var fragBuf: ByteArrayOutputStream? = null
            while (!closed.get()) {
                val b0 = input.read()
                if (b0 < 0) break
                val b1 = input.read()
                if (b1 < 0) break
                val fin = (b0 and 0x80) != 0
                val opcode = b0 and 0x0F
                val masked = (b1 and 0x80) != 0
                var len = (b1 and 0x7F).toLong()
                if (len == 126L) {
                    len = input.readUnsignedShort().toLong()
                } else if (len == 127L) {
                    len = input.readLong()
                }
                if (!isValidIncomingFrameHeader(opcode, fin, len)) break
                val maskKey = if (masked) ByteArray(4).also { input.readFully(it) } else null
                val payload = ByteArray(len.toInt())
                input.readFully(payload)
                if (maskKey != null) {
                    for (i in payload.indices) payload[i] = (payload[i].toInt() xor maskKey[i and 3].toInt()).toByte()
                }
                when (opcode) {
                    0x02 -> { // Binary E2EE frame (may be fragmented)
                        if (fin) {
                            fragBuf = null
                            val plain = runCatching { decryptFrame(payload) }.getOrNull()
                            if (plain != null) onPlaintextMessage(plain)
                        } else {
                            fragBuf = if (payload.size <= MAX_FRAME_BYTES) {
                                ByteArrayOutputStream(payload.size).apply { write(payload) }
                            } else {
                                null
                            }
                        }
                    }
                    0x00 -> { // Continuation frame
                        val acc = fragBuf
                        if (acc != null && payload.size <= MAX_FRAME_BYTES - acc.size()) {
                            acc.write(payload)
                            if (fin) {
                                fragBuf = null
                                val plain = runCatching { decryptFrame(acc.toByteArray()) }.getOrNull()
                                if (plain != null) onPlaintextMessage(plain)
                            }
                        } else {
                            fragBuf = null
                        }
                    }
                    0x08 -> break // Close
                    0x09 -> sendRawFrame(0x0A, payload) // Pong
                    0x0A -> {} // WS Pong keeps socket alive
                }
            }
        } catch (t: Throwable) {
            if (!closed.get()) runCatching { onError("${t.javaClass.simpleName}: ${t.message}") }
        } finally {
            close()
        }
    }

    fun sendPlaintext(plaintextJson: String): Boolean {
        if (closed.get()) return false
        return runCatching {
            val plainBytes = plaintextJson.toByteArray(Charsets.UTF_8)
            validateOutboundPlaintextSize(plainBytes.size)
            val cipher = encryptFrame(plainBytes)
            sendRawFrame(0x02, cipher)
            true
        }.getOrDefault(false)
    }

    fun sendWsPing(): Boolean {
        if (closed.get()) return false
        return runCatching { sendRawFrame(0x09, ByteArray(0)); true }.getOrDefault(false)
    }

    fun close() {
        if (!closed.compareAndSet(false, true)) return
        runCatching { socket?.close() }
        socket = null
        outStream = null
        runCatching { onClosed() }
    }

    private fun sendRawFrame(opcode: Int, payload: ByteArray) {
        validateOutboundFrame(opcode, payload.size)
        val out = outStream ?: error("Not connected")
        val mask = ByteArray(4).also { secureRandom.nextBytes(it) }
        val header = ByteArrayOutputStream(14)
        header.write(0x80 or (opcode and 0x0F))
        val len = payload.size
        when {
            len < 126 -> header.write(0x80 or len)
            len <= 0xFFFF -> {
                header.write(0x80 or 126)
                header.write((len ushr 8) and 0xFF)
                header.write(len and 0xFF)
            }
            else -> {
                header.write(0x80 or 127)
                for (shift in 56 downTo 0 step 8) header.write(((len.toLong() ushr shift) and 0xFF).toInt())
            }
        }
        header.write(mask)
        val masked = ByteArray(len) { i -> (payload[i].toInt() xor mask[i and 3].toInt()).toByte() }
        synchronized(sendLock) {
            out.write(header.toByteArray())
            out.write(masked)
            out.flush()
        }
    }

    internal fun encryptFrame(plain: ByteArray): ByteArray {
        val nonce = ByteArray(12).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(pairKey32, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD("coval-relay-v5|$normalizedRoomId".toByteArray(Charsets.UTF_8))
        val ctWithTag = cipher.doFinal(plain)
        val ctLen = ctWithTag.size - 16
        val out = ByteArray(12 + 16 + ctLen)
        System.arraycopy(nonce, 0, out, 0, 12)
        System.arraycopy(ctWithTag, ctLen, out, 12, 16)
        System.arraycopy(ctWithTag, 0, out, 28, ctLen)
        return out
    }

    internal fun decryptFrame(raw: ByteArray): String {
        require(raw.size >= 28)
        val nonce = raw.copyOfRange(0, 12)
        val tag = raw.copyOfRange(12, 28)
        val ctLen = raw.size - 28
        val ctWithTag = ByteArray(ctLen + 16)
        System.arraycopy(raw, 28, ctWithTag, 0, ctLen)
        System.arraycopy(tag, 0, ctWithTag, ctLen, 16)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(pairKey32, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD("coval-relay-v5|$normalizedRoomId".toByteArray(Charsets.UTF_8))
        return String(cipher.doFinal(ctWithTag), Charsets.UTF_8)
    }

    private fun buildSslSocketFactory(pfxFile: File?): SSLSocketFactory {
        if (pfxFile == null || !pfxFile.exists()) return SSLSocketFactory.getDefault() as SSLSocketFactory
        val ks = EdgeDoorbellClient.loadClientKeyStore(pfxFile)
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, charArrayOf())
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(kmf.keyManagers, null, secureRandom)
        return ctx.socketFactory
    }

    private fun readAsciiLine(input: DataInputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val ch = input.read()
            if (ch < 0) return if (sb.isEmpty()) null else sb.toString()
            if (ch == '\n'.code) {
                if (sb.isNotEmpty() && sb[sb.length - 1] == '\r') sb.setLength(sb.length - 1)
                return sb.toString()
            }
            if (sb.length >= 8192) error("WS header line exceeds 8192 bytes")
            sb.append(ch.toChar())
        }
    }
}
