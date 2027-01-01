package dev.coval.core.transport

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Zero-dependency RFC 6455 WSS push subscriber for Cloudflare SignalBoxDO
 * (`GET /v1/signal/{rendezvousId}?role=offer|answer` with `Upgrade: websocket`, #126).
 * Symmetric with Windows `EdgeSignalBoxWebSocketSubscriber.cs`.
 */
object EdgeSignalBoxWebSocketSubscriber {
    const val MAX_SIGNAL_FRAME_BYTES = EdgeSignalBoxClient.MAX_SIGNAL_BLOB_BYTES + 2048
    private const val WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    private val secureRandom = SecureRandom()

    fun buildSignalWebSocketUri(baseUrl: String, rendezvousId: String, role: String): URI {
        val normalizedBase = EdgeDoorbellClient.requireHttpsBaseUrl(baseUrl)
        val normalizedId = EdgeSignalBoxClient.validateRendezvousId(rendezvousId)
        require(role == "offer" || role == "answer") { "Role must be 'offer' or 'answer'." }
        val httpsUri = URI("${normalizedBase}v1/signal/$normalizedId?role=$role")
        val portPart = if (httpsUri.port != -1 && httpsUri.port != 443) ":${httpsUri.port}" else ""
        return URI("wss://${httpsUri.host}$portPart${httpsUri.rawPath}?${httpsUri.rawQuery}")
    }

    internal fun computeAcceptKey(secKey: String): String {
        val digest = MessageDigest.getInstance("SHA-1")
            .digest((secKey + WS_MAGIC_GUID).toByteArray(Charsets.US_ASCII))
        return Base64.getEncoder().encodeToString(digest)
    }

    internal fun buildUpgradeRequest(
        wsUri: URI,
        secKey: String,
        bearerToken: String?,
        popSigner: ((method: String, path: String, body: ByteArray) -> EdgeDeviceRequestHeaders)?,
    ): String {
        val host = wsUri.host
        val port = if (wsUri.port == -1) 443 else wsUri.port
        val requestTarget = if (wsUri.rawQuery.isNullOrEmpty()) wsUri.rawPath else "${wsUri.rawPath}?${wsUri.rawQuery}"
        val authHeaders = EdgeSignalBoxClient.buildAuthHeaders(
            method = "GET",
            path = wsUri.rawPath,
            body = ByteArray(0),
            bearerToken = EdgeRelayWebSocketClient.sanitizeBearerHeader(bearerToken),
            popSigner = popSigner,
        )
        return buildString {
            append("GET $requestTarget HTTP/1.1\r\n")
            append("Host: $host${if (port != 443) ":$port" else ""}\r\n")
            append("Upgrade: websocket\r\n")
            append("Connection: Upgrade\r\n")
            append("Sec-WebSocket-Key: $secKey\r\n")
            append("Sec-WebSocket-Version: 13\r\n")
            authHeaders.forEach { (k, v) ->
                append("${EdgeRelayWebSocketClient.sanitizeHeaderName(k)}: ${EdgeRelayWebSocketClient.sanitizeHeaderValue(v)}\r\n")
            }
            append("\r\n")
        }
    }

    internal fun readSingleTextFrame(input: InputStream, pongSink: OutputStream? = null): String? {
        val dis = DataInputStream(input)
        val assembled = ByteArrayOutputStream()
        var startedText = false

        while (true) {
            val b0 = dis.read()
            if (b0 == -1) return null
            val b1 = dis.read()
            if (b1 == -1) return null

            val fin = (b0 and 0x80) != 0
            val opcode = b0 and 0x0F
            val masked = (b1 and 0x80) != 0
            var len = (b1 and 0x7F).toLong()
            if (len == 126L) {
                len = dis.readUnsignedShort().toLong()
            } else if (len == 127L) {
                len = dis.readLong()
            }

            if (len < 0 || len > MAX_SIGNAL_FRAME_BYTES) return null
            if ((opcode and 0x08) != 0 && (!fin || len > 125L)) return null

            val maskKey = if (masked) ByteArray(4).also { dis.readFully(it) } else null
            val payload = ByteArray(len.toInt())
            if (payload.isNotEmpty()) {
                dis.readFully(payload)
                if (maskKey != null) {
                    for (i in payload.indices) {
                        payload[i] = (payload[i].toInt() xor maskKey[i % 4].toInt()).toByte()
                    }
                }
            }

            when (opcode) {
                0x8 -> return null // Close
                0x9 -> { // Ping -> Pong
                    if (pongSink != null) {
                        writeMaskedControlFrame(pongSink, 0xA, payload)
                    }
                }
                0xA -> { /* Pong */ }
                0x1 -> { // Text
                    if (startedText) return null
                    if (assembled.size() + payload.size > MAX_SIGNAL_FRAME_BYTES) return null
                    assembled.write(payload)
                    startedText = true
                    if (fin) return assembled.toString(Charsets.UTF_8.name())
                }
                0x0 -> { // Continuation
                    if (!startedText) return null
                    if (assembled.size() + payload.size > MAX_SIGNAL_FRAME_BYTES) return null
                    assembled.write(payload)
                    if (fin) return assembled.toString(Charsets.UTF_8.name())
                }
                else -> return null
            }
        }
    }

    fun subscribeSignal(
        baseUrl: String,
        rendezvousId: String,
        role: String,
        pairKey32: ByteArray,
        timeoutMs: Int = 6_000,
        bearerToken: String? = null,
        clientPfxFile: File? = null,
        popSigner: ((method: String, path: String, body: ByteArray) -> EdgeDeviceRequestHeaders)? = null,
    ): String? {
        val normalizedId = EdgeSignalBoxClient.validateRendezvousId(rendezvousId)
        val wsUri = buildSignalWebSocketUri(baseUrl, normalizedId, role)
        val host = wsUri.host
        val port = if (wsUri.port == -1) 443 else wsUri.port

        val keyBytes = ByteArray(16).also { secureRandom.nextBytes(it) }
        val secKey = Base64.getEncoder().encodeToString(keyBytes)
        val expectedAccept = computeAcceptKey(secKey)

        val socket = createTlsSocket(host, port, timeoutMs, clientPfxFile)
        return try {
            val out = socket.outputStream
            val req = buildUpgradeRequest(wsUri, secKey, bearerToken, popSigner)
            out.write(req.toByteArray(Charsets.US_ASCII))
            out.flush()

            val bis = BufferedInputStream(socket.inputStream, 8192)
            if (!verifyUpgradeResponse(bis, expectedAccept)) {
                return null
            }

            val text = readSingleTextFrame(bis, out) ?: return null
            val blob = EdgeSignalBoxClient.parseSignalBlobFromJson(text) ?: return null
            EdgeSignalBoxClient.decryptSignalBlobB64(pairKey32, blob, normalizedId, role)
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun createTlsSocket(host: String, port: Int, timeoutMs: Int, pfxFile: File?): SSLSocket {
        val factory: SSLSocketFactory = if (pfxFile != null && pfxFile.exists()) {
            val ks = EdgeDoorbellClient.loadClientKeyStore(pfxFile)
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            kmf.init(ks, charArrayOf())
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(kmf.keyManagers, null, secureRandom)
            ctx.socketFactory
        } else {
            SSLSocketFactory.getDefault() as SSLSocketFactory
        }

        val ssl = factory.createSocket() as SSLSocket
        val params = ssl.sslParameters
        params.endpointIdentificationAlgorithm = "HTTPS"
        params.serverNames = listOf(SNIHostName(host))
        ssl.sslParameters = params
        ssl.connect(InetSocketAddress(host, port), timeoutMs.coerceIn(1_000, 15_000))
        ssl.soTimeout = timeoutMs.coerceIn(1_000, 30_000)
        ssl.startHandshake()
        return ssl
    }

    internal fun verifyUpgradeResponse(input: BufferedInputStream, expectedAccept: String): Boolean {
        val headerBuf = ByteArrayOutputStream()
        var matched = 0
        while (headerBuf.size() < 8192) {
            val b = input.read()
            if (b == -1) return false
            headerBuf.write(b)
            matched = when {
                (matched == 0 || matched == 2) && b == '\r'.code -> matched + 1
                (matched == 1 || matched == 3) && b == '\n'.code -> matched + 1
                b == '\r'.code -> 1
                else -> 0
            }
            if (matched == 4) break
        }
        if (matched != 4) return false
        val lines = headerBuf.toString(Charsets.US_ASCII.name()).split("\r\n")
        if (lines.isEmpty() || !lines[0].contains(" 101")) return false
        var acceptOk = false
        for (i in 1 until lines.size) {
            val idx = lines[i].indexOf(':')
            if (idx > 0) {
                val name = lines[i].substring(0, idx).trim()
                val value = lines[i].substring(idx + 1).trim()
                if (name.equals("Sec-WebSocket-Accept", ignoreCase = true) && value == expectedAccept) {
                    acceptOk = true
                }
            }
        }
        return acceptOk
    }

    private fun writeMaskedControlFrame(out: OutputStream, opcode: Int, payload: ByteArray) {
        if (payload.size > 125) return
        val mask = ByteArray(4).also { secureRandom.nextBytes(it) }
        val frame = ByteArray(2 + 4 + payload.size)
        frame[0] = (0x80 or (opcode and 0x0F)).toByte()
        frame[1] = (0x80 or payload.size).toByte()
        System.arraycopy(mask, 0, frame, 2, 4)
        for (i in payload.indices) {
            frame[6 + i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
        }
        out.write(frame)
        out.flush()
    }
}
