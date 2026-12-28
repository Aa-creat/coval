package dev.coval.core.transport

import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.io.PushbackInputStream
import java.net.InetSocketAddress
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

data class LiveTlsPeer(
    val remoteDeviceId: String,
    val remoteSpkiFingerprint: ByteArray,
    val protocol: String,
    val cipherSuite: String
)

class LanTlsClient internal constructor(
    private val socket: SSLSocket,
    val peer: LiveTlsPeer
) : Closeable {
    private val writeLock = Any()
    private val pushbackInput = PushbackInputStream(socket.inputStream, 4)

    val rawInputStream: InputStream get() = pushbackInput
    val rawOutputStream: OutputStream get() = socket.outputStream

    val remoteHostAddress: String
        get() = socket.inetAddress?.hostAddress ?: ""

    companion object {
        /** Optional platform hook to bind private LAN sockets directly to physical Wi-Fi (bypassing VPN). */
        @Volatile
        var lanSocketBinder: ((host: String, socket: java.net.Socket) -> Unit)? = null

        fun computeSpkiFingerprint(cert: X509Certificate): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)

        fun computeDeviceId(cert: X509Certificate): String =
            computeSpkiFingerprint(cert).toLowerHex()

        fun connect(
            host: String,
            port: Int,
            keyManagers: Array<KeyManager>,
            isRevoked: (String) -> Boolean = { false },
            expectedRemoteDeviceId: String? = null,
            timeoutMs: Int = 8_000
        ): LanTlsClient {
            var capturedFp: ByteArray? = null

            val trustManager = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    val leaf = chain?.firstOrNull()
                        ?: throw SecurityException("Remote peer presented no certificate.")
                    val fp = computeSpkiFingerprint(leaf)
                    val id = fp.toLowerHex()
                    if (isRevoked(id)) {
                        throw SecurityException("Remote peer $id is revoked.")
                    }
                    if (expectedRemoteDeviceId != null && expectedRemoteDeviceId != id) {
                        throw SecurityException("Remote peer fingerprint mismatch.")
                    }
                    capturedFp = fp
                }

                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }

            val sslContext = SSLContext.getInstance("TLS")
            sslContext.init(keyManagers, arrayOf(trustManager), SecureRandom())

            val socket = sslContext.socketFactory.createSocket() as SSLSocket
            try {
                socket.tcpNoDelay = true
                runCatching { socket.sendBufferSize = 1024 * 1024; socket.receiveBufferSize = 1024 * 1024 }
                socket.keepAlive = true
                socket.soTimeout = timeoutMs
                val supported = socket.supportedProtocols.toSet()
                val preferred = listOf("TLSv1.3", "TLSv1.2").filter { supported.contains(it) }
                if (preferred.isNotEmpty()) {
                    socket.enabledProtocols = preferred.toTypedArray()
                }
                runCatching { lanSocketBinder?.invoke(host, socket) }
                socket.connect(InetSocketAddress(host, port), timeoutMs)
                socket.startHandshake()

                val fp = capturedFp
                    ?: throw SecurityException("mTLS handshake completed without server SPKI fingerprint.")
                val session = socket.session
                val peer = LiveTlsPeer(
                    remoteDeviceId = fp.toLowerHex(),
                    remoteSpkiFingerprint = fp,
                    protocol = session.protocol,
                    cipherSuite = session.cipherSuite
                )
                return LanTlsClient(socket, peer)
            } catch (t: Throwable) {
                runCatching { socket.close() }
                throw t
            }
        }
    }

    fun setReadTimeout(timeoutMs: Int) {
        socket.soTimeout = timeoutMs
    }

    /**
     * Offloads idle TCP keep-alive to the Linux kernel (standard low-power mobile profile:
     * 285s idle / 20s interval / 3 probes) via Android Os.setsockoptInt when available.
     */
    fun applyKernelTcpKeepAlive(idleSec: Int = 285, intervalSec: Int = 20, count: Int = 3): Boolean =
        runCatching {
            socket.keepAlive = true
            val pfdClass = Class.forName("android.os.ParcelFileDescriptor")
            val fromSocket = pfdClass.getMethod("fromSocket", java.net.Socket::class.java)
            val pfd = fromSocket.invoke(null, socket) ?: return@runCatching false
            val fd = pfdClass.getMethod("getFileDescriptor").invoke(pfd) as java.io.FileDescriptor
            val osClass = Class.forName("android.system.Os")
            val setOpt = osClass.getMethod(
                "setsockoptInt",
                java.io.FileDescriptor::class.java,
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType
            )
            // IPPROTO_TCP = 6, TCP_KEEPIDLE = 4, TCP_KEEPINTVL = 5, TCP_KEEPCNT = 6
            setOpt.invoke(null, fd, 6, 4, idleSec)
            setOpt.invoke(null, fd, 6, 5, intervalSec)
            setOpt.invoke(null, fd, 6, 6, count)
            true
        }.getOrDefault(false)

    fun peekStreamKind(): String {
        val first4 = ByteArray(4)
        if (!CvdtProtocol.readExact(pushbackInput, first4)) return "EOF"
        if (CvdtProtocol.isCvdtMagic(first4)) return "CVDT"
        if (first4[0] == 'C'.code.toByte() && first4[1] == 'V'.code.toByte() && first4[2] == 'M'.code.toByte() && first4[3] == 'D'.code.toByte()) {
            return "CVMD"
        }
        pushbackInput.unread(first4)
        return "CTRL"
    }

    fun peekIsCvdtDataStream(): Boolean = peekStreamKind() == "CVDT"

    fun sendControlJson(json: String) {
        synchronized(writeLock) {
            ControlFrameCodec.writeFrame(socket.outputStream, json)
        }
    }

    fun receiveControlJsonOrNull(): String? =
        ControlFrameCodec.readFrameOrNull(pushbackInput)

    override fun close() {
        runCatching { socket.close() }
    }
}
