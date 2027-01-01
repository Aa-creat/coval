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
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

data class LiveTlsPeer(
    val remoteDeviceId: String,
    val remoteSpkiFingerprint: ByteArray,
    val protocol: String,
    val cipherSuite: String,
    val telemetrySnapshot: TlsHandshakeSnapshot = TlsHandshakeTelemetry.fromNegotiated(
        protocol = protocol,
        cipherSuite = cipherSuite,
        peerDeviceId = remoteDeviceId,
    ),
    val remoteSpkiDer: ByteArray = ByteArray(0),
) {
    fun negotiatedTlsSummary(): String = "$protocol/$cipherSuite"

    fun formatBlackBoxTlsLine(role: String): String =
        TlsHandshakeTelemetry.formatBlackBoxLine(telemetrySnapshot, role)
}

class LanTlsClient internal constructor(
    private val socket: SSLSocket,
    val peer: LiveTlsPeer,
    private val handshakeRole: String = ROLE_LAN_CLIENT,
) : Closeable {
    private val writeLock = Any()
    private val pushbackInput = PushbackInputStream(socket.inputStream, 4)

    val rawInputStream: InputStream get() = pushbackInput
    val rawOutputStream: OutputStream get() = socket.outputStream

    val remoteHostAddress: String
        get() = socket.inetAddress?.hostAddress ?: ""

    val negotiatedTlsSnapshot: TlsHandshakeSnapshot
        get() = peer.telemetrySnapshot

    val negotiatedBlackBoxLine: String
        get() = peer.formatBlackBoxTlsLine(handshakeRole)

    fun formatBlackBoxTlsLine(role: String): String =
        peer.formatBlackBoxTlsLine(role)

    companion object {
        const val ROLE_LAN_CLIENT = "lan-client"
        const val ROLE_LAN_SERVER = "lan-server"

        /** Optional platform hook to bind private LAN sockets directly to physical Wi-Fi (bypassing VPN). */
        @Volatile
        var lanSocketBinder: ((host: String, socket: java.net.Socket) -> Unit)? = null

        @Volatile
        var kernelKeepAliveConfigurator: ((socket: java.net.Socket, idleSec: Int, intervalSec: Int, count: Int) -> Boolean)? = null

        fun computeSpkiFingerprint(cert: X509Certificate): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)

        fun computeDeviceId(cert: X509Certificate): String =
            computeSpkiFingerprint(cert).toLowerHex()

        internal fun buildVerifiedPeer(
            remoteDeviceId: String,
            remoteSpkiFingerprint: ByteArray,
            session: SSLSession,
            remoteSpkiDer: ByteArray = ByteArray(0),
        ): LiveTlsPeer {
            val telemetrySnapshot = TlsHandshakeTelemetry.fromSslSession(
                session = session,
                peerDeviceId = remoteDeviceId,
            )
            TlsHandshakeTelemetry.requireTls13(telemetrySnapshot)
            return LiveTlsPeer(
                remoteDeviceId = remoteDeviceId,
                remoteSpkiFingerprint = remoteSpkiFingerprint,
                protocol = telemetrySnapshot.protocol,
                cipherSuite = telemetrySnapshot.cipherSuite,
                telemetrySnapshot = telemetrySnapshot,
                remoteSpkiDer = remoteSpkiDer,
            )
        }

        fun connect(
            host: String,
            port: Int,
            keyManagers: Array<KeyManager>,
            isRevoked: (String) -> Boolean = { false },
            expectedRemoteDeviceId: String? = null,
            timeoutMs: Int = 8_000
        ): LanTlsClient {
            var capturedFp: ByteArray? = null
            var capturedSpkiDer: ByteArray? = null

            val trustManager = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    val leaf = chain?.firstOrNull()
                        ?: throw SecurityException("Remote peer presented no certificate.")
                    val spkiDer = leaf.publicKey.encoded
                    val fp = MessageDigest.getInstance("SHA-256").digest(spkiDer)
                    val id = fp.toLowerHex()
                    if (isRevoked(id)) {
                        throw SecurityException("Remote peer $id is revoked.")
                    }
                    if (expectedRemoteDeviceId != null && expectedRemoteDeviceId != id) {
                        throw SecurityException("Remote peer fingerprint mismatch.")
                    }
                    capturedFp = fp
                    capturedSpkiDer = spkiDer.copyOf()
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
                if (!supported.contains("TLSv1.3")) {
                    throw SecurityException("TLSv1.3 is required by Coval spec.")
                }
                socket.enabledProtocols = arrayOf("TLSv1.3")
                runCatching { lanSocketBinder?.invoke(host, socket) }
                socket.connect(InetSocketAddress(host, port), timeoutMs)
                socket.startHandshake()

                val fp = capturedFp
                    ?: throw SecurityException("mTLS handshake completed without server SPKI fingerprint.")
                val spkiDer = capturedSpkiDer
                    ?: throw SecurityException("mTLS handshake completed without server SPKI.")
                val peer = buildVerifiedPeer(
                    remoteDeviceId = fp.toLowerHex(),
                    remoteSpkiFingerprint = fp,
                    session = socket.session,
                    remoteSpkiDer = spkiDer,
                )
                return LanTlsClient(socket, peer, ROLE_LAN_CLIENT)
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
            kernelKeepAliveConfigurator?.invoke(socket, idleSec, intervalSec, count) ?: false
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
