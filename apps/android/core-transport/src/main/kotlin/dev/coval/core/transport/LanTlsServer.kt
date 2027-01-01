package dev.coval.core.transport

import java.io.Closeable
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * TLS 1.3 mTLS listener for Android so any peer (Windows PC or another Android device)
 * can initiate pairing or reconnect directly to this Android device (N-to-N topology).
 */
class LanTlsServer private constructor(
    private val serverSocket: SSLServerSocket,
    private val isRevoked: (String) -> Boolean
) : Closeable {
    val boundPort: Int
        get() = serverSocket.localPort

    companion object {
        const val DEFAULT_PORT = 47820

        fun bind(
            port: Int = DEFAULT_PORT,
            keyManagers: Array<KeyManager>,
            isRevoked: (String) -> Boolean = { false }
        ): LanTlsServer {
            val trustManager = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    val leaf = chain?.firstOrNull()
                        ?: throw SecurityException("Remote peer presented no certificate.")
                    val id = LanTlsClient.computeDeviceId(leaf)
                    if (isRevoked(id)) {
                        throw SecurityException("Remote peer $id is revoked.")
                    }
                }

                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }

            val sslContext = SSLContext.getInstance("TLS")
            sslContext.init(keyManagers, arrayOf(trustManager), SecureRandom())
            val srv = sslContext.serverSocketFactory.createServerSocket() as SSLServerSocket
            srv.reuseAddress = true
            srv.needClientAuth = true
            val supported = srv.supportedProtocols.toSet()
            if (!supported.contains("TLSv1.3")) {
                throw SecurityException("TLSv1.3 is required by Coval spec.")
            }
            srv.enabledProtocols = arrayOf("TLSv1.3")
            runCatching { srv.receiveBufferSize = 1024 * 1024 }
            srv.bind(InetSocketAddress(port))
            return LanTlsServer(srv, isRevoked)
        }
    }

    fun acceptClient(handshakeTimeoutMs: Int = 10_000): LanTlsClient {
        val sock = serverSocket.accept() as SSLSocket
        try {
            sock.tcpNoDelay = true
            runCatching { sock.sendBufferSize = 1024 * 1024; sock.receiveBufferSize = 1024 * 1024 }
            sock.keepAlive = true
            sock.soTimeout = handshakeTimeoutMs
            sock.startHandshake()
            val peerCert = sock.session.peerCertificates.firstOrNull() as? X509Certificate
                ?: throw SecurityException("Accepted mTLS peer presented no X.509 certificate.")
            val spkiDer = peerCert.publicKey.encoded.copyOf()
            val fp = LanTlsClient.computeSpkiFingerprint(peerCert)
            val id = fp.toLowerHex()
            if (isRevoked(id)) {
                throw SecurityException("Remote peer $id is revoked.")
            }
            val peer = LanTlsClient.buildVerifiedPeer(
                remoteDeviceId = id,
                remoteSpkiFingerprint = fp,
                session = sock.session,
                remoteSpkiDer = spkiDer,
            )
            return LanTlsClient(sock, peer, LanTlsClient.ROLE_LAN_SERVER)
        } catch (t: Throwable) {
            runCatching { sock.close() }
            throw t
        }
    }

    override fun close() {
        runCatching { serverSocket.close() }
    }
}
