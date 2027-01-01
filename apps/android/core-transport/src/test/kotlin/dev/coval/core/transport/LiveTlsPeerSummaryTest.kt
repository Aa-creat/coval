package dev.coval.core.transport

import java.lang.reflect.Proxy
import javax.net.ssl.SSLSession
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LiveTlsPeerSummaryTest {
    @Test
    fun negotiatedTlsSummary_formatsProtocolAndCipherSuite() {
        val peer = LiveTlsPeer(
            remoteDeviceId = "0123456789abcdef",
            remoteSpkiFingerprint = ByteArray(32) { it.toByte() },
            protocol = "TLSv1.3",
            cipherSuite = "TLS_AES_256_GCM_SHA384"
        )

        assertEquals("TLSv1.3/TLS_AES_256_GCM_SHA384", peer.negotiatedTlsSummary())
    }

    @Test
    fun defaultTelemetrySnapshot_andBlackBoxLine_matchNegotiatedFields() {
        val peer = LiveTlsPeer(
            remoteDeviceId = "0123456789abcdef",
            remoteSpkiFingerprint = ByteArray(32) { it.toByte() },
            protocol = "TLSv1.3",
            cipherSuite = "TLS_AES_256_GCM_SHA384",
        )

        assertTrue(peer.telemetrySnapshot.isTls13)
        assertFalse(peer.telemetrySnapshot.isPqcHybrid)
        assertEquals("0123-4567", peer.telemetrySnapshot.peerShortFingerprint)
        assertEquals(
            "tls_handshake role=lan-client tls=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384 group=unknown pqc_hybrid=false peer=0123-4567",
            peer.formatBlackBoxTlsLine(LanTlsClient.ROLE_LAN_CLIENT),
        )
    }

    @Test
    fun buildVerifiedPeer_extractsPqcHybridGroupFromSslSession() {
        val session = fakeSslSession(
            protocol = "TLSv1.3",
            cipherSuite = "TLS_AES_256_GCM_SHA384",
            negotiatedGroup = "X25519MLKEM768",
        )
        val fp = ByteArray(32) { it.toByte() }
        val peer = LanTlsClient.buildVerifiedPeer(
            remoteDeviceId = "0123456789abcdef",
            remoteSpkiFingerprint = fp,
            session = session,
        )

        assertEquals("TLSv1.3", peer.protocol)
        assertEquals("TLS_AES_256_GCM_SHA384", peer.cipherSuite)
        assertTrue(peer.telemetrySnapshot.isTls13)
        assertTrue(peer.telemetrySnapshot.isPqcHybrid)
        assertEquals("X25519MLKEM768", peer.telemetrySnapshot.keyExchangeGroup)
        assertEquals(
            "tls_handshake role=lan-server tls=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384 group=X25519MLKEM768 pqc_hybrid=true peer=0123-4567",
            peer.formatBlackBoxTlsLine(LanTlsClient.ROLE_LAN_SERVER),
        )
    }

    @Test(expected = IllegalStateException::class)
    fun buildVerifiedPeer_rejectsNonTls13Session() {
        val session = fakeSslSession(
            protocol = "TLSv1.2",
            cipherSuite = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            negotiatedGroup = "X25519",
        )
        LanTlsClient.buildVerifiedPeer(
            remoteDeviceId = "0123456789abcdef",
            remoteSpkiFingerprint = ByteArray(32) { it.toByte() },
            session = session,
        )
    }

    private fun fakeSslSession(
        protocol: String,
        cipherSuite: String,
        negotiatedGroup: Any? = null,
    ): SSLSession = Proxy.newProxyInstance(
        SSLSession::class.java.classLoader,
        arrayOf(SSLSession::class.java),
    ) { proxy, method, args ->
        when (method.name) {
            "getProtocol" -> protocol
            "getCipherSuite" -> cipherSuite
            "getValue" -> if (args?.firstOrNull() == "negotiatedGroup") negotiatedGroup else null
            "toString" -> "FakeSSLSession($protocol/$cipherSuite)"
            "hashCode" -> System.identityHashCode(proxy)
            "equals" -> proxy === args?.firstOrNull()
            else -> null
        }
    } as SSLSession
}
