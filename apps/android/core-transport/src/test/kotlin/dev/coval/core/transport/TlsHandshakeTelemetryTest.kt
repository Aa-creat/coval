package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.Principal
import java.security.cert.Certificate
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSessionContext
import javax.security.cert.X509Certificate

class TlsHandshakeTelemetryTest {

    @Suppress("DEPRECATION")
    private class FakeSslSession(
        private val proto: String,
        private val suite: String,
        private val groupAttr: String? = null,
        private val reflectiveGroup: String? = null,
    ) : SSLSession {
        @Suppress("unused")
        fun getNegotiatedGroup(): String? = reflectiveGroup

        override fun getProtocol(): String = proto
        override fun getCipherSuite(): String = suite
        override fun getValue(name: String?): Any? = if (name == "negotiatedGroup") groupAttr else null
        override fun getId(): ByteArray = ByteArray(0)
        override fun getSessionContext(): SSLSessionContext? = null
        override fun getCreationTime(): Long = 0L
        override fun getLastAccessedTime(): Long = 0L
        override fun invalidate() = Unit
        override fun isValid(): Boolean = true
        override fun putValue(name: String?, value: Any?) = Unit
        override fun removeValue(name: String?) = Unit
        override fun getValueNames(): Array<String> = emptyArray()
        override fun getPeerCertificates(): Array<Certificate> = emptyArray()
        override fun getLocalCertificates(): Array<Certificate>? = null
        override fun getPeerCertificateChain(): Array<X509Certificate> = emptyArray()
        override fun getPeerPrincipal(): Principal = Principal { "peer" }
        override fun getLocalPrincipal(): Principal? = null
        override fun getPeerHost(): String = "localhost"
        override fun getPeerPort(): Int = 443
        override fun getPacketBufferSize(): Int = 16384
        override fun getApplicationBufferSize(): Int = 16384
    }

    @Test
    fun `classifies PQC hybrid and classical NamedGroups by name and IANA ID`() {
        val mlkemById = TlsHandshakeTelemetry.classifyGroup(null, TlsHandshakeTelemetry.GROUP_ID_X25519_MLKEM768)
        assertEquals("X25519MLKEM768", mlkemById.canonicalName)
        assertTrue(mlkemById.isPqcHybrid)
        assertTrue(mlkemById.isKnown)

        val p256Mlkem = TlsHandshakeTelemetry.classifyGroup("P256_MLKEM768")
        assertEquals("SecP256r1MLKEM768", p256Mlkem.canonicalName)
        assertTrue(p256Mlkem.isPqcHybrid)

        val classical = TlsHandshakeTelemetry.classifyGroup("x25519")
        assertEquals("X25519", classical.canonicalName)
        assertFalse(classical.isPqcHybrid)
        assertTrue(classical.isKnown)

        val unknown = TlsHandshakeTelemetry.classifyGroup("   ")
        assertEquals(TlsHandshakeTelemetry.UNKNOWN, unknown.canonicalName)
        assertFalse(unknown.isPqcHybrid)
        assertFalse(unknown.isKnown)
    }

    @Test
    fun `extracts reflective negotiatedGroup from SSLSession and formats sanitized BlackBox line`() {
        val session = FakeSslSession(
            proto = "TLSv1.3",
            suite = "TLS_AES_256_GCM_SHA384",
            reflectiveGroup = "X25519MLKEM768",
        )
        val snap = TlsHandshakeTelemetry.fromSslSession(session, "deadbeef1234567890abcdef")
        assertTrue(snap.isTls13)
        assertTrue(snap.isPqcHybrid)
        assertEquals("X25519MLKEM768", snap.keyExchangeGroup)
        assertEquals("DEAD-BEEF", snap.peerShortFingerprint)
        TlsHandshakeTelemetry.requireTls13(snap)

        val line = TlsHandshakeTelemetry.formatBlackBoxLine(snap, "client\r\ninjected=1")
        assertFalse(line.contains('\r'))
        assertFalse(line.contains('\n'))
        assertEquals(
            "tls_handshake role=clientinjected1 tls=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384 " +
                "group=X25519MLKEM768 pqc_hybrid=true peer=DEAD-BEEF",
            line,
        )
    }

    @Test
    fun `rejects TLS 1_2 downgrade and marks non-TLS 1_3 as non-hybrid`() {
        val downgraded = TlsHandshakeTelemetry.fromNegotiated(
            protocol = "TLSv1.2",
            cipherSuite = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            keyExchangeGroup = "X25519MLKEM768",
            peerDeviceId = null,
        )
        assertFalse(downgraded.isTls13)
        assertFalse(downgraded.isPqcHybrid)
        assertNull(downgraded.peerShortFingerprint)

        val err = runCatching { TlsHandshakeTelemetry.requireTls13(downgraded) }.exceptionOrNull()
        assertTrue(err is IllegalStateException)
    }
}
