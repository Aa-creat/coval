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
    private open class BaseSslSession(
        private val proto: String,
        private val suite: String,
        private val groupAttr: Any? = null,
        private val throwOnGetValue: Boolean = false,
    ) : SSLSession {
        override fun getProtocol(): String = proto
        override fun getCipherSuite(): String = suite
        override fun getValue(name: String?): Any? {
            if (throwOnGetValue) throw IllegalStateException("provider error")
            return if (name == "negotiatedGroup") groupAttr else null
        }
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

    private class ReflectiveGroupSslSession(
        proto: String,
        suite: String,
        groupAttr: Any? = null,
        private val reflectiveGroup: Any? = null,
        private val throwOnReflective: Boolean = false,
        throwOnGetValue: Boolean = false,
    ) : BaseSslSession(proto, suite, groupAttr, throwOnGetValue) {
        @Suppress("unused")
        fun getNegotiatedGroup(): Any? {
            if (throwOnReflective) throw UnsupportedOperationException("unsupported")
            return reflectiveGroup
        }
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
    fun `extracts reflective negotiatedGroup string and numeric IANA ID and formats ASCII fingerprint`() {
        val session = ReflectiveGroupSslSession(
            proto = "TLSv1.3",
            suite = "TLS_AES_256_GCM_SHA384",
            reflectiveGroup = "X25519MLKEM768",
        )
        val snap = TlsHandshakeTelemetry.fromSslSession(session, "中文dead-beef-12345678")
        assertTrue(snap.isTls13)
        assertTrue(snap.isPqcHybrid)
        assertEquals("X25519MLKEM768", snap.keyExchangeGroup)
        assertEquals("DEAD-BEEF", snap.peerShortFingerprint)
        TlsHandshakeTelemetry.requireTls13(snap)

        val numericSession = ReflectiveGroupSslSession(
            proto = "TLSv1.3",
            suite = "TLS_AES_256_GCM_SHA384",
            reflectiveGroup = TlsHandshakeTelemetry.GROUP_ID_X25519_MLKEM768,
        )
        val numericSnap = TlsHandshakeTelemetry.fromSslSession(numericSession, "仅中文")
        assertTrue(numericSnap.isTls13)
        assertTrue(numericSnap.isPqcHybrid)
        assertEquals("X25519MLKEM768", numericSnap.keyExchangeGroup)
        assertNull(numericSnap.peerShortFingerprint)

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
    fun `falls back to getValue when reflective method is missing or null and degrades on exceptions`() {
        val noMethodSession = BaseSslSession(
            proto = "TLSv1.3",
            suite = "TLS_AES_256_GCM_SHA384",
            groupAttr = "SecP256r1MLKEM768",
        )
        val fromAttr = TlsHandshakeTelemetry.fromSslSession(noMethodSession)
        assertTrue(fromAttr.isPqcHybrid)
        assertEquals("SecP256r1MLKEM768", fromAttr.keyExchangeGroup)

        val nullMethodNumericAttr = ReflectiveGroupSslSession(
            proto = "TLSv1.3",
            suite = "TLS_AES_256_GCM_SHA384",
            groupAttr = TlsHandshakeTelemetry.GROUP_ID_SECP256R1_MLKEM768,
            reflectiveGroup = null,
        )
        val fromNumericAttr = TlsHandshakeTelemetry.fromSslSession(nullMethodNumericAttr)
        assertTrue(fromNumericAttr.isPqcHybrid)
        assertEquals("SecP256r1MLKEM768", fromNumericAttr.keyExchangeGroup)

        val failingSession = ReflectiveGroupSslSession(
            proto = "TLSv1.3",
            suite = "TLS_AES_256_GCM_SHA384",
            throwOnReflective = true,
            throwOnGetValue = true,
        )
        val degraded = TlsHandshakeTelemetry.fromSslSession(failingSession)
        assertTrue(degraded.isTls13)
        assertFalse(degraded.isPqcHybrid)
        assertEquals(TlsHandshakeTelemetry.UNKNOWN, degraded.keyExchangeGroup)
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
