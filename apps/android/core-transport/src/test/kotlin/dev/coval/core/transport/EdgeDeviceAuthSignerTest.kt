package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class EdgeDeviceAuthSignerTest {

    private fun generateEcP256() = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    @Test
    fun signAndVerifyEs256RoundtripSucceeds() {
        val kp = generateEcP256()
        val spki = kp.public.encoded
        val body = """{"target":"abc"}""".toByteArray(Charsets.UTF_8)
        val nowMs = 1_750_000_000_000L

        val headers = EdgeDeviceAuthSigner.signEs256(
            kp.private, spki, "POST", "/v1/wake", body, nowMs, "0123456789abcdef0123456789abcdef",
        )

        assertEquals(EdgeEnrollmentCodec.ALG_ES256, headers.alg)
        assertEquals(EdgeEnrollmentCodec.computeDeviceIdFromSpki(spki), headers.deviceId)
        assertEquals(5, headers.toHeaderMap().size)

        val res = EdgeDeviceAuthSigner.verify(headers, "POST", "/v1/wake", body, spki, nowMs + 5_000L)
        assertTrue(res.isValid)
        assertNull(res.errorCode)
    }

    @Test
    fun verifyRejectsTamperedMethodPathBodySkewOverflowNonCanonicalB64AndDeviceMismatch() {
        val kp = generateEcP256()
        val other = generateEcP256()
        val spki = kp.public.encoded
        val body = "payload".toByteArray(Charsets.UTF_8)
        val nowMs = 1_750_000_000_000L

        val headers = EdgeDeviceAuthSigner.signEs256(kp.private, spki, "POST", "/v1/signal/abc", body, nowMs)

        assertEquals("invalid_signature", EdgeDeviceAuthSigner.verify(headers, "GET", "/v1/signal/abc", body, spki, nowMs).errorCode)
        assertEquals("invalid_signature", EdgeDeviceAuthSigner.verify(headers, "POST", "/v1/signal/def", body, spki, nowMs).errorCode)
        assertEquals("invalid_signature", EdgeDeviceAuthSigner.verify(headers, "POST", "/v1/signal/abc", "tampered".toByteArray(), spki, nowMs).errorCode)
        assertEquals("timestamp_out_of_window", EdgeDeviceAuthSigner.verify(headers, "POST", "/v1/signal/abc", body, spki, nowMs + 400_000L).errorCode)
        assertEquals("timestamp_out_of_window", EdgeDeviceAuthSigner.verify(headers, "POST", "/v1/signal/abc", body, spki, nowMs, maxClockSkewMs = -1L).errorCode)
        assertEquals("timestamp_out_of_window", EdgeDeviceAuthSigner.verify(headers, "POST", "/v1/signal/abc", body, spki, Long.MIN_VALUE).errorCode)
        assertEquals("device_id_mismatch", EdgeDeviceAuthSigner.verify(headers, "POST", "/v1/signal/abc", body, other.public.encoded, nowMs).errorCode)
        // RFC 4648 §3.5: non-canonical Base64Url ("AB" has non-zero unused trailing bits vs canonical "AA").
        assertEquals("invalid_signature_encoding", EdgeDeviceAuthSigner.verify(headers.copy(signatureB64Url = "AB"), "POST", "/v1/signal/abc", body, spki, nowMs).errorCode)
    }

    @Test
    fun buildCanonicalStringMatchesEmptySha256AndRejectsInvalidAndPercentEncodedPaths() {
        val deviceId = "a".repeat(64)
        val nonce = "0123456789abcdef0123456789abcdef"

        val canonical = EdgeDeviceAuthSigner.buildCanonicalString(
            "GET", "/v1/turn-credentials", deviceId, EdgeEnrollmentCodec.ALG_ES256, 1_750_000_000_000L, nonce, ByteArray(0),
        )
        assertTrue(canonical.endsWith("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))

        listOf(
            "/v1/../wake",
            "/v1/%2e%2e/wake",
            "/v1/%2Fwake",
            "/v1/%5cwake",
            "/v1/wake%2",
            "/v1/wake%ZZ",
            "/v1/wake?a=1",
            "/v1/wake#frag",
            "/v1/wake\r\nX: 1",
            "v1/wake",
        ).forEach { bad ->
            var threw = false
            try {
                EdgeDeviceAuthSigner.buildCanonicalString("GET", bad, deviceId, "ES256", 1000L, nonce, ByteArray(0))
            } catch (_: IllegalArgumentException) {
                threw = true
            }
            assertTrue("Expected rejection for $bad", threw)
        }
    }

    @Test
    fun derToIeeeP1363RejectsTrailingBytesNegativeIntegerAndNonMinimalLeadingZero() {
        listOf(
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x99.toByte()),
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x80.toByte(), 0x02, 0x01, 0x01),
            byteArrayOf(0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01),
        ).forEach { badDer ->
            assertTrue(runCatching { EdgeDeviceAuthSigner.derToIeeeP1363(badDer, 32) }.isFailure)
        }
    }

    @Test
    fun verifyDispatchesVariableLengthMlDsa65ToPqcVerifier() {
        val fakeSpki = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        val deviceId = EdgeEnrollmentCodec.computeDeviceIdFromSpki(fakeSpki)
        val sigB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(3309))
        val nowMs = 1_750_000_000_000L
        val headers = EdgeDeviceRequestHeaders(
            deviceId, EdgeEnrollmentCodec.ALG_ML_DSA_65, nowMs, "abcdef0123456789abcdef0123456789", sigB64Url,
        )

        assertEquals(
            "pqc_verifier_unavailable",
            EdgeDeviceAuthSigner.verify(headers, "POST", "/v1/wake", ByteArray(0), fakeSpki, nowMs).errorCode,
        )

        val ok = EdgeDeviceAuthSigner.verify(
            headers, "POST", "/v1/wake", ByteArray(0), fakeSpki, nowMs,
            pqcVerifier = { alg, _, _, sig -> alg == EdgeEnrollmentCodec.ALG_ML_DSA_65 && sig.size == 3309 },
        )
        assertTrue(ok.isValid)
    }
}
