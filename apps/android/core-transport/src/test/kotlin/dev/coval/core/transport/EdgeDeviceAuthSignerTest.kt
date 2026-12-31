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
    fun verifyRejectsTamperedMethodPathBodySkewAndDeviceMismatch() {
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
        assertEquals("device_id_mismatch", EdgeDeviceAuthSigner.verify(headers, "POST", "/v1/signal/abc", body, other.public.encoded, nowMs).errorCode)
    }

    @Test
    fun buildCanonicalStringMatchesEmptySha256AndRejectsInvalidPaths() {
        val deviceId = "a".repeat(64)
        val nonce = "0123456789abcdef0123456789abcdef"

        val canonical = EdgeDeviceAuthSigner.buildCanonicalString(
            "GET", "/v1/turn-credentials", deviceId, EdgeEnrollmentCodec.ALG_ES256, 1_750_000_000_000L, nonce, ByteArray(0),
        )
        assertTrue(canonical.endsWith("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))

        listOf("/v1/../wake", "/v1/wake?a=1", "/v1/wake#frag", "/v1/wake\r\nX: 1", "v1/wake").forEach { bad ->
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
