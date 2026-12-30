package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec

class EdgeEnrollmentCodecTest {
    private fun generateP256KeyPair() = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    @Test
    fun buildEnrollTranscriptMatchesFrozenSpecContract() {
        val sampleSpki = "sample-spki-der-payload".toByteArray(Charsets.US_ASCII)
        val deviceId = EdgeEnrollmentCodec.computeDeviceIdFromSpki(sampleSpki)
        val nonce = "0123456789abcdef0123456789abcdef"
        val ts = 1_797_998_400_000L

        val transcript = EdgeEnrollmentCodec.buildEnrollTranscriptString(
            deviceId, EdgeEnrollmentCodec.ALG_ES256, ts, nonce, sampleSpki
        )

        assertEquals("coval-enroll-v5|$deviceId|ES256|1797998400000|$nonce|$deviceId", transcript)
    }

    @Test
    fun es256EnrollRequestRoundTripsJsonAndVerifiesPop() {
        val kp = generateP256KeyPair()
        val nowMs = 1_797_998_400_000L
        val req = EdgeEnrollmentCodec.createEs256EnrollRequest(
            kp, nowMs, "abcdef0123456789abcdef0123456789"
        )

        val json = EdgeEnrollmentCodec.serializeRequest(req)
        val decoded = EdgeEnrollmentCodec.deserializeRequest(json)
        val result = EdgeEnrollmentCodec.verifyEnrollRequest(decoded, nowMs + 5_000L)

        assertTrue(result.isValid)
        assertEquals(200, result.suggestedHttpStatus)
        assertNull(result.errorCode)
    }

    @Test
    fun verifyEnrollRequestEnforcesSpecHttpErrorSemantics() {
        val kp = generateP256KeyPair()
        val nowMs = 1_797_998_400_000L
        val valid = EdgeEnrollmentCodec.createEs256EnrollRequest(kp, nowMs)

        // 400: unsupported algorithm
        val badAlg = EdgeEnrollmentCodec.verifyEnrollRequest(valid.copy(alg = "RSA-PSS"), nowMs)
        assertFalse(badAlg.isValid)
        assertEquals(400, badAlg.suggestedHttpStatus)

        // 409: clock skew exceeds 60s window
        val skewed = EdgeEnrollmentCodec.verifyEnrollRequest(valid, nowMs + 60_001L)
        assertFalse(skewed.isValid)
        assertEquals(409, skewed.suggestedHttpStatus)

        // 403: deviceId does not match SPKI fingerprint
        val wrongId = EdgeEnrollmentCodec.verifyEnrollRequest(valid.copy(deviceId = "0".repeat(64)), nowMs)
        assertFalse(wrongId.isValid)
        assertEquals(403, wrongId.suggestedHttpStatus)

        // 403: tampered PoP signature
        val badSig = EdgeEnrollmentCodec.verifyEnrollRequest(
            valid.copy(popSignatureB64Url = EdgeEnrollmentCodec.base64UrlEncode(ByteArray(64))),
            nowMs
        )
        assertFalse(badSig.isValid)
        assertEquals(403, badSig.suggestedHttpStatus)
    }

    @Test
    fun verifyEnrollRequestSupportsVariableLengthPqcMlDsaSignatures() {
        val rng = SecureRandom()
        val fakeMlDsaSpki = ByteArray(1952).also { rng.nextBytes(it) }
        val fakeMlDsaSig = ByteArray(3309).also { rng.nextBytes(it) }
        val deviceId = EdgeEnrollmentCodec.computeDeviceIdFromSpki(fakeMlDsaSpki)
        val nowMs = 1_797_998_400_000L

        val req = EdgeEnrollmentRequest(
            deviceId = deviceId,
            alg = EdgeEnrollmentCodec.ALG_ML_DSA_65,
            devicePubKeyB64 = EdgeEnrollmentCodec.base64UrlEncode(fakeMlDsaSpki),
            timestampMs = nowMs,
            nonceHex = "11111111111111111111111111111111",
            popSignatureB64Url = EdgeEnrollmentCodec.base64UrlEncode(fakeMlDsaSig)
        )

        var observedSigLen = 0
        val ok = EdgeEnrollmentCodec.verifyEnrollRequest(
            req,
            nowMs,
            customVerifier = { alg, spki, transcript, sig ->
                observedSigLen = sig.size
                alg == EdgeEnrollmentCodec.ALG_ML_DSA_65 && spki.contentEquals(fakeMlDsaSpki) && transcript.isNotEmpty()
            }
        )

        assertTrue(ok.isValid)
        assertEquals(3309, observedSigLen)
    }

    @Test
    fun deviceEdgeCertRoundTripsJsonAndValidatesExpiry() {
        val kp = generateP256KeyPair()
        val spki = kp.public.encoded
        val cert = DeviceEdgeCert(
            deviceId = EdgeEnrollmentCodec.computeDeviceIdFromSpki(spki),
            alg = EdgeEnrollmentCodec.ALG_ES256,
            devicePubKeyB64 = EdgeEnrollmentCodec.base64UrlEncode(spki),
            issuedAtMs = 1_000_000L,
            expiresAtMs = 2_000_000L,
            issuerSigB64Url = EdgeEnrollmentCodec.base64UrlEncode(ByteArray(64))
        )

        val decoded = EdgeEnrollmentCodec.deserializeCert(EdgeEnrollmentCodec.serializeCert(cert))
        assertTrue(EdgeEnrollmentCodec.validateCertStructure(decoded))
        assertFalse(decoded.isExpired(1_500_000L))
        assertTrue(decoded.isExpired(2_000_000L))
    }
}
