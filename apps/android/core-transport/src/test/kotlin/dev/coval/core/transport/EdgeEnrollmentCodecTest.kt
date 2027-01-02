package dev.coval.core.transport

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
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

        // 400: unsupported algorithm & malformed nonceHex
        val badAlg = EdgeEnrollmentCodec.verifyEnrollRequest(valid.copy(alg = "RSA-PSS"), nowMs)
        assertFalse(badAlg.isValid)
        assertEquals(400, badAlg.suggestedHttpStatus)

        val badNonce = EdgeEnrollmentCodec.verifyEnrollRequest(valid.copy(nonceHex = "abcd"), nowMs)
        assertFalse(badNonce.isValid)
        assertEquals(400, badNonce.suggestedHttpStatus)

        // 409: positive skew, negative skew, and signed 64-bit overflow edge (Long.MIN_VALUE + nowMs)
        val skewedPos = EdgeEnrollmentCodec.verifyEnrollRequest(valid, nowMs + 60_001L)
        assertFalse(skewedPos.isValid)
        assertEquals(409, skewedPos.suggestedHttpStatus)

        val skewedNeg = EdgeEnrollmentCodec.verifyEnrollRequest(valid, nowMs - 60_001L)
        assertFalse(skewedNeg.isValid)
        assertEquals(409, skewedNeg.suggestedHttpStatus)

        val overflowTs = EdgeEnrollmentCodec.verifyEnrollRequest(
            valid.copy(timestampMs = Long.MIN_VALUE + nowMs),
            nowMs
        )
        assertFalse(overflowTs.isValid)
        assertEquals(409, overflowTs.suggestedHttpStatus)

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
    fun derAndIeeeP1363ConversionHandlesSignPaddingShortIntsAndMalformedDer() {
        // r has high bit set (requires 33B leading 0x00 in DER); s is short (< 32B, requires left zero-pad in P1363)
        val raw = ByteArray(64)
        raw[0] = 0x80.toByte()
        raw[31] = 0x11
        raw[63] = 0x22

        val der = EdgeEnrollmentCodec.ieeeP1363ToDer(raw, 32)
        // r integer length should be 33 (0x21) due to 0x00 sign pad; s integer length should be 1
        assertEquals(0x30.toByte(), der[0])
        assertEquals(0x02.toByte(), der[2])
        assertEquals(33.toByte(), der[3])
        assertEquals(0x00.toByte(), der[4])

        val roundTripped = EdgeEnrollmentCodec.derToIeeeP1363(der, 32)
        assertArrayEquals(raw, roundTripped)

        // Truncated DER throws IllegalArgumentException (never IndexOutOfBoundsException)
        assertThrows(IllegalArgumentException::class.java) {
            EdgeEnrollmentCodec.derToIeeeP1363(der.copyOf(der.size - 2), 32)
        }
        // Trailing garbage byte rejected
        assertThrows(IllegalArgumentException::class.java) {
            EdgeEnrollmentCodec.derToIeeeP1363(der + byteArrayOf(0x00), 32)
        }
        // Negative ASN.1 INTEGER (MSB set) rejected for r and s
        assertThrows(IllegalArgumentException::class.java) {
            EdgeEnrollmentCodec.derToIeeeP1363(byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x80.toByte(), 0x02, 0x01, 0x01), 32)
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeEnrollmentCodec.derToIeeeP1363(byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0xFF.toByte()), 32)
        }
        // Non-minimal leading 0x00 rejected for r and s
        assertThrows(IllegalArgumentException::class.java) {
            EdgeEnrollmentCodec.derToIeeeP1363(byteArrayOf(0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01), 32)
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeEnrollmentCodec.derToIeeeP1363(byteArrayOf(0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x7F), 32)
        }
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

        val missingVerifier = EdgeEnrollmentCodec.verifyEnrollRequest(req, nowMs)
        assertFalse(missingVerifier.isValid)
        assertEquals(403, missingVerifier.suggestedHttpStatus)
        assertEquals("verifier_unavailable", missingVerifier.errorCode)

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

    @Test
    fun createEs256EnrollRequestEncodesSpkiAsStandardBase64AndVerifierAcceptsLegacyBase64Url() {
        val kp = generateP256KeyPair()
        val spki = kp.public.encoded
        val nowMs = 1_797_998_400_000L
        val req = EdgeEnrollmentCodec.createEs256EnrollRequest(kp, nowMs)

        assertEquals(java.util.Base64.getEncoder().encodeToString(spki), req.devicePubKeyB64)
        assertEquals(0, req.devicePubKeyB64.length % 4)
        assertTrue(EdgeEnrollmentCodec.verifyEnrollRequest(req, nowMs).isValid)

        val legacyUrlReq = req.copy(devicePubKeyB64 = EdgeEnrollmentCodec.base64UrlEncode(spki))
        assertTrue(EdgeEnrollmentCodec.verifyEnrollRequest(legacyUrlReq, nowMs).isValid)
    }
}
