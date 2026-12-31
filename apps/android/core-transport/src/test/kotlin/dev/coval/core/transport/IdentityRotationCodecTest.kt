package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec

class IdentityRotationCodecTest {
    private val validNonce = "0123456789abcdef0123456789abcdef"

    private fun genP256(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    @Test
    fun createAndVerify_es256ToEs256_roundTripsAndPasses() {
        val oldKp = genP256()
        val newKp = genP256()
        val nowMs = 1_767_000_000_000L

        val payload = IdentityRotationCodec.createSignedEs256Rotation(oldKp, newKp, nowMs, validNonce)
        val decoded = IdentityRotationCodec.fromJson(IdentityRotationCodec.toJson(payload))
        assertNotNull(decoded)

        val res = IdentityRotationCodec.verify(decoded!!, oldKp.public.encoded, nowMs + 5_000L)
        assertTrue(res.isValid)
        assertNull(res.errorCode)
        assertEquals(payload.oldDeviceId, res.oldDeviceId)
        assertEquals(payload.newDeviceId, res.newDeviceId)
        assertEquals(IdentityRotationCodec.ALG_ES256, res.newAlg)
    }

    @Test
    fun verify_es256ToMlDsa65VariableLengthSig_passesWithCustomVerifier() {
        val oldKp = genP256()
        val oldSpki = oldKp.public.encoded
        val oldId = IdentityRotationCodec.computeDeviceId(oldSpki)

        val rng = SecureRandom()
        val pqcSpki = ByteArray(1952).also { rng.nextBytes(it) }
        val newId = IdentityRotationCodec.computeDeviceId(pqcSpki)
        val newSpkiB64 = IdentityRotationCodec.encodeBase64Url(pqcSpki)
        val nowMs = 1_767_000_000_000L

        val msg = IdentityRotationCodec.buildCanonicalMessage(
            oldId, newId, IdentityRotationCodec.ALG_ES256, IdentityRotationCodec.ALG_ML_DSA_65, newSpkiB64, nowMs, validNonce,
        )
        val signer = java.security.Signature.getInstance("SHA256withECDSA").apply {
            initSign(oldKp.private)
            update(msg)
        }
        val oldSigP1363 = IdentityRotationCodec.derToIeeeP1363(signer.sign())!!
        val pqcSig = ByteArray(3309).also { rng.nextBytes(it) }

        val payload = IdentityRotationPayload(
            oldDeviceId = oldId,
            newDeviceId = newId,
            oldAlg = IdentityRotationCodec.ALG_ES256,
            newAlg = IdentityRotationCodec.ALG_ML_DSA_65,
            newSpkiBase64Url = newSpkiB64,
            issuedAtMs = nowMs,
            nonceHex = validNonce,
            endorsementSigBase64Url = IdentityRotationCodec.encodeBase64Url(oldSigP1363),
            newKeyPopSigBase64Url = IdentityRotationCodec.encodeBase64Url(pqcSig),
        )

        val missingVerifier = IdentityRotationCodec.verify(payload, oldSpki, nowMs)
        assertFalse(missingVerifier.isValid)
        assertEquals("new_key_pop_failed", missingVerifier.errorCode)

        val ok = IdentityRotationCodec.verify(
            payload = payload,
            oldSpkiDer = oldSpki,
            nowMs = nowMs,
            customVerifier = IdentitySignatureVerifier { alg, spki, m, sig ->
                alg == IdentityRotationCodec.ALG_ML_DSA_65 &&
                    spki.contentEquals(pqcSpki) &&
                    m.contentEquals(msg) &&
                    sig.contentEquals(pqcSig)
            },
        )
        assertTrue(ok.isValid)
        assertEquals(IdentityRotationCodec.ALG_ML_DSA_65, ok.newAlg)
    }

    @Test
    fun verify_rejectsClockSkewOverflowAndNegativeSkew() {
        val oldKp = genP256()
        val newKp = genP256()
        val oldSpki = oldKp.public.encoded

        val minPayload = IdentityRotationCodec.createSignedEs256Rotation(oldKp, newKp, Long.MIN_VALUE, validNonce)
        val overflowRes = IdentityRotationCodec.verify(minPayload, oldSpki, 1_000L)
        assertFalse(overflowRes.isValid)
        assertEquals("clock_skew_exceeded", overflowRes.errorCode)

        val futurePayload = IdentityRotationCodec.createSignedEs256Rotation(oldKp, newKp, 2_000_000L, validNonce)
        val futureRes = IdentityRotationCodec.verify(futurePayload, oldSpki, 1_000_000L, maxSkewMs = 300_000L)
        assertFalse(futureRes.isValid)
        assertEquals("clock_skew_exceeded", futureRes.errorCode)

        val valid = IdentityRotationCodec.createSignedEs256Rotation(oldKp, newKp, 1_000_000L, validNonce)
        val negativeSkewRes = IdentityRotationCodec.verify(valid, oldSpki, 1_000_000L, maxSkewMs = -1L)
        assertFalse(negativeSkewRes.isValid)
        assertEquals("invalid_skew_window", negativeSkewRes.errorCode)
    }

    @Test
    fun verify_rejectsSelfRotationSpkiMismatchNonCanonicalBase64AndMalformedDer() {
        val oldKp = genP256()
        val newKp = genP256()
        val oldSpki = oldKp.public.encoded
        val nowMs = 1_767_000_000_000L

        val valid = IdentityRotationCodec.createSignedEs256Rotation(oldKp, newKp, nowMs, validNonce)
        assertEquals("same_device_id", IdentityRotationCodec.verify(valid.copy(newDeviceId = valid.oldDeviceId), oldSpki, nowMs).errorCode)
        assertEquals("unsupported_alg", IdentityRotationCodec.verify(valid.copy(oldAlg = "RS256"), oldSpki, nowMs).errorCode)
        assertEquals("unsupported_alg", IdentityRotationCodec.verify(valid.copy(newAlg = "RS256"), oldSpki, nowMs).errorCode)
        assertEquals(
            "new_spki_mismatch",
            IdentityRotationCodec.verify(valid.copy(newSpkiBase64Url = IdentityRotationCodec.encodeBase64Url(oldSpki)), oldSpki, nowMs).errorCode,
        )
        assertEquals("invalid_endorsement_sig", IdentityRotationCodec.verify(valid.copy(endorsementSigBase64Url = valid.endorsementSigBase64Url + "="), oldSpki, nowMs).errorCode)
        assertEquals("invalid_nonce", IdentityRotationCodec.verify(valid.copy(nonceHex = "short"), oldSpki, nowMs).errorCode)
        assertEquals("invalid_nonce", IdentityRotationCodec.verify(valid.copy(nonceHex = validNonce.uppercase()), oldSpki, nowMs).errorCode)
        assertTrue(runCatching { IdentityRotationCodec.createSignedEs256Rotation(oldKp, newKp, nowMs, validNonce.uppercase()) }.isFailure)
        assertEquals("old_spki_mismatch", IdentityRotationCodec.verify(valid, newKp.public.encoded, nowMs).errorCode)
        assertNull(IdentityRotationCodec.derToIeeeP1363(byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x99.toByte())))
        // Negative ASN.1 INTEGER & non-minimal leading zero in DER must be rejected.
        assertNull(IdentityRotationCodec.derToIeeeP1363(byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x80.toByte(), 0x02, 0x01, 0x01)))
        assertNull(IdentityRotationCodec.derToIeeeP1363(byteArrayOf(0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01)))
        // RFC 4648 §3.5: non-zero unused trailing bits ("AB" vs canonical "AA") must be rejected.
        assertNotNull(IdentityRotationCodec.decodeBase64UrlStrict("AA"))
        assertNull(IdentityRotationCodec.decodeBase64UrlStrict("AB"))
    }
}
