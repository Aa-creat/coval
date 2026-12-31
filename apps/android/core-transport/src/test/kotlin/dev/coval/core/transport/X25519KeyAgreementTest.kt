package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.GeneralSecurityException
import java.security.MessageDigest

class X25519KeyAgreementTest {
    private val callerId = "a".repeat(64)
    private val targetId = "b".repeat(64)
    private val reqId = "0123456789abcdef0123456789abcdef"

    @Test
    fun x25519Primitive_matchesRfc7748Section61Vectors() {
        val s1 = hexToBytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        val u1 = hexToBytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        assertEquals(
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            bytesToHex(X25519Primitive.scalarMult(s1, u1)),
        )

        val s2 = hexToBytes("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")
        val u2 = hexToBytes("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
        assertEquals(
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            bytesToHex(X25519Primitive.scalarMult(s2, u2)),
        )

        val alicePriv = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val bobPriv = hexToBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val alicePub = X25519Primitive.derivePublicKey(alicePriv)
        val bobPub = X25519Primitive.derivePublicKey(bobPriv)

        assertEquals("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", bytesToHex(alicePub))
        assertEquals("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bytesToHex(bobPub))

        val sharedAb = bytesToHex(X25519Primitive.scalarMult(alicePriv, bobPub))
        val sharedBa = bytesToHex(X25519Primitive.scalarMult(bobPriv, alicePub))
        assertEquals("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", sharedAb)
        assertEquals(sharedAb, sharedBa)
    }

    @Test
    fun x25519Primitive_rejectsLowOrderAllZeroPoint() {
        val priv = X25519Primitive.generatePrivateKey()
        val zeroPoint = ByteArray(32)
        assertThrows(GeneralSecurityException::class.java) {
            X25519Primitive.scalarMult(priv, zeroPoint)
        }
    }

    @Test
    fun x25519KeyAgreement_classicalRoundTrip_producesIdenticalSecretAndConsumesOfferOnce() {
        X25519KeyAgreement().use { initiator ->
            X25519KeyAgreement().use { responder ->
                val callerPubB64 = initiator.createOffer(QuickPairKeyDerivation.ALG_X25519)
                val answer = responder.respond(
                    requestId = reqId,
                    alg = QuickPairKeyDerivation.ALG_X25519,
                    callerDeviceId = callerId,
                    localDeviceId = targetId,
                    callerEphemeralPubKeyB64 = callerPubB64,
                )
                assertNull(answer.kemCiphertextB64)

                val initiatorSecret = initiator.completeInitiator(
                    requestId = reqId,
                    alg = QuickPairKeyDerivation.ALG_X25519,
                    localDeviceId = callerId,
                    peerDeviceId = targetId,
                    responderEphemeralPubKeyB64 = answer.responderEphemeralPubKeyB64,
                    kemCiphertextB64 = answer.kemCiphertextB64,
                )
                assertEquals(64, initiatorSecret.length)
                assertEquals(answer.pairSecretHex, initiatorSecret)

                // Single-use offer zeroized on consumption.
                assertThrows(IllegalStateException::class.java) {
                    initiator.completeInitiator(
                        requestId = reqId,
                        alg = QuickPairKeyDerivation.ALG_X25519,
                        localDeviceId = callerId,
                        peerDeviceId = targetId,
                        responderEphemeralPubKeyB64 = answer.responderEphemeralPubKeyB64,
                        kemCiphertextB64 = null,
                    )
                }
            }
        }
    }

    private class DeterministicStubPqcKem : QuickPairPqcKemProvider {
        private fun sha256(vararg parts: ByteArray): ByteArray {
            val md = MessageDigest.getInstance("SHA-256")
            parts.forEach { md.update(it) }
            return md.digest()
        }

        override fun generateKeyPair(): QuickPairPqcKeyPair = QuickPairPqcKeyPair(
            publicKey = sha256("pqc-pub-key".toByteArray()),
            privateKey = sha256("pqc-priv-key".toByteArray()),
        )

        override fun encapsulate(peerPublicKey: ByteArray): QuickPairPqcEncapsulation {
            val ct = sha256(peerPublicKey)
            val ss = sha256(peerPublicKey, ct)
            return QuickPairPqcEncapsulation(ct, ss)
        }

        override fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray {
            val expectedPub = sha256("pqc-pub-key".toByteArray())
            return sha256(expectedPub, ciphertext)
        }
    }

    @Test
    fun x25519KeyAgreement_hybridRoundTrip_andFailsClosedWithoutPqc() {
        X25519KeyAgreement().use { noPqc ->
            assertThrows(UnsupportedOperationException::class.java) {
                noPqc.createOffer(QuickPairKeyDerivation.ALG_X25519_ML_KEM_768)
            }
        }

        val stubKem = DeterministicStubPqcKem()
        X25519KeyAgreement(stubKem).use { initiator ->
            X25519KeyAgreement(stubKem).use { responder ->
                val callerPubB64 = initiator.createOffer(QuickPairKeyDerivation.ALG_X25519_ML_KEM_768)
                val answer = responder.respond(
                    requestId = reqId,
                    alg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
                    callerDeviceId = callerId,
                    localDeviceId = targetId,
                    callerEphemeralPubKeyB64 = callerPubB64,
                )
                assertFalse(answer.kemCiphertextB64.isNullOrBlank())

                val initiatorSecret = initiator.completeInitiator(
                    requestId = reqId,
                    alg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
                    localDeviceId = callerId,
                    peerDeviceId = targetId,
                    responderEphemeralPubKeyB64 = answer.responderEphemeralPubKeyB64,
                    kemCiphertextB64 = answer.kemCiphertextB64,
                )
                assertEquals(answer.pairSecretHex, initiatorSecret)
            }
        }
    }

    private fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
}
