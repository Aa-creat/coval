package dev.coval.core.transport

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.security.SecureRandom

class JcaMlKem768ProviderTest {

    private class FakeMlKem768Backend(
        private val available: Boolean = true,
        private val zeroSecret: Boolean = false,
        private val badCiphertextLen: Int? = null,
    ) : MlKem768RuntimeBackend {
        private val rng = SecureRandom()

        override fun isAvailable(): Boolean = available

        override fun generateKeyPair(): QuickPairPqcKeyPair {
            val ek = ByteArray(JcaMlKem768Provider.ENCAPSULATION_KEY_BYTES)
            rng.nextBytes(ek)
            val dk = ByteArray(JcaMlKem768Provider.DECAPSULATION_KEY_BYTES)
            // Bind dk prefix to ek so FakeMlKem768Backend decapsulate derives the same secret.
            System.arraycopy(ek, 0, dk, 0, ek.size)
            return QuickPairPqcKeyPair(publicKey = ek, privateKey = dk)
        }

        override fun encapsulate(peerPublicKey: ByteArray): QuickPairPqcEncapsulation {
            val ctLen = badCiphertextLen ?: JcaMlKem768Provider.CIPHERTEXT_BYTES
            val ct = ByteArray(ctLen)
            rng.nextBytes(ct)
            val ss = if (zeroSecret) {
                ByteArray(JcaMlKem768Provider.SHARED_SECRET_BYTES)
            } else {
                derive(peerPublicKey, ct)
            }
            return QuickPairPqcEncapsulation(ciphertext = ct, sharedSecret = ss)
        }

        override fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray {
            return if (zeroSecret) {
                ByteArray(JcaMlKem768Provider.SHARED_SECRET_BYTES)
            } else {
                derive(privateKey.copyOfRange(0, JcaMlKem768Provider.ENCAPSULATION_KEY_BYTES), ciphertext)
            }
        }

        private fun derive(key: ByteArray, ct: ByteArray): ByteArray {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(key)
            md.update(ct)
            return md.digest()
        }
    }

    @Test
    fun `hybrid X25519MLKEM768 quick pair key exchange converges with JcaMlKem768Provider`() {
        val pqc = JcaMlKem768Provider(FakeMlKem768Backend())
        assertTrue(pqc.isSupported)

        val initiator = X25519QuickPairKeyExchange(pqc)
        val responder = X25519QuickPairKeyExchange(pqc)
        val reqId = "0123456789abcdef0123456789abcdef"
        val callerId = "a".repeat(64)
        val targetId = "b".repeat(64)

        initiator.use { init ->
            responder.use { resp ->
                val offer = init.createOffer(QuickPairKeyDerivation.ALG_X25519_ML_KEM_768)
                val answer = resp.respond(
                    requestId = reqId,
                    alg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
                    callerDeviceId = callerId,
                    localDeviceId = targetId,
                    callerEphemeralPubKeyB64 = offer.callerEphemeralPubKeyB64,
                )
                assertNotNull(answer.kemCiphertextB64)
                val initSecret = init.completeInitiator(
                    requestId = reqId,
                    alg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
                    localDeviceId = callerId,
                    peerDeviceId = targetId,
                    responderEphemeralPubKeyB64 = answer.responderEphemeralPubKeyB64,
                    kemCiphertextB64 = answer.kemCiphertextB64,
                )
                assertEquals(64, initSecret.length)
                assertEquals(answer.pairSecretHex, initSecret)
            }
        }
    }

    @Test
    fun `encapsulate and decapsulate round-trip and enforce strict FIPS 203 sizes and non-zero checks`() {
        val pqc = JcaMlKem768Provider(FakeMlKem768Backend())
        val kp = pqc.generateKeyPair()
        assertEquals(JcaMlKem768Provider.ENCAPSULATION_KEY_BYTES, kp.publicKey.size)
        assertEquals(JcaMlKem768Provider.DECAPSULATION_KEY_BYTES, kp.privateKey.size)

        val encap = pqc.encapsulate(kp.publicKey)
        assertEquals(JcaMlKem768Provider.CIPHERTEXT_BYTES, encap.ciphertext.size)
        assertEquals(JcaMlKem768Provider.SHARED_SECRET_BYTES, encap.sharedSecret.size)
        assertArrayEquals(encap.sharedSecret, pqc.decapsulate(kp.privateKey, encap.ciphertext))

        // Strict FIPS 203 raw key length validation (compatible with Windows NetMlKem768Provider).
        assertTrue(runCatching { pqc.encapsulate(ByteArray(0)) }.exceptionOrNull() is IllegalArgumentException)
        assertTrue(runCatching { pqc.encapsulate(ByteArray(1206)) }.exceptionOrNull() is IllegalArgumentException)
        assertTrue(runCatching { pqc.decapsulate(ByteArray(0), encap.ciphertext) }.exceptionOrNull() is IllegalArgumentException)
        assertTrue(runCatching { pqc.decapsulate(ByteArray(64), encap.ciphertext) }.exceptionOrNull() is IllegalArgumentException)
        assertTrue(runCatching { pqc.decapsulate(kp.privateKey, ByteArray(16)) }.exceptionOrNull() is IllegalArgumentException)

        val zeroPqc = JcaMlKem768Provider(FakeMlKem768Backend(zeroSecret = true))
        assertTrue(runCatching { zeroPqc.encapsulate(kp.publicKey) }.exceptionOrNull() is IllegalStateException)
        assertTrue(runCatching { zeroPqc.decapsulate(kp.privateKey, encap.ciphertext) }.exceptionOrNull() is IllegalStateException)

        val badCtPqc = JcaMlKem768Provider(FakeMlKem768Backend(badCiphertextLen = 64))
        assertTrue(runCatching { badCtPqc.encapsulate(kp.publicKey) }.exceptionOrNull() is IllegalStateException)
    }

    @Test
    fun `wraps and unwraps FIPS 203 raw keys to and from RFC 9935 SPKI and PKCS8 DER`() {
        val rawPub = ByteArray(JcaMlKem768Provider.ENCAPSULATION_KEY_BYTES) { (it and 0xFF).toByte() }
        val spki = JcaMlKem768Provider.wrapRawPublicKeyAsSpki(rawPub)
        assertEquals(22 + 1184, spki.size)
        assertArrayEquals(rawPub, JcaMlKem768Provider.unwrapRawPublicKeyFromSpki(spki))
        assertArrayEquals(rawPub, JcaMlKem768Provider.unwrapRawPublicKeyFromSpki(rawPub))

        val corruptedSpki = spki.copyOf().also { it[16] = 0x03 } // wrong OID (ML-KEM-1024)
        assertTrue(
            runCatching { JcaMlKem768Provider.unwrapRawPublicKeyFromSpki(corruptedSpki) }.exceptionOrNull()
                is IllegalStateException,
        )

        val rawPriv = ByteArray(JcaMlKem768Provider.DECAPSULATION_KEY_BYTES) { ((it * 7) and 0xFF).toByte() }
        val pkcs8Expanded = JcaMlKem768Provider.wrapRawPrivateKeyAsPkcs8(rawPriv, bareOctetString = false)
        assertEquals(28 + 2400, pkcs8Expanded.size)
        assertArrayEquals(rawPriv, JcaMlKem768Provider.unwrapRawPrivateKeyFromPkcs8(pkcs8Expanded))

        val pkcs8Bare = JcaMlKem768Provider.wrapRawPrivateKeyAsPkcs8(rawPriv, bareOctetString = true)
        assertEquals(24 + 2400, pkcs8Bare.size)
        assertArrayEquals(rawPriv, JcaMlKem768Provider.unwrapRawPrivateKeyFromPkcs8(pkcs8Bare))

        val corruptedPkcs8 = pkcs8Expanded.copyOf().also { it[19] = 0x01 } // wrong OID (ML-KEM-512)
        assertTrue(
            runCatching { JcaMlKem768Provider.unwrapRawPrivateKeyFromPkcs8(corruptedPkcs8) }.exceptionOrNull()
                is IllegalStateException,
        )
    }

    @Test
    fun `unavailable backend fails closed without silent downgrade`() {
        val pqc = JcaMlKem768Provider(FakeMlKem768Backend(available = false))
        assertFalse(pqc.isSupported)
        assertTrue(runCatching { pqc.generateKeyPair() }.exceptionOrNull() is UnsupportedOperationException)
        assertTrue(runCatching { pqc.encapsulate(ByteArray(1184)) }.exceptionOrNull() is UnsupportedOperationException)
        assertTrue(
            runCatching { pqc.decapsulate(ByteArray(2400), ByteArray(1088)) }.exceptionOrNull()
                is UnsupportedOperationException,
        )
        // Probing host JVM capability must never throw.
        JcaMlKem768Provider.isSupported()
    }
}
