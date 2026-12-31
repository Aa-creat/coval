package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.security.Key
import java.security.KeyFactorySpi
import java.security.KeyPair
import java.security.KeyPairGeneratorSpi
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.SecureRandom
import java.security.SignatureSpi
import java.security.spec.InvalidKeySpecException
import java.security.spec.KeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class JcaMlDsaIdentityKeyProviderTest {

    private class SyntheticKey(
        private val alg: String,
        private val formatName: String,
        private val raw: ByteArray,
    ) : PublicKey, PrivateKey {
        override fun getAlgorithm(): String = alg
        override fun getFormat(): String = formatName
        override fun getEncoded(): ByteArray = raw.copyOf()
    }

    class TestMlDsa65Kpg : KeyPairGeneratorSpi() {
        private val rng = SecureRandom()
        override fun initialize(keysize: Int, random: SecureRandom?) = Unit
        override fun generateKeyPair(): KeyPair = generateFor("ML-DSA-65", rng)
    }

    class TestMlDsa87Kpg : KeyPairGeneratorSpi() {
        private val rng = SecureRandom()
        override fun initialize(keysize: Int, random: SecureRandom?) = Unit
        override fun generateKeyPair(): KeyPair = generateFor("ML-DSA-87", rng)
    }

    class TestMlDsa65KeyFactory : KeyFactorySpi() {
        override fun engineGeneratePublic(keySpec: KeySpec?): PublicKey {
            val x509 = keySpec as? X509EncodedKeySpec ?: throw InvalidKeySpecException("Expected X509")
            return SyntheticKey("ML-DSA-65", "X.509", x509.encoded)
        }
        override fun engineGeneratePrivate(keySpec: KeySpec?): PrivateKey = throw InvalidKeySpecException()
        override fun <T : KeySpec?> engineGetKeySpec(key: Key?, keySpec: Class<T>?): T = throw InvalidKeySpecException()
        override fun engineTranslateKey(key: Key?): Key = key ?: throw InvalidKeySpecException()
    }

    class TestMlDsa87KeyFactory : KeyFactorySpi() {
        override fun engineGeneratePublic(keySpec: KeySpec?): PublicKey {
            val x509 = keySpec as? X509EncodedKeySpec ?: throw InvalidKeySpecException("Expected X509")
            return SyntheticKey("ML-DSA-87", "X.509", x509.encoded)
        }
        override fun engineGeneratePrivate(keySpec: KeySpec?): PrivateKey = throw InvalidKeySpecException()
        override fun <T : KeySpec?> engineGetKeySpec(key: Key?, keySpec: Class<T>?): T = throw InvalidKeySpecException()
        override fun engineTranslateKey(key: Key?): Key = key ?: throw InvalidKeySpecException()
    }

    open class TestMlDsaSignature(private val alg: String) : SignatureSpi() {
        private var keyBytes: ByteArray = ByteArray(0)
        private val buffer = ByteArrayOutputStream()

        override fun engineInitVerify(publicKey: PublicKey) {
            keyBytes = publicKey.encoded
            buffer.reset()
        }

        override fun engineInitSign(privateKey: PrivateKey) {
            keyBytes = privateKey.encoded
            buffer.reset()
        }

        override fun engineUpdate(b: Byte) {
            buffer.write(b.toInt())
        }

        override fun engineUpdate(b: ByteArray, off: Int, len: Int) {
            buffer.write(b, off, len)
        }

        override fun engineSign(): ByteArray = computeTag(alg, keyBytes, buffer.toByteArray())

        override fun engineVerify(sigBytes: ByteArray): Boolean =
            MessageDigest.isEqual(computeTag(alg, keyBytes, buffer.toByteArray()), sigBytes)

        @Deprecated("Deprecated in JCA")
        override fun engineSetParameter(param: String?, value: Any?) = Unit

        @Deprecated("Deprecated in JCA")
        override fun engineGetParameter(param: String?): Any? = null
    }

    class TestMlDsa65Signature : TestMlDsaSignature("ML-DSA-65")
    class TestMlDsa87Signature : TestMlDsaSignature("ML-DSA-87")

    private class TestMlDsaProvider : Provider("TestMlDsa", 1.0, "Synthetic ML-DSA test provider") {
        init {
            put("KeyPairGenerator.ML-DSA-65", TestMlDsa65Kpg::class.java.name)
            put("KeyPairGenerator.ML-DSA-87", TestMlDsa87Kpg::class.java.name)
            put("KeyFactory.ML-DSA-65", TestMlDsa65KeyFactory::class.java.name)
            put("KeyFactory.ML-DSA-87", TestMlDsa87KeyFactory::class.java.name)
            put("Signature.ML-DSA-65", TestMlDsa65Signature::class.java.name)
            put("Signature.ML-DSA-87", TestMlDsa87Signature::class.java.name)
        }
    }

    private class EmptyProvider : Provider("EmptyTestProvider", 1.0, "No algorithms")

    companion object {
        private fun generateFor(alg: String, rng: SecureRandom): KeyPair {
            val seed = ByteArray(48)
            rng.nextBytes(seed)
            return KeyPair(
                SyntheticKey(alg, "X.509", seed),
                SyntheticKey(alg, "PKCS#8", seed),
            )
        }

        private fun computeTag(alg: String, keyBytes: ByteArray, data: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(keyBytes, "HmacSHA256"))
            mac.update(alg.toByteArray(Charsets.UTF_8))
            mac.update(0.toByte())
            return mac.doFinal(data)
        }
    }

    @Test
    fun `ephemeral ML-DSA-65 and ML-DSA-87 sign verify and derive deviceId`() {
        val provider = TestMlDsaProvider()
        assertTrue(JcaMlDsaIdentityKeyProvider.isSupported(IdentityKeyAlgorithm.ML_DSA_65, provider))
        assertTrue(JcaMlDsaIdentityKeyProvider.isSupported(IdentityKeyAlgorithm.ML_DSA_87, provider))

        val id65 = JcaMlDsaIdentityKeyProvider.createEphemeral(IdentityKeyAlgorithm.ML_DSA_65, provider)
        val id87 = JcaMlDsaIdentityKeyProvider.createEphemeral(IdentityKeyAlgorithm.ML_DSA_87, provider)

        assertEquals("ML-DSA-65", id65.wireAlgorithm)
        assertEquals("ML-DSA-87", id87.wireAlgorithm)
        assertEquals(IdentityKeyAlgorithm.computeDeviceId(id65.exportSubjectPublicKeyInfo()), id65.deviceId)
        assertNotEquals(id65.deviceId, id87.deviceId)

        val payload = "coval-mldsa-test-payload".toByteArray(Charsets.UTF_8)
        val sig = id65.signData(payload)
        assertTrue(id65.verifyData(payload, sig))
        assertTrue(
            JcaMlDsaIdentityKeyProvider.verifyWithSpki(
                IdentityKeyAlgorithm.ML_DSA_65,
                id65.exportSubjectPublicKeyInfo(),
                payload,
                sig,
                provider,
            ),
        )

        val tampered = sig.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        assertFalse(id65.verifyData(payload, tampered))
        assertFalse(id65.verifyData("other".toByteArray(Charsets.UTF_8), sig))
        assertFalse(id87.verifyData(payload, sig))
        assertFalse(id65.verifyData(payload, ByteArray(0)))
        assertFalse(id65.verifyData(payload, ByteArray(IdentityKeyAlgorithm.ML_DSA_65.maxSignatureBytes + 1)))
    }

    @Test
    fun `rotation verifier integrates with IdentityRotationCodec for ML-DSA-65 to ML-DSA-87`() {
        val provider = TestMlDsaProvider()
        val oldId = JcaMlDsaIdentityKeyProvider.createEphemeral(IdentityKeyAlgorithm.ML_DSA_65, provider)
        val newId = JcaMlDsaIdentityKeyProvider.createEphemeral(IdentityKeyAlgorithm.ML_DSA_87, provider)
        val nowMs = 1_767_200_000_000L
        val nonceHex = "0123456789abcdef0123456789abcdef"
        val newSpkiB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(newId.exportSubjectPublicKeyInfo())

        val msg = IdentityRotationCodec.buildCanonicalMessage(
            oldDeviceId = oldId.deviceId,
            newDeviceId = newId.deviceId,
            oldAlg = oldId.wireAlgorithm,
            newAlg = newId.wireAlgorithm,
            newSpkiBase64Url = newSpkiB64,
            issuedAtMs = nowMs,
            nonceHex = nonceHex,
        )
        val endorsementSig = Base64.getUrlEncoder().withoutPadding().encodeToString(oldId.signData(msg))
        val newKeyPopSig = Base64.getUrlEncoder().withoutPadding().encodeToString(newId.signData(msg))

        val payload = IdentityRotationPayload(
            oldDeviceId = oldId.deviceId,
            newDeviceId = newId.deviceId,
            oldAlg = oldId.wireAlgorithm,
            newAlg = newId.wireAlgorithm,
            newSpkiBase64Url = newSpkiB64,
            issuedAtMs = nowMs,
            nonceHex = nonceHex,
            endorsementSigBase64Url = endorsementSig,
            newKeyPopSigBase64Url = newKeyPopSig,
        )

        val verifier = JcaMlDsaIdentityKeyProvider.createRotationVerifier(provider)
        val okResult = IdentityRotationCodec.verify(
            payload = payload,
            oldSpkiDer = oldId.exportSubjectPublicKeyInfo(),
            nowMs = nowMs + 1_000L,
            customVerifier = verifier,
        )
        assertTrue(okResult.isValid)
        assertEquals(newId.deviceId, okResult.newDeviceId)
        assertEquals("ML-DSA-87", okResult.newAlg)

        val badResult = IdentityRotationCodec.verify(
            payload = payload.copy(newKeyPopSigBase64Url = endorsementSig),
            oldSpkiDer = oldId.exportSubjectPublicKeyInfo(),
            nowMs = nowMs + 1_000L,
            customVerifier = verifier,
        )
        assertFalse(badResult.isValid)
        assertFalse(verifier.verify("ES256", oldId.exportSubjectPublicKeyInfo(), msg, oldId.signData(msg)))
    }

    @Test
    fun `rejects non-PQC algorithms and fails closed when provider lacks ML-DSA`() {
        val emptyProvider = EmptyProvider()
        assertFalse(JcaMlDsaIdentityKeyProvider.isSupported(IdentityKeyAlgorithm.ES256, TestMlDsaProvider()))
        assertFalse(JcaMlDsaIdentityKeyProvider.isSupported(IdentityKeyAlgorithm.ML_DSA_65, emptyProvider))

        val es256Rejected = runCatching {
            JcaMlDsaIdentityKeyProvider.createEphemeral(IdentityKeyAlgorithm.ES256, TestMlDsaProvider())
        }.exceptionOrNull()
        assertTrue(es256Rejected is IllegalArgumentException)

        val unsupportedThrown = runCatching {
            JcaMlDsaIdentityKeyProvider.createEphemeral(IdentityKeyAlgorithm.ML_DSA_65, emptyProvider)
        }.exceptionOrNull()
        assertTrue(unsupportedThrown is UnsupportedOperationException)
    }
}
