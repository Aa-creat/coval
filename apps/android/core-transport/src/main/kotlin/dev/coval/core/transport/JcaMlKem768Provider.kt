package dev.coval.core.transport

import java.lang.reflect.InvocationTargetException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.NoSuchAlgorithmException
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.InvalidKeySpecException
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.SecretKey

internal interface MlKem768RuntimeBackend {
    fun isAvailable(): Boolean
    fun generateKeyPair(): QuickPairPqcKeyPair
    fun encapsulate(peerPublicKey: ByteArray): QuickPairPqcEncapsulation
    fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray
}

/**
 * Post-quantum FIPS 203 ML-KEM-768 [QuickPairPqcKemProvider] backed by standard JCA `javax.crypto.KEM`
 * (JDK 24+ / Android 17+ or pluggable JCA providers), wire-compatible with Windows
 * `NetMlKem768Provider` (#133 Phase B/C, #173) using raw FIPS 203 encapsulation (1184 B) and
 * decapsulation (2400 B) keys. Compiles cleanly on `minSdk = 31` / JDK 17 via runtime reflection
 * and fails closed with [UnsupportedOperationException] when ML-KEM-768 is unavailable.
 */
class JcaMlKem768Provider internal constructor(
    private val backend: MlKem768RuntimeBackend,
) : QuickPairPqcKemProvider {

    constructor(provider: Provider? = null) : this(ReflectiveJcaMlKem768Backend(provider))

    val isSupported: Boolean
        get() = backend.isAvailable()

    override fun generateKeyPair(): QuickPairPqcKeyPair {
        ensureAvailable()
        val kp = backend.generateKeyPair()
        if (kp.publicKey.size != ENCAPSULATION_KEY_BYTES || kp.privateKey.size != DECAPSULATION_KEY_BYTES) {
            kp.privateKey.fill(0)
            throw IllegalStateException(
                "ML-KEM-768 backend returned invalid key lengths " +
                    "(ek=${kp.publicKey.size}, dk=${kp.privateKey.size}).",
            )
        }
        return kp
    }

    override fun encapsulate(peerPublicKey: ByteArray): QuickPairPqcEncapsulation {
        ensureAvailable()
        require(peerPublicKey.size == ENCAPSULATION_KEY_BYTES) {
            "ML-KEM-768 encapsulation key must be $ENCAPSULATION_KEY_BYTES bytes, got ${peerPublicKey.size}."
        }
        val encap = backend.encapsulate(peerPublicKey)
        if (encap.ciphertext.size != CIPHERTEXT_BYTES ||
            encap.sharedSecret.size != SHARED_SECRET_BYTES ||
            isAllZero(encap.sharedSecret)
        ) {
            encap.sharedSecret.fill(0)
            throw IllegalStateException(
                "ML-KEM-768 encapsulate returned invalid lengths " +
                    "(ct=${encap.ciphertext.size}, ss=${encap.sharedSecret.size}).",
            )
        }
        return encap
    }

    override fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray {
        ensureAvailable()
        require(privateKey.size == DECAPSULATION_KEY_BYTES) {
            "ML-KEM-768 decapsulation key must be $DECAPSULATION_KEY_BYTES bytes, got ${privateKey.size}."
        }
        require(ciphertext.size == CIPHERTEXT_BYTES) {
            "ML-KEM-768 ciphertext must be $CIPHERTEXT_BYTES bytes, got ${ciphertext.size}."
        }
        val secret = backend.decapsulate(privateKey, ciphertext)
        if (secret.size != SHARED_SECRET_BYTES || isAllZero(secret)) {
            secret.fill(0)
            throw IllegalStateException("ML-KEM-768 decapsulate returned an invalid shared secret.")
        }
        return secret
    }

    private fun ensureAvailable() {
        if (!backend.isAvailable()) {
            throw UnsupportedOperationException(
                "ML-KEM-768 is not supported on this runtime; refusing silent downgrade.",
            )
        }
    }

    companion object {
        const val ALGORITHM_NAME = "ML-KEM-768"
        const val FAMILY_ALGORITHM = "ML-KEM"
        const val ENCAPSULATION_KEY_BYTES = 1184
        const val DECAPSULATION_KEY_BYTES = 2400
        const val CIPHERTEXT_BYTES = 1088
        const val SHARED_SECRET_BYTES = 32

        // RFC 9935 / FIPS 203 id-alg-ml-kem-768 (2.16.840.1.101.3.4.4.2)
        // X.509 SPKI header (22 B): SEQUENCE(1202) { SEQUENCE(11) { OID }, BIT STRING(1185, 0 unused) }
        private val SPKI_PREFIX_ML_KEM_768 = byteArrayOf(
            0x30, 0x82.toByte(), 0x04, 0xB2.toByte(),
            0x30, 0x0B,
            0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
            0x03, 0x82.toByte(), 0x04, 0xA1.toByte(), 0x00,
        )

        // PKCS#8 PrivateKeyInfo header for expandedKey (28 B):
        // SEQUENCE(2424) { version=0, AlgorithmIdentifier, OCTET STRING(2404) { OCTET STRING(2400) } }
        private val PKCS8_EXPANDED_PREFIX_ML_KEM_768 = byteArrayOf(
            0x30, 0x82.toByte(), 0x09, 0x78,
            0x02, 0x01, 0x00,
            0x30, 0x0B,
            0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
            0x04, 0x82.toByte(), 0x09, 0x64,
            0x04, 0x82.toByte(), 0x09, 0x60,
        )

        // Fallback PKCS#8 PrivateKeyInfo header wrapping bare OCTET STRING(2400) (24 B)
        private val PKCS8_BARE_PREFIX_ML_KEM_768 = byteArrayOf(
            0x30, 0x82.toByte(), 0x09, 0x74,
            0x02, 0x01, 0x00,
            0x30, 0x0B,
            0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
            0x04, 0x82.toByte(), 0x09, 0x60,
        )

        private val OID_ML_KEM_768_TLV = byteArrayOf(
            0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
        )

        fun isSupported(provider: Provider? = null): Boolean =
            ReflectiveJcaMlKem768Backend(provider).isAvailable()

        internal fun wrapRawPublicKeyAsSpki(rawPublicKey: ByteArray): ByteArray {
            require(rawPublicKey.size == ENCAPSULATION_KEY_BYTES) {
                "ML-KEM-768 encapsulation key must be $ENCAPSULATION_KEY_BYTES bytes, got ${rawPublicKey.size}."
            }
            return SPKI_PREFIX_ML_KEM_768 + rawPublicKey
        }

        internal fun unwrapRawPublicKeyFromSpki(encoded: ByteArray): ByteArray {
            if (encoded.size == ENCAPSULATION_KEY_BYTES) {
                return encoded.copyOf()
            }
            if (encoded.size == SPKI_PREFIX_ML_KEM_768.size + ENCAPSULATION_KEY_BYTES &&
                encoded.copyOfRange(0, SPKI_PREFIX_ML_KEM_768.size).contentEquals(SPKI_PREFIX_ML_KEM_768)
            ) {
                return encoded.copyOfRange(SPKI_PREFIX_ML_KEM_768.size, encoded.size)
            }
            throw IllegalStateException(
                "Unsupported ML-KEM-768 public key encoding (${encoded.size} bytes).",
            )
        }

        internal fun wrapRawPrivateKeyAsPkcs8(rawPrivateKey: ByteArray, bareOctetString: Boolean = false): ByteArray {
            require(rawPrivateKey.size == DECAPSULATION_KEY_BYTES) {
                "ML-KEM-768 decapsulation key must be $DECAPSULATION_KEY_BYTES bytes, got ${rawPrivateKey.size}."
            }
            val prefix = if (bareOctetString) PKCS8_BARE_PREFIX_ML_KEM_768 else PKCS8_EXPANDED_PREFIX_ML_KEM_768
            return prefix + rawPrivateKey
        }

        internal fun unwrapRawPrivateKeyFromPkcs8(encoded: ByteArray): ByteArray {
            if (encoded.size == DECAPSULATION_KEY_BYTES) {
                return encoded.copyOf()
            }
            if (encoded.size == PKCS8_EXPANDED_PREFIX_ML_KEM_768.size + DECAPSULATION_KEY_BYTES &&
                encoded.copyOfRange(0, PKCS8_EXPANDED_PREFIX_ML_KEM_768.size)
                    .contentEquals(PKCS8_EXPANDED_PREFIX_ML_KEM_768)
            ) {
                return encoded.copyOfRange(PKCS8_EXPANDED_PREFIX_ML_KEM_768.size, encoded.size)
            }
            if (encoded.size == PKCS8_BARE_PREFIX_ML_KEM_768.size + DECAPSULATION_KEY_BYTES &&
                encoded.copyOfRange(0, PKCS8_BARE_PREFIX_ML_KEM_768.size)
                    .contentEquals(PKCS8_BARE_PREFIX_ML_KEM_768)
            ) {
                return encoded.copyOfRange(PKCS8_BARE_PREFIX_ML_KEM_768.size, encoded.size)
            }
            // RFC 9935 `both` CHOICE: SEQUENCE { seed OCTET STRING(64), expandedKey OCTET STRING(2400) }
            // Verify OID matches ML-KEM-768 and extract trailing 2400-byte expandedKey OCTET STRING.
            val expandedMarker = byteArrayOf(0x04, 0x82.toByte(), 0x09, 0x60)
            if (containsSubarray(encoded, OID_ML_KEM_768_TLV) &&
                encoded.size >= expandedMarker.size + DECAPSULATION_KEY_BYTES
            ) {
                val markerStart = encoded.size - DECAPSULATION_KEY_BYTES - expandedMarker.size
                if (encoded.copyOfRange(markerStart, markerStart + expandedMarker.size)
                        .contentEquals(expandedMarker)
                ) {
                    return encoded.copyOfRange(encoded.size - DECAPSULATION_KEY_BYTES, encoded.size)
                }
            }
            throw IllegalStateException(
                "Unsupported ML-KEM-768 private key encoding (${encoded.size} bytes); expected 2400-byte expanded key.",
            )
        }

        private fun containsSubarray(haystack: ByteArray, needle: ByteArray): Boolean {
            if (needle.isEmpty() || haystack.size < needle.size) return false
            for (i in 0..(haystack.size - needle.size)) {
                var matched = true
                for (j in needle.indices) {
                    if (haystack[i + j] != needle[j]) {
                        matched = false
                        break
                    }
                }
                if (matched) return true
            }
            return false
        }

        private fun isAllZero(bytes: ByteArray): Boolean {
            var acc = 0
            for (b in bytes) {
                acc = acc or (b.toInt() and 0xFF)
            }
            return acc == 0
        }
    }
}

private class ReflectiveJcaMlKem768Backend(
    private val provider: Provider?,
) : MlKem768RuntimeBackend {

    override fun isAvailable(): Boolean =
        try {
            resolveKemInstance()
            resolveKeyPairGenerator()
            resolveKeyFactory()
            true
        } catch (_: Throwable) {
            false
        }

    override fun generateKeyPair(): QuickPairPqcKeyPair {
        val kpg = resolveKeyPairGenerator()
        val kp = kpg.generateKeyPair()
        val pubEncoded = kp.public.encoded
            ?: throw IllegalStateException("ML-KEM-768 public key has no encoded form.")
        val privEncoded = kp.private.encoded
            ?: throw IllegalStateException("ML-KEM-768 private key has no encoded form.")
        return try {
            val rawPub = JcaMlKem768Provider.unwrapRawPublicKeyFromSpki(pubEncoded)
            val rawPriv = JcaMlKem768Provider.unwrapRawPrivateKeyFromPkcs8(privEncoded)
            QuickPairPqcKeyPair(publicKey = rawPub, privateKey = rawPriv)
        } finally {
            privEncoded.fill(0)
        }
    }

    override fun encapsulate(peerPublicKey: ByteArray): QuickPairPqcEncapsulation {
        val kf = resolveKeyFactory()
        val spki = JcaMlKem768Provider.wrapRawPublicKeyAsSpki(peerPublicKey)
        val pub: PublicKey = kf.generatePublic(X509EncodedKeySpec(spki))
        val kem = resolveKemInstance()
        val newEncapsulator = kem.javaClass.getMethod("newEncapsulator", PublicKey::class.java)
        val encapsulator = newEncapsulator.invoke(kem, pub)
        val encapsulateMethod = encapsulator.javaClass.getMethod("encapsulate")
        val encapsulated = encapsulateMethod.invoke(encapsulator)
        val ct = encapsulated.javaClass.getMethod("encapsulation").invoke(encapsulated) as ByteArray
        val key = encapsulated.javaClass.getMethod("key").invoke(encapsulated) as SecretKey
        val encoded = key.encoded
            ?: throw IllegalStateException("ML-KEM-768 encapsulated SecretKey is not extractable.")
        return try {
            QuickPairPqcEncapsulation(ciphertext = ct.copyOf(), sharedSecret = encoded.copyOf())
        } finally {
            encoded.fill(0)
        }
    }

    override fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray {
        val kf = resolveKeyFactory()
        val priv = importPrivateKey(kf, privateKey)
        val kem = resolveKemInstance()
        val newDecapsulator = kem.javaClass.getMethod("newDecapsulator", PrivateKey::class.java)
        val decapsulator = newDecapsulator.invoke(kem, priv)
        val decapsulateMethod = decapsulator.javaClass.getMethod("decapsulate", ByteArray::class.java)
        val key = decapsulateMethod.invoke(decapsulator, ciphertext) as SecretKey
        val encoded = key.encoded
            ?: throw IllegalStateException("ML-KEM-768 decapsulated SecretKey is not extractable.")
        return try {
            encoded.copyOf()
        } finally {
            encoded.fill(0)
        }
    }

    private fun importPrivateKey(kf: KeyFactory, rawPrivateKey: ByteArray): PrivateKey {
        val expandedPkcs8 = JcaMlKem768Provider.wrapRawPrivateKeyAsPkcs8(rawPrivateKey, bareOctetString = false)
        try {
            return kf.generatePrivate(PKCS8EncodedKeySpec(expandedPkcs8))
        } catch (_: InvalidKeySpecException) {
            val barePkcs8 = JcaMlKem768Provider.wrapRawPrivateKeyAsPkcs8(rawPrivateKey, bareOctetString = true)
            try {
                return kf.generatePrivate(PKCS8EncodedKeySpec(barePkcs8))
            } finally {
                barePkcs8.fill(0)
            }
        } finally {
            expandedPkcs8.fill(0)
        }
    }

    private fun resolveKemInstance(): Any {
        val kemClass = Class.forName("javax.crypto.KEM")
        val getInstance = if (provider != null) {
            kemClass.getMethod("getInstance", String::class.java, Provider::class.java)
        } else {
            kemClass.getMethod("getInstance", String::class.java)
        }
        return try {
            if (provider != null) {
                getInstance.invoke(null, JcaMlKem768Provider.ALGORITHM_NAME, provider)
            } else {
                getInstance.invoke(null, JcaMlKem768Provider.ALGORITHM_NAME)
            }
        } catch (ex: InvocationTargetException) {
            if (ex.cause !is NoSuchAlgorithmException) throw ex
            if (provider != null) {
                getInstance.invoke(null, JcaMlKem768Provider.FAMILY_ALGORITHM, provider)
            } else {
                getInstance.invoke(null, JcaMlKem768Provider.FAMILY_ALGORITHM)
            }
        } catch (_: NoSuchAlgorithmException) {
            if (provider != null) {
                getInstance.invoke(null, JcaMlKem768Provider.FAMILY_ALGORITHM, provider)
            } else {
                getInstance.invoke(null, JcaMlKem768Provider.FAMILY_ALGORITHM)
            }
        }
    }

    private fun resolveKeyPairGenerator(): KeyPairGenerator {
        return try {
            if (provider != null) {
                KeyPairGenerator.getInstance(JcaMlKem768Provider.ALGORITHM_NAME, provider)
            } else {
                KeyPairGenerator.getInstance(JcaMlKem768Provider.ALGORITHM_NAME)
            }
        } catch (_: NoSuchAlgorithmException) {
            val kpg = if (provider != null) {
                KeyPairGenerator.getInstance(JcaMlKem768Provider.FAMILY_ALGORITHM, provider)
            } else {
                KeyPairGenerator.getInstance(JcaMlKem768Provider.FAMILY_ALGORITHM)
            }
            val specClass = Class.forName("java.security.spec.NamedParameterSpec")
            val spec = specClass.getConstructor(String::class.java)
                .newInstance(JcaMlKem768Provider.ALGORITHM_NAME) as AlgorithmParameterSpec
            kpg.initialize(spec)
            kpg
        }
    }

    private fun resolveKeyFactory(): KeyFactory {
        return try {
            if (provider != null) {
                KeyFactory.getInstance(JcaMlKem768Provider.ALGORITHM_NAME, provider)
            } else {
                KeyFactory.getInstance(JcaMlKem768Provider.ALGORITHM_NAME)
            }
        } catch (_: NoSuchAlgorithmException) {
            if (provider != null) {
                KeyFactory.getInstance(JcaMlKem768Provider.FAMILY_ALGORITHM, provider)
            } else {
                KeyFactory.getInstance(JcaMlKem768Provider.FAMILY_ALGORITHM)
            }
        }
    }
}
