package dev.coval.core.transport

import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.NoSuchAlgorithmException
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.spec.AlgorithmParameterSpec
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
 * (JDK 24+ / Android 17+ or pluggable JCA providers), symmetric with Windows `NetMlKem768Provider`
 * (#133 Phase B/C, #173). Compiles cleanly on `minSdk = 31` / JDK 17 via runtime reflection and
 * fails closed with [UnsupportedOperationException] when ML-KEM-768 is unavailable.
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
        if (kp.publicKey.isEmpty() || kp.privateKey.isEmpty()) {
            kp.privateKey.fill(0)
            throw IllegalStateException("ML-KEM-768 backend returned an empty key pair.")
        }
        return kp
    }

    override fun encapsulate(peerPublicKey: ByteArray): QuickPairPqcEncapsulation {
        ensureAvailable()
        require(peerPublicKey.isNotEmpty()) { "ML-KEM-768 peerPublicKey must not be empty." }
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
        require(privateKey.isNotEmpty()) { "ML-KEM-768 privateKey must not be empty." }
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
        const val CIPHERTEXT_BYTES = 1088
        const val SHARED_SECRET_BYTES = 32

        fun isSupported(provider: Provider? = null): Boolean =
            ReflectiveJcaMlKem768Backend(provider).isAvailable()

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
        val pub = kp.public.encoded?.copyOf()
            ?: throw IllegalStateException("ML-KEM-768 public key has no encoded form.")
        val priv = kp.private.encoded?.copyOf()
            ?: throw IllegalStateException("ML-KEM-768 private key has no encoded form.")
        return QuickPairPqcKeyPair(publicKey = pub, privateKey = priv)
    }

    override fun encapsulate(peerPublicKey: ByteArray): QuickPairPqcEncapsulation {
        val kf = resolveKeyFactory()
        val pub: PublicKey = kf.generatePublic(X509EncodedKeySpec(peerPublicKey))
        val kem = resolveKemInstance()
        val newEncapsulator = kem.javaClass.getMethod("newEncapsulator", PublicKey::class.java)
        val encapsulator = newEncapsulator.invoke(kem, pub)
        val encapsulateMethod = encapsulator.javaClass.getMethod("encapsulate")
        val encapsulated = encapsulateMethod.invoke(encapsulator)
        val ct = encapsulated.javaClass.getMethod("encapsulation").invoke(encapsulated) as ByteArray
        val key = encapsulated.javaClass.getMethod("key").invoke(encapsulated) as SecretKey
        val ss = key.encoded?.copyOf()
            ?: throw IllegalStateException("ML-KEM-768 encapsulated SecretKey is not extractable.")
        return QuickPairPqcEncapsulation(ciphertext = ct.copyOf(), sharedSecret = ss)
    }

    override fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray {
        val kf = resolveKeyFactory()
        val priv: PrivateKey = kf.generatePrivate(PKCS8EncodedKeySpec(privateKey))
        val kem = resolveKemInstance()
        val newDecapsulator = kem.javaClass.getMethod("newDecapsulator", PrivateKey::class.java)
        val decapsulator = newDecapsulator.invoke(kem, priv)
        val decapsulateMethod = decapsulator.javaClass.getMethod("decapsulate", ByteArray::class.java)
        val key = decapsulateMethod.invoke(decapsulator, ciphertext) as SecretKey
        return key.encoded?.copyOf()
            ?: throw IllegalStateException("ML-KEM-768 decapsulated SecretKey is not extractable.")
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
        } catch (_: Exception) {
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
