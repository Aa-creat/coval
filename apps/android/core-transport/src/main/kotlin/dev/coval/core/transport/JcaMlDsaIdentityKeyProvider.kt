package dev.coval.core.transport

import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.NoSuchAlgorithmException
import java.security.Provider
import java.security.Signature
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.X509EncodedKeySpec

/**
 * Post-quantum FIPS 204 ML-DSA (ML-DSA-65 / ML-DSA-87) [IdentityKeyProvider] backed by standard JCA
 * (`KeyPairGenerator` / `Signature` / `KeyFactory`), symmetric with Windows `NetMlDsaIdentityKeyProvider`
 * (#133 Phase C). Supports Android 17+ Keystore, JDK 24+, and pluggable JCA providers without breaking
 * `minSdk = 31` compilation or silently downgrading to ECC.
 */
class JcaMlDsaIdentityKeyProvider private constructor(
    override val algorithm: IdentityKeyAlgorithm,
    private val keyPair: KeyPair,
    private val provider: Provider?,
) : IdentityKeyProvider {

    private val spkiDer: ByteArray = keyPair.public.encoded?.copyOf()
        ?: throw IllegalArgumentException("ML-DSA public key has no SPKI encoding.")

    init {
        require(spkiDer.isNotEmpty()) { "ML-DSA SPKI encoding must not be empty." }
    }

    override val deviceId: String = IdentityKeyAlgorithm.computeDeviceId(spkiDer)

    override fun exportSubjectPublicKeyInfo(): ByteArray = spkiDer.copyOf()

    override fun signData(data: ByteArray): ByteArray {
        val signer = resolveSignature(algorithm, provider)
        signer.initSign(keyPair.private)
        signer.update(data)
        val sig = signer.sign()
        check(sig.isNotEmpty() && sig.size <= algorithm.maxSignatureBytes) {
            "Unexpected ML-DSA signature length ${sig.size} for ${algorithm.wireName}."
        }
        return sig
    }

    override fun verifyData(data: ByteArray, signature: ByteArray): Boolean {
        if (signature.isEmpty() || signature.size > algorithm.maxSignatureBytes) return false
        return try {
            val verifier = resolveSignature(algorithm, provider)
            verifier.initVerify(keyPair.public)
            verifier.update(data)
            verifier.verify(signature)
        } catch (_: Exception) {
            false
        }
    }

    companion object {
        private const val FAMILY_ALGORITHM = "ML-DSA"

        fun isSupported(
            algorithm: IdentityKeyAlgorithm = IdentityKeyAlgorithm.ML_DSA_65,
            provider: Provider? = null,
        ): Boolean {
            if (!algorithm.isPostQuantum) return false
            return try {
                resolveKeyPairGenerator(algorithm, provider)
                resolveSignature(algorithm, provider)
                resolveKeyFactory(algorithm, provider)
                true
            } catch (_: Exception) {
                false
            }
        }

        fun createEphemeral(
            algorithm: IdentityKeyAlgorithm = IdentityKeyAlgorithm.ML_DSA_65,
            provider: Provider? = null,
        ): JcaMlDsaIdentityKeyProvider {
            requireMlDsa(algorithm)
            val kpg = try {
                resolveKeyPairGenerator(algorithm, provider)
            } catch (ex: Exception) {
                throw UnsupportedOperationException(
                    "${algorithm.wireName} is not supported by the active JCA provider.",
                    ex,
                )
            }
            val kp = kpg.generateKeyPair()
            return JcaMlDsaIdentityKeyProvider(algorithm, kp, provider)
        }

        fun fromKeyPair(
            algorithm: IdentityKeyAlgorithm,
            keyPair: KeyPair,
            provider: Provider? = null,
        ): JcaMlDsaIdentityKeyProvider {
            requireMlDsa(algorithm)
            return JcaMlDsaIdentityKeyProvider(algorithm, keyPair, provider)
        }

        fun verifyWithSpki(
            algorithm: IdentityKeyAlgorithm,
            spkiDer: ByteArray,
            data: ByteArray,
            signature: ByteArray,
            provider: Provider? = null,
        ): Boolean {
            if (!algorithm.isPostQuantum) return false
            if (spkiDer.isEmpty() || signature.isEmpty() || signature.size > algorithm.maxSignatureBytes) {
                return false
            }
            return try {
                val kf = resolveKeyFactory(algorithm, provider)
                val pub = kf.generatePublic(X509EncodedKeySpec(spkiDer))
                val verifier = resolveSignature(algorithm, provider)
                verifier.initVerify(pub)
                verifier.update(data)
                verifier.verify(signature)
            } catch (_: Exception) {
                false
            }
        }

        /**
         * Returns an [IdentitySignatureVerifier] for [IdentityRotationCodec.verify] supporting
         * ML-DSA-65 and ML-DSA-87 rotation endorsements and new-key PoP signatures.
         */
        fun createRotationVerifier(provider: Provider? = null): IdentitySignatureVerifier =
            IdentitySignatureVerifier { alg, spkiDer, message, signature ->
                val parsed = IdentityKeyAlgorithm.fromWireName(alg)
                if (parsed == null || !parsed.isPostQuantum) {
                    false
                } else {
                    verifyWithSpki(parsed, spkiDer, message, signature, provider)
                }
            }

        private fun requireMlDsa(algorithm: IdentityKeyAlgorithm) {
            require(algorithm.isPostQuantum) {
                "Unsupported ML-DSA algorithm: ${algorithm.wireName}."
            }
        }

        private fun resolveKeyPairGenerator(
            algorithm: IdentityKeyAlgorithm,
            provider: Provider?,
        ): KeyPairGenerator {
            try {
                return if (provider != null) {
                    KeyPairGenerator.getInstance(algorithm.wireName, provider)
                } else {
                    KeyPairGenerator.getInstance(algorithm.wireName)
                }
            } catch (_: NoSuchAlgorithmException) {
                val kpg = if (provider != null) {
                    KeyPairGenerator.getInstance(FAMILY_ALGORITHM, provider)
                } else {
                    KeyPairGenerator.getInstance(FAMILY_ALGORITHM)
                }
                val spec = createNamedParameterSpecOrNull(algorithm.wireName)
                    ?: throw UnsupportedOperationException(
                        "NamedParameterSpec unavailable for parameterized ${algorithm.wireName}.",
                    )
                kpg.initialize(spec)
                return kpg
            }
        }

        private fun resolveSignature(
            algorithm: IdentityKeyAlgorithm,
            provider: Provider?,
        ): Signature {
            return try {
                if (provider != null) {
                    Signature.getInstance(algorithm.wireName, provider)
                } else {
                    Signature.getInstance(algorithm.wireName)
                }
            } catch (_: NoSuchAlgorithmException) {
                if (provider != null) {
                    Signature.getInstance(FAMILY_ALGORITHM, provider)
                } else {
                    Signature.getInstance(FAMILY_ALGORITHM)
                }
            }
        }

        private fun resolveKeyFactory(
            algorithm: IdentityKeyAlgorithm,
            provider: Provider?,
        ): KeyFactory {
            return try {
                if (provider != null) {
                    KeyFactory.getInstance(algorithm.wireName, provider)
                } else {
                    KeyFactory.getInstance(algorithm.wireName)
                }
            } catch (_: NoSuchAlgorithmException) {
                if (provider != null) {
                    KeyFactory.getInstance(FAMILY_ALGORITHM, provider)
                } else {
                    KeyFactory.getInstance(FAMILY_ALGORITHM)
                }
            }
        }

        private fun createNamedParameterSpecOrNull(name: String): AlgorithmParameterSpec? =
            try {
                val clazz = Class.forName("java.security.spec.NamedParameterSpec")
                val ctor = clazz.getConstructor(String::class.java)
                ctor.newInstance(name) as AlgorithmParameterSpec
            } catch (_: Exception) {
                null
            }
    }
}
