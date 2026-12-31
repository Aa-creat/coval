package dev.coval.core.transport

import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.NoSuchAlgorithmException
import java.security.Provider
import java.security.PublicKey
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
        require(matchesExpectedAlgorithm(keyPair.public, spkiDer, algorithm)) {
            "Public key parameter set does not match requested ${algorithm.wireName}."
        }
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

        // NIST FIPS 204 / RFC 9881 OIDs:
        // id-ml-dsa-65 = 2.16.840.1.101.3.4.3.18
        // id-ml-dsa-87 = 2.16.840.1.101.3.4.3.19
        private val OID_ML_DSA_65 = byteArrayOf(
            0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        )
        private val OID_ML_DSA_87 = byteArrayOf(
            0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        )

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
                if (!matchesExpectedAlgorithm(pub, spkiDer, algorithm)) {
                    return false
                }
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

        /**
         * Strictly verifies that the decoded [PublicKey] and its X.509 SPKI DER belong to the
         * exact requested ML-DSA parameter set (ML-DSA-65 vs ML-DSA-87). Under parameterized
         * family-name providers (`KeyFactory.getInstance("ML-DSA")` / `Signature.getInstance("ML-DSA")`),
         * this prevents cross-parameter-set verification bypasses.
         */
        internal fun matchesExpectedAlgorithm(
            publicKey: PublicKey,
            spkiDer: ByteArray,
            expected: IdentityKeyAlgorithm,
        ): Boolean {
            val expectedOid = when (expected) {
                IdentityKeyAlgorithm.ML_DSA_65 -> OID_ML_DSA_65
                IdentityKeyAlgorithm.ML_DSA_87 -> OID_ML_DSA_87
                else -> return false
            }

            // 1. If SPKI carries an ASN.1 AlgorithmIdentifier OID, it must match expectedOid exactly.
            val spkiOid = extractSpkiAlgorithmOid(spkiDer)
            if (spkiOid != null && !spkiOid.contentEquals(expectedOid)) {
                return false
            }
            val oidMatched = spkiOid != null

            // 2. If the JCA PublicKey exposes NamedParameterSpec via AsymmetricKey.getParams(), it must match.
            val paramName = extractNamedParameterSpecName(publicKey)
            if (paramName != null && !paramName.equals(expected.wireName, ignoreCase = true)) {
                return false
            }
            val paramMatched = paramName != null

            // 3. Validate publicKey.algorithm: exact wireName matches; family "ML-DSA" requires OID or params match.
            val keyAlg = publicKey.algorithm
            return when {
                keyAlg.equals(expected.wireName, ignoreCase = true) -> true
                keyAlg.equals(FAMILY_ALGORITHM, ignoreCase = true) -> oidMatched || paramMatched
                else -> false
            }
        }

        private fun extractNamedParameterSpecName(publicKey: PublicKey): String? =
            try {
                val params = publicKey.javaClass.getMethod("getParams").invoke(publicKey) ?: return null
                params.javaClass.getMethod("getName").invoke(params) as? String
            } catch (_: Exception) {
                null
            }

        private fun extractSpkiAlgorithmOid(spkiDer: ByteArray): ByteArray? {
            if (spkiDer.size < 6 || spkiDer[0] != 0x30.toByte()) return null
            val outer = readDerLength(spkiDer, 1) ?: return null
            val algIdPos = outer.nextOffset
            if (algIdPos >= spkiDer.size || spkiDer[algIdPos] != 0x30.toByte()) return null
            val algId = readDerLength(spkiDer, algIdPos + 1) ?: return null
            val oidPos = algId.nextOffset
            if (oidPos >= spkiDer.size || spkiDer[oidPos] != 0x06.toByte()) return null
            val oidLen = readDerLength(spkiDer, oidPos + 1) ?: return null
            val oidEnd = oidLen.nextOffset + oidLen.length
            if (oidLen.length <= 0 || oidEnd > spkiDer.size) return null
            return spkiDer.copyOfRange(oidLen.nextOffset, oidEnd)
        }

        private data class DerLength(val length: Int, val nextOffset: Int)

        private fun readDerLength(buf: ByteArray, offset: Int): DerLength? {
            if (offset >= buf.size) return null
            val first = buf[offset].toInt() and 0xFF
            if (first < 0x80) {
                return DerLength(first, offset + 1)
            }
            val numBytes = first and 0x7F
            if (numBytes == 0 || numBytes > 4 || offset + 1 + numBytes > buf.size) return null
            var len = 0
            for (i in 0 until numBytes) {
                len = (len shl 8) or (buf[offset + 1 + i].toInt() and 0xFF)
            }
            return DerLength(len, offset + 1 + numBytes)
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
