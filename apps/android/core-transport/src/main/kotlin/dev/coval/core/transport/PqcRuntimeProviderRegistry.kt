package dev.coval.core.transport

import java.security.Provider

/**
 * Runtime post-quantum cryptography support snapshot probed from the local JCA/Android runtime
 * (#133, #173).
 */
data class PqcRuntimeSupport(
    val mlDsaSupported: Boolean,
    val mlKem768Supported: Boolean,
) {
    val anyPqcSupported: Boolean
        get() = mlDsaSupported || mlKem768Supported
}

/**
 * Runtime provider registry connecting [JcaMlDsaIdentityKeyProvider], [JcaMlKem768Provider],
 * [CryptoCapabilitiesCodec], [X25519QuickPairKeyExchange], and [IdentityRotationCodec] (#133, #173).
 * Symmetric with Windows `PqcRuntimeProviderRegistry.cs`.
 */
class PqcRuntimeProviderRegistry(
    private val provider: Provider? = null,
    private val mlDsaProbe: () -> Boolean = {
        JcaMlDsaIdentityKeyProvider.isSupported(IdentityKeyAlgorithm.ML_DSA_65, provider) &&
            JcaMlDsaIdentityKeyProvider.isSupported(IdentityKeyAlgorithm.ML_DSA_87, provider)
    },
    private val mlKem768Probe: () -> Boolean = {
        JcaMlKem768Provider.isSupported(provider)
    },
    private val mlKemFactory: () -> QuickPairPqcKemProvider = {
        JcaMlKem768Provider(provider)
    },
    private val mlDsaFactory: (IdentityKeyAlgorithm) -> IdentityKeyProvider = { alg ->
        JcaMlDsaIdentityKeyProvider.createEphemeral(alg, provider)
    },
    private val mlDsaVerifier: (IdentityKeyAlgorithm, ByteArray, ByteArray, ByteArray) -> Boolean = { alg, spkiDer, message, signature ->
        JcaMlDsaIdentityKeyProvider.verifyWithSpki(alg, spkiDer, message, signature, provider)
    },
) {
    fun probeSupport(): PqcRuntimeSupport = PqcRuntimeSupport(
        mlDsaSupported = mlDsaProbe(),
        mlKem768Supported = mlKem768Probe(),
    )

    /**
     * Builds the local [CryptoCapabilities] payload accurately reflecting the runtime's actual
     * ML-DSA and ML-KEM-768 availability while always preserving classical fallbacks.
     */
    fun buildLocalCapabilities(): CryptoCapabilities {
        val support = probeSupport()
        val identityAlgs = if (support.mlDsaSupported) {
            listOf(
                CryptoCapabilitiesCodec.IDENTITY_ML_DSA_87,
                CryptoCapabilitiesCodec.IDENTITY_ML_DSA_65,
                CryptoCapabilitiesCodec.IDENTITY_ES256,
            )
        } else {
            listOf(CryptoCapabilitiesCodec.IDENTITY_ES256)
        }

        val kemSuites = if (support.mlKem768Supported) {
            listOf(
                CryptoCapabilitiesCodec.KEM_X25519_MLKEM768,
                CryptoCapabilitiesCodec.KEM_P256_MLKEM768,
                CryptoCapabilitiesCodec.KEM_X25519,
                CryptoCapabilitiesCodec.KEM_P256,
            )
        } else {
            listOf(
                CryptoCapabilitiesCodec.KEM_X25519,
                CryptoCapabilitiesCodec.KEM_P256,
            )
        }

        return CryptoCapabilities(
            protocolVersion = CryptoCapabilitiesCodec.CURRENT_PROTOCOL_VERSION,
            identityAlgs = identityAlgs,
            kemSuites = kemSuites,
        )
    }

    /**
     * Returns the ordered quick-pair key-exchange algorithms supported by this device.
     */
    fun buildQuickPairSupportedAlgorithms(): List<String> =
        if (mlKem768Probe()) {
            listOf(QuickPairKeyDerivation.ALG_X25519_ML_KEM_768, QuickPairKeyDerivation.ALG_X25519)
        } else {
            listOf(QuickPairKeyDerivation.ALG_X25519)
        }

    /**
     * Creates an ephemeral [IdentityKeyProvider]. Fails closed with [UnsupportedOperationException]
     * if a post-quantum algorithm is explicitly requested on a runtime without ML-DSA support;
     * gracefully falls back to `ES256` when [requested] is `null`. When auto-selecting PQC
     * ([preferPqcWhenAuto] is `true`), intentionally defaults to `ML_DSA_65` (NIST Category 3)
     * to minimize key/signature overhead on mobile and Edge handshakes while
     * [buildLocalCapabilities] still advertises `ML-DSA-87` first for peers that explicitly
     * negotiate Category 5 (symmetric with Windows `PqcRuntimeProviderRegistry.cs`).
     */
    fun createIdentityProvider(
        requested: IdentityKeyAlgorithm? = null,
        preferPqcWhenAuto: Boolean = false,
    ): IdentityKeyProvider {
        if (requested == null) {
            return if (preferPqcWhenAuto && mlDsaProbe()) {
                // Intentionally default auto-provisioning to ML-DSA-65 (smaller key/signature footprint);
                // callers needing NIST Category 5 request IdentityKeyAlgorithm.ML_DSA_87 explicitly.
                mlDsaFactory(IdentityKeyAlgorithm.ML_DSA_65)
            } else {
                EcdsaP256IdentityKeyProvider.createEphemeral()
            }
        }

        return when (requested) {
            IdentityKeyAlgorithm.ES256 -> EcdsaP256IdentityKeyProvider.createEphemeral()
            IdentityKeyAlgorithm.ML_DSA_65,
            IdentityKeyAlgorithm.ML_DSA_87,
            -> createMlDsaOrThrow(requested)
        }
    }

    fun tryCreateQuickPairPqcKem(): QuickPairPqcKemProvider? =
        if (mlKem768Probe()) mlKemFactory() else null

    fun createQuickPairKeyExchange(): X25519QuickPairKeyExchange =
        X25519QuickPairKeyExchange(tryCreateQuickPairPqcKem())

    /**
     * Returns an [IdentitySignatureVerifier] for [IdentityRotationCodec] and
     * [IdentityRotationCoordinator] that verifies ML-DSA-65/87 signatures when supported and
     * fails closed otherwise (classical `ES256` is verified natively by [IdentityRotationCodec]).
     */
    fun createRotationVerifier(): IdentitySignatureVerifier =
        IdentitySignatureVerifier { alg, spkiDer, message, signature ->
            val parsedAlg = IdentityKeyAlgorithm.fromWireName(alg)
            if (parsedAlg == IdentityKeyAlgorithm.ML_DSA_65 || parsedAlg == IdentityKeyAlgorithm.ML_DSA_87) {
                if (!mlDsaProbe()) {
                    false
                } else {
                    mlDsaVerifier(parsedAlg, spkiDer, message, signature)
                }
            } else {
                false
            }
        }

    private fun createMlDsaOrThrow(alg: IdentityKeyAlgorithm): IdentityKeyProvider {
        if (!mlDsaProbe()) {
            throw UnsupportedOperationException(
                "Identity key algorithm '${alg.wireName}' is not supported on this runtime.",
            )
        }
        return mlDsaFactory(alg)
    }

    companion object {
        val default: PqcRuntimeProviderRegistry = PqcRuntimeProviderRegistry()
    }
}
