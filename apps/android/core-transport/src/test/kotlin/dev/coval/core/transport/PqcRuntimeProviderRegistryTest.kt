package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PqcRuntimeProviderRegistryTest {

    private class StubMlKem768 : QuickPairPqcKemProvider {
        override fun generateKeyPair(): QuickPairPqcKeyPair {
            val pk = ByteArray(1184).also { it[0] = 0x42 }
            val sk = ByteArray(2400).also { it[0] = 0x24 }
            return QuickPairPqcKeyPair(pk, sk)
        }

        override fun encapsulate(peerPublicKey: ByteArray): QuickPairPqcEncapsulation {
            val ct = ByteArray(1088).also { it[0] = 0x7A }
            val ss = ByteArray(32) { (it + 1).toByte() }
            return QuickPairPqcEncapsulation(ct, ss)
        }

        override fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray =
            ByteArray(32) { (it + 1).toByte() }
    }

    private class StubIdentityKeyProvider(
        override val algorithm: IdentityKeyAlgorithm,
    ) : IdentityKeyProvider {
        private val spki = ByteArray(32) { (it + 7).toByte() }
        override val deviceId: String = IdentityKeyAlgorithm.computeDeviceId(spki)
        override fun exportSubjectPublicKeyInfo(): ByteArray = spki.copyOf()
        override fun signData(data: ByteArray): ByteArray = ByteArray(16) { 0x5A }
        override fun verifyData(data: ByteArray, signature: ByteArray): Boolean = true
    }

    @Test
    fun buildLocalCapabilitiesReflectsProbedMlDsaAndMlKemSupport() {
        val fullPqc = PqcRuntimeProviderRegistry(
            mlDsaProbe = { true },
            mlKem768Probe = { true },
            mlKemFactory = { StubMlKem768() },
        )
        val pqcCaps = fullPqc.buildLocalCapabilities()
        assertEquals(
            listOf(
                CryptoCapabilitiesCodec.IDENTITY_ML_DSA_87,
                CryptoCapabilitiesCodec.IDENTITY_ML_DSA_65,
                CryptoCapabilitiesCodec.IDENTITY_ES256,
            ),
            pqcCaps.identityAlgs,
        )
        assertEquals(
            listOf(
                CryptoCapabilitiesCodec.KEM_X25519_MLKEM768,
                CryptoCapabilitiesCodec.KEM_P256_MLKEM768,
                CryptoCapabilitiesCodec.KEM_X25519,
                CryptoCapabilitiesCodec.KEM_P256,
            ),
            pqcCaps.kemSuites,
        )

        val classicalOnly = PqcRuntimeProviderRegistry(
            mlDsaProbe = { false },
            mlKem768Probe = { false },
        )
        val legacyCaps = classicalOnly.buildLocalCapabilities()
        assertEquals(listOf(CryptoCapabilitiesCodec.IDENTITY_ES256), legacyCaps.identityAlgs)
        assertEquals(
            listOf(CryptoCapabilitiesCodec.KEM_X25519, CryptoCapabilitiesCodec.KEM_P256),
            legacyCaps.kemSuites,
        )

        val fallbackResult = CryptoCapabilitiesCodec.negotiate(pqcCaps, legacyCaps)
        assertTrue(fallbackResult is CryptoNegotiationResult.Ok)
        val fallback = (fallbackResult as CryptoNegotiationResult.Ok).value
        assertEquals(CryptoCapabilitiesCodec.IDENTITY_ES256, fallback.identityAlg)
        assertEquals(CryptoCapabilitiesCodec.KEM_X25519, fallback.kemSuite)
        assertFalse(fallback.isHybridPqc)

        val hybridResult = CryptoCapabilitiesCodec.negotiate(pqcCaps, pqcCaps)
        assertTrue(hybridResult is CryptoNegotiationResult.Ok)
        val hybrid = (hybridResult as CryptoNegotiationResult.Ok).value
        assertEquals(CryptoCapabilitiesCodec.IDENTITY_ML_DSA_87, hybrid.identityAlg)
        assertEquals(CryptoCapabilitiesCodec.KEM_X25519_MLKEM768, hybrid.kemSuite)
        assertTrue(hybrid.isHybridPqc)

        // Asymmetric probe: ML-DSA only (no ML-KEM-768).
        val dsaOnly = PqcRuntimeProviderRegistry(
            mlDsaProbe = { true },
            mlKem768Probe = { false },
        )
        val dsaOnlySupport = dsaOnly.probeSupport()
        assertTrue(dsaOnlySupport.mlDsaSupported)
        assertFalse(dsaOnlySupport.mlKem768Supported)
        assertTrue(dsaOnlySupport.anyPqcSupported)
        val dsaOnlyCaps = dsaOnly.buildLocalCapabilities()
        assertEquals(
            listOf(
                CryptoCapabilitiesCodec.IDENTITY_ML_DSA_87,
                CryptoCapabilitiesCodec.IDENTITY_ML_DSA_65,
                CryptoCapabilitiesCodec.IDENTITY_ES256,
            ),
            dsaOnlyCaps.identityAlgs,
        )
        assertEquals(
            listOf(CryptoCapabilitiesCodec.KEM_X25519, CryptoCapabilitiesCodec.KEM_P256),
            dsaOnlyCaps.kemSuites,
        )

        // Asymmetric probe: ML-KEM-768 only (no ML-DSA).
        val kemOnly = PqcRuntimeProviderRegistry(
            mlDsaProbe = { false },
            mlKem768Probe = { true },
            mlKemFactory = { StubMlKem768() },
        )
        val kemOnlySupport = kemOnly.probeSupport()
        assertFalse(kemOnlySupport.mlDsaSupported)
        assertTrue(kemOnlySupport.mlKem768Supported)
        assertTrue(kemOnlySupport.anyPqcSupported)
        val kemOnlyCaps = kemOnly.buildLocalCapabilities()
        assertEquals(listOf(CryptoCapabilitiesCodec.IDENTITY_ES256), kemOnlyCaps.identityAlgs)
        assertEquals(
            listOf(
                CryptoCapabilitiesCodec.KEM_X25519_MLKEM768,
                CryptoCapabilitiesCodec.KEM_P256_MLKEM768,
                CryptoCapabilitiesCodec.KEM_X25519,
                CryptoCapabilitiesCodec.KEM_P256,
            ),
            kemOnlyCaps.kemSuites,
        )
    }

    @Test
    fun buildQuickPairSupportedAlgorithmsMatchesMlKemProbe() {
        val withKem = PqcRuntimeProviderRegistry(
            mlKem768Probe = { true },
            mlKemFactory = { StubMlKem768() },
        )
        assertEquals(
            listOf(QuickPairKeyDerivation.ALG_X25519_ML_KEM_768, QuickPairKeyDerivation.ALG_X25519),
            withKem.buildQuickPairSupportedAlgorithms(),
        )

        val withoutKem = PqcRuntimeProviderRegistry(mlKem768Probe = { false })
        assertEquals(
            listOf(QuickPairKeyDerivation.ALG_X25519),
            withoutKem.buildQuickPairSupportedAlgorithms(),
        )
    }

    @Test
    fun createIdentityProviderFallsBackToEs256WhenAutoAndFailsClosedWhenExplicitPqcUnsupported() {
        val noPqc = PqcRuntimeProviderRegistry(
            mlDsaProbe = { false },
            mlKem768Probe = { false },
        )

        val auto = noPqc.createIdentityProvider(requested = null, preferPqcWhenAuto = true)
        assertEquals(IdentityKeyAlgorithm.ES256, auto.algorithm)

        val explicitEs256 = noPqc.createIdentityProvider(IdentityKeyAlgorithm.ES256)
        assertEquals(IdentityKeyAlgorithm.ES256, explicitEs256.algorithm)

        var threw65 = false
        try {
            noPqc.createIdentityProvider(IdentityKeyAlgorithm.ML_DSA_65)
        } catch (_: UnsupportedOperationException) {
            threw65 = true
        }
        assertTrue(threw65)

        var threw87 = false
        try {
            noPqc.createIdentityProvider(IdentityKeyAlgorithm.ML_DSA_87)
        } catch (_: UnsupportedOperationException) {
            threw87 = true
        }
        assertTrue(threw87)

        // Positive mlDsaProbe branch: preferPqcWhenAuto = false keeps ES256;
        // preferPqcWhenAuto = true auto-provisions ML_DSA_65.
        val requestedAlgs = mutableListOf<IdentityKeyAlgorithm>()
        val withDsa = PqcRuntimeProviderRegistry(
            mlDsaProbe = { true },
            mlKem768Probe = { false },
            mlDsaFactory = { alg ->
                requestedAlgs.add(alg)
                StubIdentityKeyProvider(alg)
            },
        )
        val keepClassical = withDsa.createIdentityProvider(requested = null, preferPqcWhenAuto = false)
        assertEquals(IdentityKeyAlgorithm.ES256, keepClassical.algorithm)
        assertTrue(requestedAlgs.isEmpty())

        val autoPqc = withDsa.createIdentityProvider(requested = null, preferPqcWhenAuto = true)
        assertEquals(IdentityKeyAlgorithm.ML_DSA_65, autoPqc.algorithm)
        assertEquals(listOf(IdentityKeyAlgorithm.ML_DSA_65), requestedAlgs)
    }

    @Test
    fun createQuickPairKeyExchangeSupportsHybridWhenMlKemAvailableAndFailsClosedWhenUnavailable() {
        val noKem = PqcRuntimeProviderRegistry(mlKem768Probe = { false })
        assertNull(noKem.tryCreateQuickPairPqcKem())
        noKem.createQuickPairKeyExchange().use { classicalKex ->
            var threw = false
            try {
                classicalKex.createOffer(QuickPairKeyDerivation.ALG_X25519_ML_KEM_768)
            } catch (_: UnsupportedOperationException) {
                threw = true
            }
            assertTrue(threw)
        }

        val withKem = PqcRuntimeProviderRegistry(
            mlKem768Probe = { true },
            mlKemFactory = { StubMlKem768() },
        )
        assertNotNull(withKem.tryCreateQuickPairPqcKem())

        val requestId = "0123456789abcdef0123456789abcdef"
        val aliceId = "a".repeat(64)
        val bobId = "b".repeat(64)
        withKem.createQuickPairKeyExchange().use { initiator ->
            withKem.createQuickPairKeyExchange().use { responder ->
                val offer = initiator.createOffer(QuickPairKeyDerivation.ALG_X25519_ML_KEM_768)
                val answer = responder.respond(
                    requestId = requestId,
                    alg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
                    callerDeviceId = aliceId,
                    localDeviceId = bobId,
                    callerEphemeralPubKeyB64 = offer.callerEphemeralPubKeyB64,
                )
                val initiatorSecret = initiator.completeInitiator(
                    requestId = requestId,
                    alg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
                    localDeviceId = aliceId,
                    peerDeviceId = bobId,
                    responderEphemeralPubKeyB64 = answer.responderEphemeralPubKeyB64,
                    kemCiphertextB64 = answer.kemCiphertextB64,
                )
                assertEquals(answer.pairSecretHex, initiatorSecret)
                assertEquals(64, initiatorSecret.length)
            }
        }
    }

    @Test
    fun createRotationVerifierFailsClosedWhenMlDsaUnsupportedAndWorksWithEs256Coordinator() {
        val noPqc = PqcRuntimeProviderRegistry(
            mlDsaProbe = { false },
            mlKem768Probe = { false },
        )
        val verifier = noPqc.createRotationVerifier()

        assertFalse(verifier.verify(IdentityRotationCodec.ALG_ML_DSA_65, ByteArray(16), ByteArray(8), ByteArray(8)))
        assertFalse(verifier.verify(IdentityRotationCodec.ALG_ML_DSA_87, ByteArray(16), ByteArray(8), ByteArray(8)))
        assertFalse(verifier.verify("UNKNOWN-ALG", ByteArray(16), ByteArray(8), ByteArray(8)))

        val oldKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val newKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val trustStore = QuickPairTrustStore()
        trustStore.trust(oldKey.deviceId, "Pixel", 1L, "9".repeat(64))

        val coordinator = IdentityRotationCoordinator(trustStore)
        val payload = IdentityRotationCoordinator.createSignedRotation(
            oldProvider = oldKey,
            newProvider = newKey,
            issuedAtMs = 1_700_000_000_000L,
            nonceHex = "00112233445566778899aabbccddeeff",
        )
        val result = coordinator.applyRotation(
            payload = payload,
            oldSpkiDer = oldKey.exportSubjectPublicKeyInfo(),
            nowMs = 1_700_000_000_500L,
            monoMs = 1_000L,
            customVerifier = verifier,
        )

        assertTrue(result.applied)
        assertTrue(trustStore.isTrusted(newKey.deviceId))

        // Positive mlDsaProbe branch: dispatches ML-DSA-65/87 to mlDsaVerifier and rejects ES256/unknown.
        val verifiedAlgs = mutableListOf<IdentityKeyAlgorithm>()
        val withDsa = PqcRuntimeProviderRegistry(
            mlDsaProbe = { true },
            mlKem768Probe = { false },
            mlDsaVerifier = { alg, _, _, _ ->
                verifiedAlgs.add(alg)
                true
            },
        )
        val pqcVerifier = withDsa.createRotationVerifier()
        assertTrue(pqcVerifier.verify(IdentityRotationCodec.ALG_ML_DSA_65, ByteArray(16), ByteArray(8), ByteArray(8)))
        assertTrue(pqcVerifier.verify(IdentityRotationCodec.ALG_ML_DSA_87, ByteArray(16), ByteArray(8), ByteArray(8)))
        assertFalse(pqcVerifier.verify(IdentityRotationCodec.ALG_ES256, ByteArray(16), ByteArray(8), ByteArray(8)))
        assertFalse(pqcVerifier.verify("UNKNOWN-ALG", ByteArray(16), ByteArray(8), ByteArray(8)))
        assertEquals(listOf(IdentityKeyAlgorithm.ML_DSA_65, IdentityKeyAlgorithm.ML_DSA_87), verifiedAlgs)
    }
}
