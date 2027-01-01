package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

class PeerCryptoControlHandlerTest {
    private val samplePairSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    private val sampleNonce = "abcdef0123456789abcdef0123456789"
    private val nowUnixMs = 1_700_000_000_000L

    private class FakeMlDsa65Provider(private val spkiDer: ByteArray) : IdentityKeyProvider {
        override val algorithm: IdentityKeyAlgorithm = IdentityKeyAlgorithm.ML_DSA_65
        override val deviceId: String = IdentityKeyAlgorithm.computeDeviceId(spkiDer)

        override fun exportSubjectPublicKeyInfo(): ByteArray = spkiDer.copyOf()

        override fun signData(data: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(spkiDer + data)

        override fun verifyData(data: ByteArray, signature: ByteArray): Boolean =
            signData(data).contentEquals(signature)
    }

    @Test
    fun negotiateHelloCapabilitiesFallsBackToLegacyAndUpgradesToHybridPqc() {
        val trustStore = QuickPairTrustStore()
        val classicalRegistry = PqcRuntimeProviderRegistry(
            mlDsaSupportedProbe = { false },
            mlKem768SupportedProbe = { false },
        )
        val classicalHandler = PeerCryptoControlHandler(trustStore, classicalRegistry)

        val legacy = classicalHandler.negotiateHelloCapabilities(null)
        assertTrue(legacy is CryptoNegotiationResult.Ok)
        val legacySuite = (legacy as CryptoNegotiationResult.Ok).value
        assertEquals(CryptoCapabilitiesCodec.IDENTITY_ES256, legacySuite.identityAlg)
        assertEquals(CryptoCapabilitiesCodec.KEM_X25519, legacySuite.kemSuite)
        assertFalse(legacySuite.isHybridPqc)

        val pqcRegistry = PqcRuntimeProviderRegistry(
            mlDsaSupportedProbe = { true },
            mlKem768SupportedProbe = { true },
        )
        val pqcHandler = PeerCryptoControlHandler(trustStore, pqcRegistry)
        val hybridJson = CryptoCapabilitiesCodec.serialize(CryptoCapabilities.HYBRID_PQC_DEFAULT)
        val hybrid = pqcHandler.negotiateHelloCapabilities(hybridJson)
        assertTrue(hybrid is CryptoNegotiationResult.Ok)
        val hybridSuite = (hybrid as CryptoNegotiationResult.Ok).value
        assertEquals(CryptoCapabilitiesCodec.IDENTITY_ML_DSA_65, hybridSuite.identityAlg)
        assertEquals(CryptoCapabilitiesCodec.KEM_X25519_MLKEM768, hybridSuite.kemSuite)
        assertTrue(hybridSuite.isHybridPqc)
    }

    @Test
    fun handleIdentityRotateJsonMigratesEs256AndBuildsAckPayload() {
        val oldKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val newKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val trustStore = QuickPairTrustStore()
        trustStore.trust(oldKey.deviceId, "Pixel 10", 100L, samplePairSecret)

        val handler = PeerCryptoControlHandler(trustStore)
        val rotation = IdentityRotationCoordinator.createSignedRotation(
            oldProvider = oldKey,
            newProvider = newKey,
            issuedAtMs = nowUnixMs,
            nonceHex = sampleNonce,
        )

        val outcome = handler.handleIdentityRotateJson(
            payloadJson = IdentityRotationCodec.toJson(rotation),
            authenticatedPeerDeviceId = oldKey.deviceId,
            peerCurrentSpkiDer = oldKey.exportSubjectPublicKeyInfo(),
            nowUnixMs = nowUnixMs + 1_000L,
            nowMonoMs = 300L,
        )

        assertTrue(outcome.result.applied)
        assertTrue(outcome.ackPayloadJson.contains("\"accepted\":true"))
        assertTrue(outcome.ackPayloadJson.contains("\"newDeviceId\":\"${newKey.deviceId}\""))
        assertTrue(outcome.ackPayloadJson.contains("\"newAlg\":\"ES256\""))
        assertTrue(trustStore.isTrusted(newKey.deviceId))
        assertFalse(trustStore.isTrusted(oldKey.deviceId))
        assertEquals(samplePairSecret, trustStore.getPairSecretHex(newKey.deviceId))
    }

    @Test
    fun handleIdentityRotateJsonMigratesToMlDsa65UsingRegistryVerifier() {
        val oldKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val mlDsaSpki = ByteArray(48) { (it + 1).toByte() }
        val newPqcKey = FakeMlDsa65Provider(mlDsaSpki)
        val trustStore = QuickPairTrustStore()
        trustStore.trust(oldKey.deviceId, "Tab Ultra", 100L, samplePairSecret)

        val pqcRegistry = PqcRuntimeProviderRegistry(
            mlDsaSupportedProbe = { true },
            mlKem768SupportedProbe = { false },
            mlDsaVerifier = { alg, spki, msg, sig ->
                alg == IdentityRotationCodec.ALG_ML_DSA_65 &&
                    spki.contentEquals(mlDsaSpki) &&
                    newPqcKey.verifyData(msg, sig)
            },
        )
        val handler = PeerCryptoControlHandler(trustStore, pqcRegistry)
        val rotation = IdentityRotationCoordinator.createSignedRotation(
            oldProvider = oldKey,
            newProvider = newPqcKey,
            issuedAtMs = nowUnixMs,
            nonceHex = sampleNonce,
        )

        val outcome = handler.handleIdentityRotateJson(
            payloadJson = IdentityRotationCodec.toJson(rotation),
            authenticatedPeerDeviceId = oldKey.deviceId,
            peerCurrentSpkiDer = oldKey.exportSubjectPublicKeyInfo(),
            nowUnixMs = nowUnixMs + 1_000L,
            nowMonoMs = 300L,
        )

        assertTrue(outcome.result.applied)
        assertEquals(IdentityRotationCodec.ALG_ML_DSA_65, outcome.result.newAlg)
        assertTrue(trustStore.isTrusted(newPqcKey.deviceId))
    }

    @Test
    fun handleIdentityRotateJsonRejectsCrossPeerSpoofingReplayAndInvalidJson() {
        val victimKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val attackerKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val newKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val trustStore = QuickPairTrustStore()
        trustStore.trust(victimKey.deviceId, "Victim", 100L, samplePairSecret)
        trustStore.trust(attackerKey.deviceId, "Attacker", 100L, samplePairSecret)

        val handler = PeerCryptoControlHandler(trustStore)
        val rotation = IdentityRotationCoordinator.createSignedRotation(
            oldProvider = victimKey,
            newProvider = newKey,
            issuedAtMs = nowUnixMs,
            nonceHex = sampleNonce,
        )
        val rotationJson = IdentityRotationCodec.toJson(rotation)

        val spoof = handler.handleIdentityRotateJson(
            payloadJson = rotationJson,
            authenticatedPeerDeviceId = attackerKey.deviceId,
            peerCurrentSpkiDer = victimKey.exportSubjectPublicKeyInfo(),
            nowUnixMs = nowUnixMs + 1_000L,
            nowMonoMs = 300L,
        )
        assertFalse(spoof.result.applied)
        assertEquals("peer_identity_mismatch", spoof.result.errorCode)
        assertTrue(spoof.ackPayloadJson.contains("\"accepted\":false"))
        assertTrue(trustStore.isTrusted(victimKey.deviceId))

        val invalid = handler.handleIdentityRotateJson(
            payloadJson = "{not-valid-json",
            authenticatedPeerDeviceId = victimKey.deviceId,
            peerCurrentSpkiDer = victimKey.exportSubjectPublicKeyInfo(),
            nowUnixMs = nowUnixMs + 1_000L,
            nowMonoMs = 310L,
        )
        assertFalse(invalid.result.applied)
        assertEquals("invalid_payload", invalid.result.errorCode)

        val first = handler.handleIdentityRotateJson(
            payloadJson = rotationJson,
            authenticatedPeerDeviceId = victimKey.deviceId,
            peerCurrentSpkiDer = victimKey.exportSubjectPublicKeyInfo(),
            nowUnixMs = nowUnixMs + 1_000L,
            nowMonoMs = 320L,
        )
        assertTrue(first.result.applied)

        val replay = handler.handleIdentityRotateJson(
            payloadJson = rotationJson,
            authenticatedPeerDeviceId = victimKey.deviceId,
            peerCurrentSpkiDer = victimKey.exportSubjectPublicKeyInfo(),
            nowUnixMs = nowUnixMs + 2_000L,
            nowMonoMs = 330L,
        )
        assertFalse(replay.result.applied)
        assertEquals("replayed_rotation_nonce", replay.result.errorCode)
    }
}
