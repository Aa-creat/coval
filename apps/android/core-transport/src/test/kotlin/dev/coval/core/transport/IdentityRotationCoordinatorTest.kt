package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

class IdentityRotationCoordinatorTest {
    private val samplePairSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    private val sampleNonce = "abcdef0123456789abcdef0123456789"
    private val nowMs = 1_700_000_000_000L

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
    fun applyRotationMigratesEs256PeerAndPreservesDisplayNameAndPairSecret() {
        val oldKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val newKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val trustStore = QuickPairTrustStore()
        trustStore.trust(oldKey.deviceId, "Pixel 10 Pro", 100L, samplePairSecret)

        val coordinator = IdentityRotationCoordinator(trustStore)
        val payload = IdentityRotationCoordinator.createSignedRotation(
            oldProvider = oldKey,
            newProvider = newKey,
            issuedAtMs = nowMs,
            nonceHex = sampleNonce,
        )

        val result = coordinator.applyRotation(
            payload = payload,
            oldSpkiDer = oldKey.exportSubjectPublicKeyInfo(),
            nowMs = nowMs + 5_000L,
            monoMs = 200L,
        )

        assertTrue(result.applied)
        assertNull(result.errorCode)
        assertEquals(oldKey.deviceId, result.oldDeviceId)
        assertEquals(newKey.deviceId, result.newDeviceId)
        assertEquals(IdentityRotationCodec.ALG_ES256, result.newAlg)
        assertTrue(result.preservedPairSecret)

        assertFalse(trustStore.isTrusted(oldKey.deviceId))
        assertFalse(trustStore.isRevoked(oldKey.deviceId))
        assertTrue(trustStore.isTrusted(newKey.deviceId))
        assertEquals(samplePairSecret, trustStore.getPairSecretHex(newKey.deviceId))
        val migrated = trustStore.listTrusted().single { it.deviceId == newKey.deviceId }
        assertEquals("Pixel 10 Pro", migrated.displayName)
        assertEquals(200L, migrated.pairedAtMonoMs)
    }

    @Test
    fun applyRotationSupportsEs256ToMlDsa65WithCustomVerifier() {
        val oldKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val newPqcKey = FakeMlDsa65Provider("fake-ml-dsa-65-spki-der-v1".toByteArray())
        val trustStore = QuickPairTrustStore()
        trustStore.trust(oldKey.deviceId, "ThinkPad X1", 100L, samplePairSecret)

        val coordinator = IdentityRotationCoordinator(trustStore)
        val payload = IdentityRotationCoordinator.createSignedRotation(
            oldProvider = oldKey,
            newProvider = newPqcKey,
            issuedAtMs = nowMs,
            nonceHex = sampleNonce,
        )

        val verifier = IdentitySignatureVerifier { alg, spkiDer, message, signature ->
            alg == IdentityRotationCodec.ALG_ML_DSA_65 &&
                MessageDigest.getInstance("SHA-256").digest(spkiDer + message).contentEquals(signature)
        }

        val result = coordinator.applyRotation(
            payload = payload,
            oldSpkiDer = oldKey.exportSubjectPublicKeyInfo(),
            nowMs = nowMs + 1_000L,
            monoMs = 300L,
            customVerifier = verifier,
        )

        assertTrue(result.applied)
        assertEquals(IdentityRotationCodec.ALG_ML_DSA_65, result.newAlg)
        assertTrue(trustStore.isTrusted(newPqcKey.deviceId))
        assertEquals(samplePairSecret, trustStore.getPairSecretHex(newPqcKey.deviceId))
    }

    @Test
    fun applyRotationRejectsReplayedNonce() {
        val oldKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val newKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val trustStore = QuickPairTrustStore()
        trustStore.trust(oldKey.deviceId, "Device A", 100L, samplePairSecret)

        val coordinator = IdentityRotationCoordinator(trustStore)
        val payload = IdentityRotationCoordinator.createSignedRotation(oldKey, newKey, nowMs, sampleNonce)

        assertTrue(coordinator.applyRotation(payload, oldKey.exportSubjectPublicKeyInfo(), nowMs, 200L).applied)

        // Re-trust old key artificially to prove replay protection blocks before mutation.
        trustStore.unpair(newKey.deviceId)
        trustStore.trust(oldKey.deviceId, "Device A", 250L, samplePairSecret)
        val replay = coordinator.applyRotation(payload, oldKey.exportSubjectPublicKeyInfo(), nowMs + 1000L, 300L)
        assertFalse(replay.applied)
        assertEquals("replayed_rotation_nonce", replay.errorCode)
    }

    @Test
    fun applyRotationFailsClosedOnUntrustedRevokedOrCollidingPeers() {
        val oldKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val newKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val trustStore = QuickPairTrustStore()
        val coordinator = IdentityRotationCoordinator(trustStore)
        val payload = IdentityRotationCoordinator.createSignedRotation(oldKey, newKey, nowMs, sampleNonce)

        // 1. Old device not trusted.
        val rUntrusted = coordinator.applyRotation(payload, oldKey.exportSubjectPublicKeyInfo(), nowMs, 100L)
        assertFalse(rUntrusted.applied)
        assertEquals("old_device_not_trusted", rUntrusted.errorCode)

        // 2. Old device revoked.
        trustStore.revoke(oldKey.deviceId)
        val rOldRevoked = coordinator.applyRotation(payload, oldKey.exportSubjectPublicKeyInfo(), nowMs, 100L)
        assertFalse(rOldRevoked.applied)
        assertEquals("old_device_revoked", rOldRevoked.errorCode)

        // 3. New device revoked.
        trustStore.clearRevoked(oldKey.deviceId)
        trustStore.trust(oldKey.deviceId, "Device A", 100L, samplePairSecret)
        trustStore.revoke(newKey.deviceId)
        val rNewRevoked = coordinator.applyRotation(payload, oldKey.exportSubjectPublicKeyInfo(), nowMs, 200L)
        assertFalse(rNewRevoked.applied)
        assertEquals("new_device_revoked", rNewRevoked.errorCode)
        assertTrue(trustStore.isTrusted(oldKey.deviceId))

        // 4. New device already trusted (collision).
        trustStore.clearRevoked(newKey.deviceId)
        trustStore.trust(newKey.deviceId, "Other Device", 150L, null)
        val rCollision = coordinator.applyRotation(payload, oldKey.exportSubjectPublicKeyInfo(), nowMs, 200L)
        assertFalse(rCollision.applied)
        assertEquals("new_device_already_trusted", rCollision.errorCode)
        assertTrue(trustStore.isTrusted(oldKey.deviceId))
    }

    @Test
    fun applyRotationRejectsExpiredTimestamp() {
        val oldKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val newKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val trustStore = QuickPairTrustStore()
        trustStore.trust(oldKey.deviceId, "Device A", 100L, samplePairSecret)

        val coordinator = IdentityRotationCoordinator(trustStore, maxSkewMs = 60_000L)
        val payload = IdentityRotationCoordinator.createSignedRotation(oldKey, newKey, nowMs, sampleNonce)

        val expired = coordinator.applyRotation(
            payload = payload,
            oldSpkiDer = oldKey.exportSubjectPublicKeyInfo(),
            nowMs = nowMs + 120_000L,
            monoMs = 200L,
        )
        assertFalse(expired.applied)
        assertEquals("timestamp_out_of_window", expired.errorCode)
        assertTrue(trustStore.isTrusted(oldKey.deviceId))
        assertFalse(trustStore.isTrusted(newKey.deviceId))
    }
}
