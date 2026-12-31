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
        assertEquals("clock_skew_exceeded", expired.errorCode)
        assertTrue(trustStore.isTrusted(oldKey.deviceId))
        assertFalse(trustStore.isTrusted(newKey.deviceId))
    }

    @Test
    fun applyRotationPrunesExpiredReplayEntriesBeforeCapacityEviction() {
        val k1 = EcdsaP256IdentityKeyProvider.createEphemeral()
        val k2 = EcdsaP256IdentityKeyProvider.createEphemeral()
        val k3 = EcdsaP256IdentityKeyProvider.createEphemeral()
        val k4 = EcdsaP256IdentityKeyProvider.createEphemeral()
        val k5 = EcdsaP256IdentityKeyProvider.createEphemeral()
        val trustStore = QuickPairTrustStore()
        trustStore.trust(k1.deviceId, "Device A", 100L, samplePairSecret)

        val coordinator = IdentityRotationCoordinator(trustStore, maxSkewMs = 10_000L, maxReplayEntries = 2)
        val p1 = IdentityRotationCoordinator.createSignedRotation(k1, k2, nowMs, "11111111111111111111111111111111")
        val p2 = IdentityRotationCoordinator.createSignedRotation(k2, k3, nowMs + 8_000L, "22222222222222222222222222222222")
        val p3 = IdentityRotationCoordinator.createSignedRotation(k3, k4, nowMs + 15_000L, "33333333333333333333333333333333")
        val p4 = IdentityRotationCoordinator.createSignedRotation(k4, k5, nowMs + 16_000L, "44444444444444444444444444444444")

        assertTrue(coordinator.applyRotation(p1, k1.exportSubjectPublicKeyInfo(), nowMs, 200L).applied)
        assertTrue(coordinator.applyRotation(p2, k2.exportSubjectPublicKeyInfo(), nowMs + 8_000L, 300L).applied)

        // At nowMs + 15_000, p1 (expires at nowMs + 10_000) is expired and pruned before evicting active p2.
        assertTrue(coordinator.applyRotation(p3, k3.exportSubjectPublicKeyInfo(), nowMs + 15_000L, 400L).applied)

        trustStore.trust(k2.deviceId, "Device A", 450L, samplePairSecret)
        val replayP2 = coordinator.applyRotation(p2, k2.exportSubjectPublicKeyInfo(), nowMs + 16_000L, 460L)
        assertFalse(replayP2.applied)
        assertEquals("replayed_rotation_nonce", replayP2.errorCode)
        trustStore.unpair(k2.deviceId)

        // Applying p4 at nowMs + 16_000 while both p2 and p3 are still active evicts oldest active (p2).
        assertTrue(coordinator.applyRotation(p4, k4.exportSubjectPublicKeyInfo(), nowMs + 16_000L, 500L).applied)

        trustStore.trust(k3.deviceId, "Device A", 550L, samplePairSecret)
        val replayP3 = coordinator.applyRotation(p3, k3.exportSubjectPublicKeyInfo(), nowMs + 16_000L, 560L)
        assertFalse(replayP3.applied)
        assertEquals("replayed_rotation_nonce", replayP3.errorCode)
    }

    @Test
    fun applyRotationFailedVerificationDoesNotPolluteReplayCacheOrTrustStore() {
        val oldKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val newKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val trustStore = QuickPairTrustStore()
        trustStore.trust(oldKey.deviceId, "Device A", 100L, samplePairSecret)

        val coordinator = IdentityRotationCoordinator(trustStore)
        val valid = IdentityRotationCoordinator.createSignedRotation(oldKey, newKey, nowMs, sampleNonce)
        val tampered = valid.copy(endorsementSigBase64Url = "AAAA")

        val rejected = coordinator.applyRotation(tampered, oldKey.exportSubjectPublicKeyInfo(), nowMs, 200L)
        assertFalse(rejected.applied)
        assertTrue(trustStore.isTrusted(oldKey.deviceId))
        assertFalse(trustStore.isTrusted(newKey.deviceId))

        // Same (oldDeviceId, nonceHex) must still succeed once presented with valid signatures.
        val accepted = coordinator.applyRotation(valid, oldKey.exportSubjectPublicKeyInfo(), nowMs + 1_000L, 300L)
        assertTrue(accepted.applied)
        assertTrue(trustStore.isTrusted(newKey.deviceId))
        assertFalse(trustStore.isTrusted(oldKey.deviceId))
    }
}
