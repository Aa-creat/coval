package dev.coval.app.security

import dev.coval.core.transport.CryptoNegotiationResult
import dev.coval.core.transport.IdentityRotationCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class AndroidIdentityRotationRuntimeTest {
    private fun generateEs256(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    @Test
    fun capabilitiesAdvertiseAndNegotiateWithLegacyFallback() {
        val localJson = AndroidIdentityRotationRuntime.buildLocalCapabilitiesJson()
        assertTrue(localJson.contains("ES256"))

        val withSelf = AndroidIdentityRotationRuntime.negotiatePeerCapabilities(localJson)
        assertTrue(withSelf is CryptoNegotiationResult.Ok)

        val withLegacy = AndroidIdentityRotationRuntime.negotiatePeerCapabilities(null)
        assertTrue(withLegacy is CryptoNegotiationResult.Ok)
    }

    @Test
    fun handleIncomingRotateVerifiesDualProofAndMigratesPeerPreservingSecret() {
        val oldKp = generateEs256()
        val newKp = generateEs256()
        val oldSpki = oldKp.public.encoded
        val oldId = IdentityRotationCodec.computeDeviceId(oldSpki)
        val newId = IdentityRotationCodec.computeDeviceId(newKp.public.encoded)
        val secretHex = "ab".repeat(32)
        val nowMs = 1_760_000_000_000L

        val peers = mutableListOf(
            TrustedPeer(
                deviceId = oldId,
                deviceName = "Workstation-Win",
                platform = "windows",
                lastHostAddress = "192.168.1.50",
                controlPort = 47820,
                pairSecretHex = secretHex,
            ),
        )
        val payload = IdentityRotationCodec.createSignedEs256Rotation(
            oldKeyPair = oldKp,
            newKeyPair = newKp,
            issuedAtMs = nowMs,
            nonceHex = "0123456789abcdef0123456789abcdef",
        )

        val outcome = AndroidIdentityRotationRuntime.handleIncomingRotateWithStore(
            payloadJson = IdentityRotationCodec.toJson(payload),
            authenticatedPeerDeviceId = oldId,
            peerCurrentSpkiDer = oldSpki,
            loadPeers = { peers.toList() },
            loadRevoked = { emptySet() },
            migratePeer = { fromId, toId ->
                val idx = peers.indexOfFirst { it.deviceId == fromId }
                if (idx < 0) false else {
                    peers[idx] = peers[idx].copy(deviceId = toId)
                    true
                }
            },
            nowUnixMs = nowMs,
            nowMonoMs = 5_000L,
        )

        assertTrue(outcome.result.applied)
        assertEquals(oldId, outcome.result.oldDeviceId)
        assertEquals(newId, outcome.result.newDeviceId)
        assertTrue(outcome.ackPayloadJson.contains("\"accepted\":true"))
        assertTrue(outcome.ackPayloadJson.contains(newId))
        assertEquals(1, peers.size)
        assertEquals(newId, peers.single().deviceId)
        assertEquals(secretHex, peers.single().pairSecretHex)
    }

    @Test
    fun handleIncomingRotateRejectsMismatchedPeerOrWrongSpkiOrMigrationFailure() {
        val oldKp = generateEs256()
        val newKp = generateEs256()
        val wrongKp = generateEs256()
        val oldSpki = oldKp.public.encoded
        val oldId = IdentityRotationCodec.computeDeviceId(oldSpki)
        val wrongId = IdentityRotationCodec.computeDeviceId(wrongKp.public.encoded)
        val nowMs = 1_760_000_000_000L

        val peers = listOf(TrustedPeer(oldId, "Win", "windows", "10.0.0.2", 47820, "cd".repeat(32)))
        val payloadJson = IdentityRotationCodec.toJson(
            IdentityRotationCodec.createSignedEs256Rotation(
                oldKeyPair = oldKp,
                newKeyPair = newKp,
                issuedAtMs = nowMs,
                nonceHex = "fedcba9876543210fedcba9876543210",
            ),
        )

        // Mismatched authenticated peer ID
        val mismatch = AndroidIdentityRotationRuntime.handleIncomingRotateWithStore(
            payloadJson = payloadJson,
            authenticatedPeerDeviceId = wrongId,
            peerCurrentSpkiDer = oldSpki,
            loadPeers = { peers },
            loadRevoked = { emptySet() },
            migratePeer = { _, _ -> true },
            nowUnixMs = nowMs,
            nowMonoMs = 5_000L,
        )
        assertFalse(mismatch.result.applied)
        assertTrue(mismatch.ackPayloadJson.contains("\"accepted\":false"))

        // Wrong peer SPKI DER
        val wrongSpki = AndroidIdentityRotationRuntime.handleIncomingRotateWithStore(
            payloadJson = payloadJson,
            authenticatedPeerDeviceId = oldId,
            peerCurrentSpkiDer = wrongKp.public.encoded,
            loadPeers = { peers },
            loadRevoked = { emptySet() },
            migratePeer = { _, _ -> true },
            nowUnixMs = nowMs,
            nowMonoMs = 5_000L,
        )
        assertFalse(wrongSpki.result.applied)
        assertTrue(wrongSpki.ackPayloadJson.contains("\"accepted\":false"))

        // TrustStore migration failure fails closed
        val failedMigrate = AndroidIdentityRotationRuntime.handleIncomingRotateWithStore(
            payloadJson = payloadJson,
            authenticatedPeerDeviceId = oldId,
            peerCurrentSpkiDer = oldSpki,
            loadPeers = { peers },
            loadRevoked = { emptySet() },
            migratePeer = { _, _ -> false },
            nowUnixMs = nowMs,
            nowMonoMs = 5_000L,
        )
        assertFalse(failedMigrate.result.applied)
        assertEquals("trust_store_migration_failed", failedMigrate.result.errorCode)
        assertTrue(failedMigrate.ackPayloadJson.contains("trust_store_migration_failed"))
    }
}
