package dev.coval.app.security

import android.content.Context
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.core.transport.CryptoNegotiationResult
import dev.coval.core.transport.IdentityRotateControlOutcome
import dev.coval.core.transport.IdentityRotationApplyResult
import dev.coval.core.transport.IdentityRotationCodec
import dev.coval.core.transport.IdentityRotationPayload
import dev.coval.core.transport.PeerCryptoControlHandler
import dev.coval.core.transport.PqcRuntimeProviderRegistry
import dev.coval.core.transport.QuickPairTrustStore
import org.json.JSONObject
import java.util.Locale

/**
 * Bridges [PeerCryptoControlHandler] with [AndroidTrustStore] for live LAN/USB peer
 * `hello`/`hello_ack` capability negotiation and `identity_rotate`/`identity_rotate_ack`
 * cryptographic key rotation (#133 Phase C).
 */
object AndroidIdentityRotationRuntime {
    private const val MAX_REPLAY_ENTRIES = 256
    private val providerRegistry = PqcRuntimeProviderRegistry()
    private val rotationLock = Any()
    private val seenRotationNonces = LinkedHashMap<String, Long>()

    internal fun clearReplayCacheForTests() = synchronized(rotationLock) {
        seenRotationNonces.clear()
    }

    fun buildLocalCapabilitiesJson(): String =
        PeerCryptoControlHandler(QuickPairTrustStore(), providerRegistry).buildLocalCapabilitiesJson()

    fun negotiatePeerCapabilities(remoteCapabilitiesJson: String?): CryptoNegotiationResult =
        PeerCryptoControlHandler(QuickPairTrustStore(), providerRegistry)
            .negotiateHelloCapabilities(remoteCapabilitiesJson)

    fun broadcastLocalRotation(payload: IdentityRotationPayload) {
        val payloadObj = JSONObject(IdentityRotationCodec.toJson(payload))
        AndroidSynergyHub.broadcastControlToOnlinePeers(
            PeerCryptoControlHandler.IDENTITY_ROTATE_ENVELOPE_TYPE,
            payloadObj,
        )
    }

    fun handleIncomingRotate(
        context: Context,
        payloadJson: String,
        authenticatedPeerDeviceId: String,
        peerCurrentSpkiDer: ByteArray,
        nowUnixMs: Long = System.currentTimeMillis(),
        nowMonoMs: Long = System.nanoTime() / 1_000_000L,
    ): IdentityRotateControlOutcome = handleIncomingRotateWithStore(
        payloadJson = payloadJson,
        authenticatedPeerDeviceId = authenticatedPeerDeviceId,
        peerCurrentSpkiDer = peerCurrentSpkiDer,
        loadPeers = { AndroidTrustStore.loadAll(context) },
        loadRevoked = { AndroidTrustStore.loadRevoked(context) },
        migratePeer = { oldId, newId -> AndroidTrustStore.rotateDeviceId(context, oldId, newId) },
        nowUnixMs = nowUnixMs,
        nowMonoMs = nowMonoMs,
    )

    internal fun handleIncomingRotateWithStore(
        payloadJson: String,
        authenticatedPeerDeviceId: String,
        peerCurrentSpkiDer: ByteArray,
        loadPeers: () -> List<TrustedPeer>,
        loadRevoked: () -> Set<String>,
        migratePeer: (oldDeviceId: String, newDeviceId: String) -> Boolean,
        nowUnixMs: Long = System.currentTimeMillis(),
        nowMonoMs: Long = System.nanoTime() / 1_000_000L,
    ): IdentityRotateControlOutcome = synchronized(rotationLock) {
        val normPeerId = authenticatedPeerDeviceId.trim().lowercase(Locale.ROOT)
        val parsed = IdentityRotationCodec.fromJson(payloadJson)
        val replayKey = parsed?.let { "$normPeerId|${it.nonceHex}" }
        pruneExpiredNoncesLocked(nowUnixMs)
        if (replayKey != null && seenRotationNonces.containsKey(replayKey)) {
            val rejected = IdentityRotationApplyResult(applied = false, errorCode = "replayed_rotation_nonce")
            return@synchronized IdentityRotateControlOutcome(
                result = rejected,
                ackPayloadJson = PeerCryptoControlHandler.buildIdentityRotateAckPayloadJson(rejected),
            )
        }
        val snapshot = QuickPairTrustStore()
        val revoked = loadRevoked().map { it.trim().lowercase(Locale.ROOT) }.filter { it.length == 64 }.toSet()
        val peer = loadPeers().firstOrNull { it.deviceId.equals(normPeerId, ignoreCase = true) }
        if (peer != null && !revoked.contains(normPeerId)) {
            snapshot.trust(
                deviceId = normPeerId,
                displayName = peer.deviceName,
                monoMs = nowMonoMs,
                pairSecretHex = peer.pairSecretHex.takeIf { it.length == 64 },
            )
        }
        revoked.forEach { revokedId -> runCatching { snapshot.revoke(revokedId) } }

        val handler = PeerCryptoControlHandler(snapshot, providerRegistry)
        val outcome = handler.handleIdentityRotateJson(
            payloadJson = payloadJson,
            authenticatedPeerDeviceId = normPeerId,
            peerCurrentSpkiDer = peerCurrentSpkiDer,
            nowUnixMs = nowUnixMs,
            nowMonoMs = nowMonoMs,
        )
        if (outcome.result.applied &&
            !outcome.result.oldDeviceId.isNullOrBlank() &&
            !outcome.result.newDeviceId.isNullOrBlank()
        ) {
            val migrated = migratePeer(outcome.result.oldDeviceId!!, outcome.result.newDeviceId!!)
            if (!migrated) {
                val failed = IdentityRotationApplyResult(applied = false, errorCode = "trust_store_migration_failed")
                return@synchronized IdentityRotateControlOutcome(
                    result = failed,
                    ackPayloadJson = PeerCryptoControlHandler.buildIdentityRotateAckPayloadJson(failed),
                )
            }
            if (parsed != null && replayKey != null) {
                val maxSkew = IdentityRotationCodec.DEFAULT_MAX_SKEW_MS
                val expiresAt = if (parsed.issuedAtMs > Long.MAX_VALUE - maxSkew) Long.MAX_VALUE else parsed.issuedAtMs + maxSkew
                recordNonceLocked(replayKey, expiresAt)
            }
        }
        outcome
    }

    private fun pruneExpiredNoncesLocked(nowUnixMs: Long) {
        val it = seenRotationNonces.entries.iterator()
        while (it.hasNext()) {
            if (it.next().value < nowUnixMs) it.remove()
        }
    }

    private fun recordNonceLocked(replayKey: String, expiresAtMs: Long) {
        if (seenRotationNonces.size >= MAX_REPLAY_ENTRIES) {
            seenRotationNonces.remove(seenRotationNonces.entries.iterator().next().key)
        }
        seenRotationNonces[replayKey] = expiresAtMs
    }
}
