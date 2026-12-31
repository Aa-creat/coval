package dev.coval.core.transport

import java.security.KeyPair
import java.security.PrivateKey
import java.util.Locale

/**
 * Persistence callback for writing deterministically serialized trusted and revoked peer snapshots.
 */
interface QuickPairTrustStorePersistence {
    fun saveTrusted(serializedTrusted: String)
    fun saveRevoked(serializedRevoked: String)
}

/**
 * Bridges [SameAccountDirectorySyncService] with local [QuickPairTrustStore] state and
 * [QuickPairTrustStoreCodec] persistence, symmetric with Windows `QuickPairTrustStoreBridge.cs`
 * (#173, #116, #133):
 * - Directory sync never auto-pairs unpaired devices, and immediately revokes + persists remotely
 *   revoked peers (`revoked` before `trusted` so partial writes fail closed).
 * - Explicit Quick Pair trust commit checks local revocation fail-closed inside [mutationGate],
 *   stages and persists snapshots before mutating live in-memory trust state, and records the peer
 *   and derived `pairSecretHex`.
 * - Remote revocation only purges local trust after server confirmation, persisting `revoked`
 *   before `trusted`.
 */
class QuickPairTrustStoreBridge(
    private val service: SameAccountDirectorySyncService,
    private val trustStore: QuickPairTrustStore,
    private val persistence: QuickPairTrustStorePersistence? = null,
    private val monoNowMs: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    private val mutationGate = Any()

    fun refreshDirectoryAndSyncTrust(
        baseUrl: String,
        localDeviceId: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
    ): SameAccountDirectorySnapshot {
        val currentTrustedIds = trustStore.listTrusted().map { it.deviceId }
        val toPurge = mutableListOf<String>()
        val snapshot = service.refreshDirectoryAndReconcile(
            baseUrl = baseUrl,
            localDeviceId = localDeviceId,
            privateKey = privateKey,
            spkiBytes = spkiBytes,
            localTrustedDeviceIds = currentTrustedIds,
            onPurgeLocalTrust = { revokedId -> toPurge += revokedId },
        )
        if (toPurge.isNotEmpty()) {
            applyStagedMutation(revokedFirst = true) { store ->
                for (revokedId in toPurge) {
                    store.revoke(revokedId)
                }
            }
        }
        return snapshot
    }

    fun refreshDirectoryAndSyncTrust(
        baseUrl: String,
        localDeviceId: String,
        keyPair: KeyPair,
    ): SameAccountDirectorySnapshot = refreshDirectoryAndSyncTrust(
        baseUrl = baseUrl,
        localDeviceId = localDeviceId,
        privateKey = keyPair.private,
        spkiBytes = keyPair.public.encoded,
    )

    fun revokeDeviceAndPersistTrust(
        baseUrl: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        targetDeviceId: String,
        reason: String? = null,
    ): EdgeRevokeOutcome {
        var confirmedRevokedId: String? = null
        val outcome = service.revokeDeviceAndPurgeLocalTrust(
            baseUrl = baseUrl,
            privateKey = privateKey,
            spkiBytes = spkiBytes,
            targetDeviceId = targetDeviceId,
            reason = reason,
            onPurgeLocalTrust = { normalizedId -> confirmedRevokedId = normalizedId },
        )
        val purgedId = confirmedRevokedId
        if (outcome.ok && purgedId != null) {
            applyStagedMutation(revokedFirst = true) { store ->
                store.revoke(purgedId)
            }
        }
        return outcome
    }

    fun revokeDeviceAndPersistTrust(
        baseUrl: String,
        keyPair: KeyPair,
        targetDeviceId: String,
        reason: String? = null,
    ): EdgeRevokeOutcome = revokeDeviceAndPersistTrust(
        baseUrl = baseUrl,
        privateKey = keyPair.private,
        spkiBytes = keyPair.public.encoded,
        targetDeviceId = targetDeviceId,
        reason = reason,
    )

    fun ensureNotBlockedByLocalRevocation(
        peerDeviceId: String,
        allowRePairPreviouslyRevoked: Boolean = false,
    ): String {
        val normalizedPeer = requireHex64(peerDeviceId, "peerDeviceId")
        if (!allowRePairPreviouslyRevoked && trustStore.isRevoked(normalizedPeer)) {
            throw IllegalStateException(
                "Peer $normalizedPeer is locally revoked; explicit re-pair confirmation is required.",
            )
        }
        return normalizedPeer
    }

    fun commitEstablishedTrust(
        peerDeviceId: String,
        displayName: String?,
        pairSecretHex: String,
        allowRePairPreviouslyRevoked: Boolean = false,
    ) {
        val normalizedSecret = requireHex64(pairSecretHex, "pairSecretHex")
        synchronized(mutationGate) {
            val normalizedPeer = ensureNotBlockedByLocalRevocation(
                peerDeviceId,
                allowRePairPreviouslyRevoked,
            )
            val wasRevoked = trustStore.isRevoked(normalizedPeer)
            val nowMs = monoNowMs()
            applyStagedMutation(revokedFirst = false, persistRevoked = wasRevoked) { store ->
                if (allowRePairPreviouslyRevoked) {
                    store.clearRevoked(normalizedPeer)
                }
                store.trust(
                    deviceId = normalizedPeer,
                    displayName = displayName,
                    monoMs = nowMs,
                    pairSecretHex = normalizedSecret,
                )
            }
        }
    }

    fun unpairLocalAndPersist(peerDeviceId: String) {
        val normalizedPeer = requireHex64(peerDeviceId, "peerDeviceId")
        applyStagedMutation(revokedFirst = true, persistRevoked = false) { store ->
            store.unpair(normalizedPeer)
        }
    }

    private fun applyStagedMutation(
        revokedFirst: Boolean,
        persistRevoked: Boolean = true,
        mutate: (QuickPairTrustStore) -> Unit,
    ) {
        synchronized(mutationGate) {
            val staged = QuickPairTrustStore()
            staged.loadSnapshot(
                trustedText = trustStore.exportTrustedSerialized(),
                revokedText = trustStore.exportRevokedSerialized(),
                loadedAtMonoMs = monoNowMs(),
            )
            mutate(staged)

            val sink = persistence
            if (sink != null) {
                val serializedTrusted = staged.exportTrustedSerialized()
                val serializedRevoked = staged.exportRevokedSerialized()
                if (revokedFirst) {
                    if (persistRevoked) {
                        sink.saveRevoked(serializedRevoked)
                    }
                    sink.saveTrusted(serializedTrusted)
                } else {
                    sink.saveTrusted(serializedTrusted)
                    if (persistRevoked) {
                        sink.saveRevoked(serializedRevoked)
                    }
                }
            }

            mutate(trustStore)
        }
    }

    private fun requireHex64(value: String, paramName: String): String {
        val normalized = value.trim().lowercase(Locale.ROOT)
        require(QuickPairTrustStoreCodec.isLowerHex64(normalized)) {
            "$paramName must be 64 hex characters."
        }
        return normalized
    }
}
