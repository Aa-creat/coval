package dev.coval.core.transport

import java.security.KeyPair
import java.security.PrivateKey
import java.util.Locale

data class QuickPairSessionRefreshResult(
    val directory: SameAccountDirectorySnapshot,
    val pending: EdgeQuickPairPendingOutcome?,
    val consentSnapshot: QuickPairConsentSnapshot?,
)

/**
 * High-level Android session controller composing [SameAccountDirectorySyncService],
 * [QuickPairTrustStoreBridge], [QuickPairOrchestrator], [QuickPairConsentCoordinator], and
 * [QuickPairAlgorithmPolicy] into a single UI-ready explicit-consent API (#173, #133, #116).
 */
class QuickPairConsentSession(
    private val directoryService: SameAccountDirectorySyncService,
    private val trustBridge: QuickPairTrustStoreBridge,
    private val trustStore: QuickPairTrustStore,
    private val orchestrator: QuickPairOrchestrator,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    /**
     * Refreshes the same-account device directory and incoming pending quick-pair requests.
     * Returns a non-null [QuickPairSessionRefreshResult.consentSnapshot] only when both the
     * directory sync and incoming-request listing succeed; if either fails, `consentSnapshot`
     * is `null` so callers never render a misleadingly empty prompt list.
     */
    fun refresh(
        baseUrl: String,
        localDeviceId: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        nowEpochMs: Long = clockMs(),
    ): QuickPairSessionRefreshResult {
        val directory = trustBridge.refreshDirectoryAndSyncTrust(
            baseUrl = baseUrl,
            localDeviceId = localDeviceId,
            privateKey = privateKey,
            spkiBytes = spkiBytes,
        )
        val reconciliation = directory.reconciliation
        if (!directory.ok || reconciliation == null) {
            return QuickPairSessionRefreshResult(
                directory = directory,
                pending = null,
                consentSnapshot = null,
            )
        }

        val pending = directoryService.listIncomingRequests(baseUrl, privateKey, spkiBytes)
        if (!pending.ok) {
            return QuickPairSessionRefreshResult(
                directory = directory,
                pending = pending,
                consentSnapshot = null,
            )
        }

        val snapshot = QuickPairConsentCoordinator.buildSnapshot(
            localDeviceId = localDeviceId,
            reconciliation = reconciliation,
            pendingItems = pending.requests,
            locallyRevokedDeviceIds = trustStore.listRevoked(),
            nowEpochMs = nowEpochMs,
        )
        return QuickPairSessionRefreshResult(
            directory = directory,
            pending = pending,
            consentSnapshot = snapshot,
        )
    }

    fun refresh(
        baseUrl: String,
        localDeviceId: String,
        keyPair: KeyPair,
        nowEpochMs: Long = clockMs(),
    ): QuickPairSessionRefreshResult = refresh(
        baseUrl = baseUrl,
        localDeviceId = localDeviceId,
        privateKey = keyPair.private,
        spkiBytes = keyPair.public.encoded,
        nowEpochMs = nowEpochMs,
    )

    fun initiateQuickPair(
        baseUrl: String,
        localDeviceId: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        targetDeviceId: String,
        targetDisplayName: String? = null,
        localSupportsPqc: Boolean = false,
        peerSupportedAlgs: Iterable<String> = listOf(QuickPairKeyDerivation.ALG_X25519),
        requirePqc: Boolean = false,
        ttlMs: Int = EdgeQuickPairClient.MAX_TTL_MS,
        pollIntervalMs: Long = 2_000L,
        maxPollAttempts: Int = 90,
        callerLabel: String? = null,
        allowRePairPreviouslyRevoked: Boolean = false,
        isCancelled: () -> Boolean = { false },
    ): QuickPairOrchestrationResult {
        val selection = QuickPairAlgorithmPolicy.selectAlgorithm(
            localSupportsPqc = localSupportsPqc,
            peerSupportedAlgs = peerSupportedAlgs,
            requirePqc = requirePqc,
        )
        val selectedAlg = selection.selectedAlg
        if (!selection.ok || selectedAlg == null) {
            throw IllegalStateException("Quick-pair algorithm negotiation failed: ${selection.error}")
        }

        val normalizedTarget = trustBridge.ensureNotBlockedByLocalRevocation(
            peerDeviceId = targetDeviceId,
            allowRePairPreviouslyRevoked = allowRePairPreviouslyRevoked,
        )
        val signer = directoryService.createEs256PopSigner(privateKey, spkiBytes)
        return orchestrator.initiateAndPoll(
            baseUrl = baseUrl,
            localDeviceId = localDeviceId,
            targetDeviceId = normalizedTarget,
            alg = selectedAlg,
            ttlMs = ttlMs,
            pollIntervalMs = pollIntervalMs,
            maxPollAttempts = maxPollAttempts,
            callerLabel = callerLabel,
            popSigner = signer,
            isCancelled = isCancelled,
            onTrustEstablished = { peerId, pairSecretHex, _ ->
                trustBridge.commitEstablishedTrust(
                    peerDeviceId = peerId,
                    displayName = targetDisplayName,
                    pairSecretHex = pairSecretHex,
                    allowRePairPreviouslyRevoked = allowRePairPreviouslyRevoked,
                )
            },
        )
    }

    fun initiateQuickPair(
        baseUrl: String,
        localDeviceId: String,
        keyPair: KeyPair,
        targetDeviceId: String,
        targetDisplayName: String? = null,
        localSupportsPqc: Boolean = false,
        peerSupportedAlgs: Iterable<String> = listOf(QuickPairKeyDerivation.ALG_X25519),
        requirePqc: Boolean = false,
        ttlMs: Int = EdgeQuickPairClient.MAX_TTL_MS,
        pollIntervalMs: Long = 2_000L,
        maxPollAttempts: Int = 90,
        callerLabel: String? = null,
        allowRePairPreviouslyRevoked: Boolean = false,
        isCancelled: () -> Boolean = { false },
    ): QuickPairOrchestrationResult = initiateQuickPair(
        baseUrl = baseUrl,
        localDeviceId = localDeviceId,
        privateKey = keyPair.private,
        spkiBytes = keyPair.public.encoded,
        targetDeviceId = targetDeviceId,
        targetDisplayName = targetDisplayName,
        localSupportsPqc = localSupportsPqc,
        peerSupportedAlgs = peerSupportedAlgs,
        requirePqc = requirePqc,
        ttlMs = ttlMs,
        pollIntervalMs = pollIntervalMs,
        maxPollAttempts = maxPollAttempts,
        callerLabel = callerLabel,
        allowRePairPreviouslyRevoked = allowRePairPreviouslyRevoked,
        isCancelled = isCancelled,
    )

    fun approveIncoming(
        baseUrl: String,
        localDeviceId: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        prompt: QuickPairIncomingPrompt,
        allowRePairPreviouslyRevoked: Boolean = false,
        localSupportsPqc: Boolean = false,
        requirePqc: Boolean = false,
    ): QuickPairOrchestrationResult {
        val promptCallerId = prompt.callerDeviceId.trim().lowercase(Locale.ROOT)
        val rawCallerId = prompt.rawItem.callerDeviceId.trim().lowercase(Locale.ROOT)
        require(promptCallerId == rawCallerId) {
            "Prompt callerDeviceId ($promptCallerId) does not match rawItem.callerDeviceId ($rawCallerId)."
        }

        val selection = QuickPairAlgorithmPolicy.selectAlgorithm(
            localSupportsPqc = localSupportsPqc,
            peerSupportedAlgs = listOf(prompt.rawItem.alg),
            requirePqc = requirePqc,
        )
        if (!selection.ok || selection.selectedAlg != prompt.rawItem.alg) {
            throw IllegalStateException(
                "Incoming quick-pair algorithm '${prompt.rawItem.alg}' rejected by policy: ${selection.error ?: "algorithm_mismatch"}",
            )
        }

        trustBridge.ensureNotBlockedByLocalRevocation(
            peerDeviceId = promptCallerId,
            allowRePairPreviouslyRevoked = allowRePairPreviouslyRevoked,
        )
        val signer = directoryService.createEs256PopSigner(privateKey, spkiBytes)
        return orchestrator.acceptPending(
            baseUrl = baseUrl,
            localDeviceId = localDeviceId,
            pendingItem = prompt.rawItem,
            popSigner = signer,
            onTrustEstablished = { peerId, pairSecretHex, _ ->
                trustBridge.commitEstablishedTrust(
                    peerDeviceId = peerId,
                    displayName = prompt.callerDisplayName,
                    pairSecretHex = pairSecretHex,
                    allowRePairPreviouslyRevoked = allowRePairPreviouslyRevoked,
                )
            },
        )
    }

    fun approveIncoming(
        baseUrl: String,
        localDeviceId: String,
        keyPair: KeyPair,
        prompt: QuickPairIncomingPrompt,
        allowRePairPreviouslyRevoked: Boolean = false,
        localSupportsPqc: Boolean = false,
        requirePqc: Boolean = false,
    ): QuickPairOrchestrationResult = approveIncoming(
        baseUrl = baseUrl,
        localDeviceId = localDeviceId,
        privateKey = keyPair.private,
        spkiBytes = keyPair.public.encoded,
        prompt = prompt,
        allowRePairPreviouslyRevoked = allowRePairPreviouslyRevoked,
        localSupportsPqc = localSupportsPqc,
        requirePqc = requirePqc,
    )

    fun rejectIncoming(
        baseUrl: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        requestId: String,
    ): EdgeQuickPairStatusOutcome = directoryService.rejectIncomingRequest(
        baseUrl = baseUrl,
        privateKey = privateKey,
        spkiBytes = spkiBytes,
        requestId = requestId,
    )

    fun rejectIncoming(
        baseUrl: String,
        keyPair: KeyPair,
        requestId: String,
    ): EdgeQuickPairStatusOutcome = rejectIncoming(baseUrl, keyPair.private, keyPair.public.encoded, requestId)

    fun revokeDevice(
        baseUrl: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        targetDeviceId: String,
        reason: String? = null,
    ): EdgeRevokeOutcome = trustBridge.revokeDeviceAndPersistTrust(
        baseUrl = baseUrl,
        privateKey = privateKey,
        spkiBytes = spkiBytes,
        targetDeviceId = targetDeviceId,
        reason = reason,
    )

    fun revokeDevice(
        baseUrl: String,
        keyPair: KeyPair,
        targetDeviceId: String,
        reason: String? = null,
    ): EdgeRevokeOutcome = revokeDevice(baseUrl, keyPair.private, keyPair.public.encoded, targetDeviceId, reason)
}
