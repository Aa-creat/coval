package dev.coval.core.transport

import java.util.Locale

data class QuickPairDirectoryEntry(
    val deviceId: String,
    val displayName: String,
    val alg: String,
    val state: AccountDeviceTrustState,
    val canInitiateQuickPair: Boolean,
    val isLocallyRevoked: Boolean,
    val requiresRePairConfirmation: Boolean,
)

data class QuickPairIncomingPrompt(
    val requestId: String,
    val callerDeviceId: String,
    val callerDisplayName: String,
    val alg: String,
    val isHybridPqc: Boolean,
    val remainingMs: Long,
    val requiresRePairConfirmation: Boolean,
    val rawItem: EdgeQuickPairItem,
)

data class QuickPairConsentSnapshot(
    val pairedDevices: List<QuickPairDirectoryEntry>,
    val quickPairCandidates: List<QuickPairDirectoryEntry>,
    val revokedDevices: List<QuickPairDirectoryEntry>,
    val incomingPrompts: List<QuickPairIncomingPrompt>,
)

/**
 * Pure coordinator projecting same-account directory reconciliation and incoming quick-pair
 * requests into deterministic single-step consent UI state, symmetric with Windows
 * `QuickPairConsentCoordinator.cs` (#173, #133).
 */
object QuickPairConsentCoordinator {
    fun buildSnapshot(
        localDeviceId: String,
        reconciliation: AccountTrustReconciliationResult,
        pendingItems: Iterable<EdgeQuickPairItem>,
        locallyRevokedDeviceIds: Iterable<String>,
        nowEpochMs: Long,
    ): QuickPairConsentSnapshot {
        val selfId = requireHex64(localDeviceId, "localDeviceId")
        val localRevoked = HashSet<String>()
        for (raw in locallyRevokedDeviceIds) {
            tryNormalizeHex64(raw)?.let { localRevoked.add(it) }
        }

        val paired = mutableListOf<QuickPairDirectoryEntry>()
        val candidates = mutableListOf<QuickPairDirectoryEntry>()
        val revoked = mutableListOf<QuickPairDirectoryEntry>()

        for (device in reconciliation.devices) {
            val normId = tryNormalizeHex64(device.deviceId) ?: continue
            if (normId == selfId) continue

            val isLocallyRevoked = localRevoked.contains(normId)
            val fallbackName = normId.substring(0, 12)
            val displayName = QuickPairTrustStoreCodec.sanitizeDisplayName(
                if (device.label.isNullOrBlank()) fallbackName else device.label,
            )

            val entry = QuickPairDirectoryEntry(
                deviceId = normId,
                displayName = displayName,
                alg = device.alg,
                state = device.state,
                canInitiateQuickPair = device.canInitiateQuickPair &&
                    device.state == AccountDeviceTrustState.UNPAIRED_SAME_ACCOUNT,
                isLocallyRevoked = isLocallyRevoked,
                requiresRePairConfirmation = isLocallyRevoked &&
                    device.state == AccountDeviceTrustState.UNPAIRED_SAME_ACCOUNT,
            )

            when (device.state) {
                AccountDeviceTrustState.PAIRED -> {
                    if (isLocallyRevoked) {
                        revoked += entry.copy(canInitiateQuickPair = false)
                    } else {
                        paired += entry
                    }
                }
                AccountDeviceTrustState.UNPAIRED_SAME_ACCOUNT -> candidates += entry
                AccountDeviceTrustState.REVOKED_REMOTE -> {
                    revoked += entry.copy(canInitiateQuickPair = false)
                }
            }
        }

        val dedupedPrompts = linkedMapOf<String, EdgeQuickPairItem>()
        for (item in pendingItems) {
            if (!item.status.trim().equals("pending", ignoreCase = true)) continue
            if (item.expiresAtMs <= nowEpochMs) continue
            if (item.requestId.isBlank() || item.callerEphemeralPubKeyB64.isNullOrBlank()) continue

            val callerId = tryNormalizeHex64(item.callerDeviceId) ?: continue
            val targetId = tryNormalizeHex64(item.targetDeviceId) ?: continue
            if (targetId != selfId || callerId == selfId) continue

            val reqId = item.requestId.trim().lowercase(Locale.ROOT)
            val existing = dedupedPrompts[reqId]
            if (existing == null || item.createdAtMs >= existing.createdAtMs) {
                dedupedPrompts[reqId] = item
            }
        }

        val prompts = dedupedPrompts.entries
            .map { (reqId, item) ->
                val callerId = item.callerDeviceId.trim().lowercase(Locale.ROOT)
                val alg = item.alg.trim()
                val fallbackName = callerId.substring(0, 12)
                val callerName = QuickPairTrustStoreCodec.sanitizeDisplayName(
                    if (item.callerLabel.isNullOrBlank()) fallbackName else item.callerLabel,
                )
                QuickPairIncomingPrompt(
                    requestId = reqId,
                    callerDeviceId = callerId,
                    callerDisplayName = callerName,
                    alg = alg,
                    isHybridPqc = alg == QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
                    remainingMs = item.expiresAtMs - nowEpochMs,
                    requiresRePairConfirmation = localRevoked.contains(callerId),
                    rawItem = item,
                )
            }
            .sortedWith(compareBy<QuickPairIncomingPrompt> { it.remainingMs }.thenBy { it.requestId })

        paired.sortBy { it.deviceId }
        candidates.sortBy { it.deviceId }
        revoked.sortBy { it.deviceId }

        return QuickPairConsentSnapshot(
            pairedDevices = paired,
            quickPairCandidates = candidates,
            revokedDevices = revoked,
            incomingPrompts = prompts,
        )
    }

    private fun requireHex64(value: String, paramName: String): String {
        return tryNormalizeHex64(value)
            ?: throw IllegalArgumentException("$paramName must be 64 hex characters.")
    }

    private fun tryNormalizeHex64(value: String?): String? {
        if (value.isNullOrBlank()) return null
        val norm = value.trim().lowercase(Locale.ROOT)
        return if (QuickPairTrustStoreCodec.isLowerHex64(norm)) norm else null
    }
}
