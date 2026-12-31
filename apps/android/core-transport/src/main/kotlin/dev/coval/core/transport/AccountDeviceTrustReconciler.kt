package dev.coval.core.transport

enum class AccountDeviceTrustState {
    PAIRED,
    UNPAIRED_SAME_ACCOUNT,
    REVOKED_REMOTE,
}

data class AccountDirectoryDeviceSummary(
    val deviceId: String,
    val alg: String,
    val isRevoked: Boolean,
    val label: String? = null,
)

data class ReconciledAccountDevice(
    val deviceId: String,
    val alg: String,
    val state: AccountDeviceTrustState,
    val canInitiateQuickPair: Boolean,
    val mustPurgeLocalTrust: Boolean,
    val label: String? = null,
)

data class AccountTrustReconciliationResult(
    val devices: List<ReconciledAccountDevice>,
    val deviceIdsToPurgeFromLocalTrust: List<String>,
    val quickPairCandidateDeviceIds: List<String>,
)

/**
 * Reconciles remote same-account directory devices against the local TrustStore
 * (spec/protocol.md §2.3-§2.4, Issues #173 & #116).
 * Symmetric with Windows Coval.Core.Security.AccountDeviceTrustReconciler.
 */
object AccountDeviceTrustReconciler {
    fun reconcile(
        localDeviceId: String,
        directoryDevices: Iterable<AccountDirectoryDeviceSummary>,
        localTrustedDeviceIds: Iterable<String>,
    ): AccountTrustReconciliationResult {
        val selfId = normalizeHex64(localDeviceId)
        val trustedSet = HashSet<String>()
        for (raw in localTrustedDeviceIds) {
            tryNormalizeHex64(raw)?.let { trustedSet.add(it) }
        }

        // Deduplicate by normalized deviceId; fail closed if any duplicate reports revoked.
        val deduped = LinkedHashMap<String, AccountDirectoryDeviceSummary>()
        for (item in directoryDevices) {
            val normId = tryNormalizeHex64(item.deviceId) ?: continue
            if (normId == selfId) continue
            val existing = deduped[normId]
            if (existing != null) {
                deduped[normId] = existing.copy(
                    isRevoked = existing.isRevoked || item.isRevoked,
                    label = item.label?.takeIf { it.isNotBlank() } ?: existing.label,
                )
            } else {
                deduped[normId] = item.copy(deviceId = normId)
            }
        }

        val devices = ArrayList<ReconciledAccountDevice>(deduped.size)
        val toPurge = ArrayList<String>()
        val quickPairCandidates = ArrayList<String>()

        for ((id, entry) in deduped) {
            val locallyTrusted = id in trustedSet
            when {
                entry.isRevoked -> {
                    if (locallyTrusted) toPurge.add(id)
                    devices.add(
                        ReconciledAccountDevice(
                            deviceId = id,
                            alg = entry.alg,
                            state = AccountDeviceTrustState.REVOKED_REMOTE,
                            canInitiateQuickPair = false,
                            mustPurgeLocalTrust = locallyTrusted,
                            label = entry.label,
                        ),
                    )
                }
                locallyTrusted -> {
                    devices.add(
                        ReconciledAccountDevice(
                            deviceId = id,
                            alg = entry.alg,
                            state = AccountDeviceTrustState.PAIRED,
                            canInitiateQuickPair = false,
                            mustPurgeLocalTrust = false,
                            label = entry.label,
                        ),
                    )
                }
                else -> {
                    quickPairCandidates.add(id)
                    devices.add(
                        ReconciledAccountDevice(
                            deviceId = id,
                            alg = entry.alg,
                            state = AccountDeviceTrustState.UNPAIRED_SAME_ACCOUNT,
                            canInitiateQuickPair = true,
                            mustPurgeLocalTrust = false,
                            label = entry.label,
                        ),
                    )
                }
            }
        }

        return AccountTrustReconciliationResult(devices, toPurge, quickPairCandidates)
    }

    private fun normalizeHex64(value: String): String =
        requireNotNull(tryNormalizeHex64(value)) { "deviceId must be 64 lowercase hex characters." }

    private fun tryNormalizeHex64(value: String?): String? {
        if (value.isNullOrBlank()) return null
        val norm = value.trim().lowercase()
        if (norm.length != 64 || !norm.all { it in '0'..'9' || it in 'a'..'f' }) return null
        return norm
    }
}
