package dev.coval.core.transport

import java.security.KeyPair
import java.security.PrivateKey
import java.util.Locale

/**
 * Composes [EdgeEnrollmentCoordinator], [AccountDeviceTrustReconciler], and
 * [QuickPairOrchestrator] into a single high-level Android service for same-account
 * device directory sync, zero-auto-pair reconciliation, explicit-consent quick pairing,
 * and symmetric remote+local revocation (#173, #116, #133).
 *
 * Symmetric with Windows `SameAccountQuickPairService.cs`. Compatible with Android
 * KeyStore non-exportable [PrivateKey] handles via `(privateKey, spkiBytes)` overloads.
 */
class SameAccountQuickPairService(
    private val enrollment: EdgeEnrollmentCoordinator,
    private val orchestrator: QuickPairOrchestrator,
) {
    /**
     * Syncs the same-account device directory using per-device PoP authentication,
     * reconciles against [localTrustedDeviceIds] without ever auto-pairing, and invokes
     * [onPurgeLocalTrust] for any remotely revoked peer.
     */
    fun refreshDirectoryAndReconcile(
        baseUrl: String,
        localDeviceId: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        localTrustedDeviceIds: Iterable<String>,
        onPurgeLocalTrust: ((normalizedDeviceId: String) -> Unit)? = null,
    ): SameAccountDirectorySnapshot {
        val normalizedLocalId = normalizeHex64(localDeviceId, "localDeviceId")
        val listOutcome = enrollment.syncDevices(
            baseUrl = baseUrl,
            privateKey = privateKey,
            spkiBytes = spkiBytes,
        )
        if (!listOutcome.ok) {
            return SameAccountDirectorySnapshot(
                ok = false,
                statusCode = listOutcome.statusCode,
                subject = listOutcome.subject,
                reconciliation = null,
                error = listOutcome.error ?: "http_${listOutcome.statusCode}",
                retryAfterSec = listOutcome.retryAfterSec,
            )
        }

        val summaries = listOutcome.devices.map { record ->
            AccountDirectoryDeviceSummary(
                deviceId = record.deviceId,
                alg = record.alg,
                isRevoked = record.isRevoked,
                label = record.label,
            )
        }
        val reconciled = AccountDeviceTrustReconciler.reconcile(
            localDeviceId = normalizedLocalId,
            directoryDevices = summaries,
            localTrustedDeviceIds = localTrustedDeviceIds,
        )
        if (onPurgeLocalTrust != null) {
            for (revokedId in reconciled.deviceIdsToPurgeFromLocalTrust) {
                onPurgeLocalTrust(revokedId)
            }
        }
        return SameAccountDirectorySnapshot(
            ok = true,
            statusCode = listOutcome.statusCode,
            subject = listOutcome.subject,
            reconciliation = reconciled,
        )
    }

    fun refreshDirectoryAndReconcile(
        baseUrl: String,
        localDeviceId: String,
        keyPair: KeyPair,
        localTrustedDeviceIds: Iterable<String>,
        onPurgeLocalTrust: ((normalizedDeviceId: String) -> Unit)? = null,
    ): SameAccountDirectorySnapshot = refreshDirectoryAndReconcile(
        baseUrl = baseUrl,
        localDeviceId = localDeviceId,
        privateKey = keyPair.private,
        spkiBytes = keyPair.public.encoded,
        localTrustedDeviceIds = localTrustedDeviceIds,
        onPurgeLocalTrust = onPurgeLocalTrust,
    )

    fun startQuickPair(
        baseUrl: String,
        localDeviceId: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        targetDeviceId: String,
        alg: String = EdgeQuickPairClient.ALG_X25519,
        ttlMs: Int = EdgeQuickPairClient.MAX_TTL_MS,
        pollIntervalMs: Long = 2_000L,
        maxPollAttempts: Int = 90,
        callerLabel: String? = null,
        isCancelled: () -> Boolean = { false },
        onTrustEstablished: ((peerDeviceId: String, pairSecretHex: String, alg: String) -> Unit)? = null,
    ): QuickPairOrchestrationResult {
        val popSigner = enrollment.createEs256PopSigner(privateKey, spkiBytes)
        return orchestrator.initiateAndPoll(
            baseUrl = baseUrl,
            localDeviceId = localDeviceId,
            targetDeviceId = targetDeviceId,
            alg = alg,
            ttlMs = ttlMs,
            pollIntervalMs = pollIntervalMs,
            maxPollAttempts = maxPollAttempts,
            callerLabel = callerLabel,
            popSigner = popSigner,
            isCancelled = isCancelled,
            onTrustEstablished = onTrustEstablished,
        )
    }

    fun startQuickPair(
        baseUrl: String,
        localDeviceId: String,
        keyPair: KeyPair,
        targetDeviceId: String,
        alg: String = EdgeQuickPairClient.ALG_X25519,
        ttlMs: Int = EdgeQuickPairClient.MAX_TTL_MS,
        pollIntervalMs: Long = 2_000L,
        maxPollAttempts: Int = 90,
        callerLabel: String? = null,
        isCancelled: () -> Boolean = { false },
        onTrustEstablished: ((peerDeviceId: String, pairSecretHex: String, alg: String) -> Unit)? = null,
    ): QuickPairOrchestrationResult = startQuickPair(
        baseUrl = baseUrl,
        localDeviceId = localDeviceId,
        privateKey = keyPair.private,
        spkiBytes = keyPair.public.encoded,
        targetDeviceId = targetDeviceId,
        alg = alg,
        ttlMs = ttlMs,
        pollIntervalMs = pollIntervalMs,
        maxPollAttempts = maxPollAttempts,
        callerLabel = callerLabel,
        isCancelled = isCancelled,
        onTrustEstablished = onTrustEstablished,
    )

    fun listIncomingRequests(
        baseUrl: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
    ): EdgeQuickPairPendingOutcome {
        val popSigner = enrollment.createEs256PopSigner(privateKey, spkiBytes)
        return orchestrator.listPending(baseUrl = baseUrl, popSigner = popSigner)
    }

    fun listIncomingRequests(
        baseUrl: String,
        keyPair: KeyPair,
    ): EdgeQuickPairPendingOutcome = listIncomingRequests(baseUrl, keyPair.private, keyPair.public.encoded)

    fun approveIncomingRequest(
        baseUrl: String,
        localDeviceId: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        pendingItem: EdgeQuickPairItem,
        onTrustEstablished: ((peerDeviceId: String, pairSecretHex: String, alg: String) -> Unit)? = null,
    ): QuickPairOrchestrationResult {
        val popSigner = enrollment.createEs256PopSigner(privateKey, spkiBytes)
        return orchestrator.acceptPending(
            baseUrl = baseUrl,
            localDeviceId = localDeviceId,
            pendingItem = pendingItem,
            popSigner = popSigner,
            onTrustEstablished = onTrustEstablished,
        )
    }

    fun approveIncomingRequest(
        baseUrl: String,
        localDeviceId: String,
        keyPair: KeyPair,
        pendingItem: EdgeQuickPairItem,
        onTrustEstablished: ((peerDeviceId: String, pairSecretHex: String, alg: String) -> Unit)? = null,
    ): QuickPairOrchestrationResult = approveIncomingRequest(
        baseUrl = baseUrl,
        localDeviceId = localDeviceId,
        privateKey = keyPair.private,
        spkiBytes = keyPair.public.encoded,
        pendingItem = pendingItem,
        onTrustEstablished = onTrustEstablished,
    )

    fun rejectIncomingRequest(
        baseUrl: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        requestId: String,
    ): EdgeQuickPairStatusOutcome {
        val popSigner = enrollment.createEs256PopSigner(privateKey, spkiBytes)
        return orchestrator.rejectPending(baseUrl = baseUrl, requestId = requestId, popSigner = popSigner)
    }

    fun rejectIncomingRequest(
        baseUrl: String,
        keyPair: KeyPair,
        requestId: String,
    ): EdgeQuickPairStatusOutcome =
        rejectIncomingRequest(baseUrl, keyPair.private, keyPair.public.encoded, requestId)

    fun revokeDeviceAndPurgeLocalTrust(
        baseUrl: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        targetDeviceId: String,
        reason: String? = null,
        onPurgeLocalTrust: ((normalizedDeviceId: String) -> Unit)? = null,
    ): EdgeRevokeOutcome = enrollment.revokeDevice(
        baseUrl = baseUrl,
        privateKey = privateKey,
        spkiBytes = spkiBytes,
        targetDeviceId = targetDeviceId,
        reason = reason,
        onLocalRevoked = onPurgeLocalTrust,
    )

    fun revokeDeviceAndPurgeLocalTrust(
        baseUrl: String,
        keyPair: KeyPair,
        targetDeviceId: String,
        reason: String? = null,
        onPurgeLocalTrust: ((normalizedDeviceId: String) -> Unit)? = null,
    ): EdgeRevokeOutcome = revokeDeviceAndPurgeLocalTrust(
        baseUrl = baseUrl,
        privateKey = keyPair.private,
        spkiBytes = keyPair.public.encoded,
        targetDeviceId = targetDeviceId,
        reason = reason,
        onPurgeLocalTrust = onPurgeLocalTrust,
    )

    private fun normalizeHex64(value: String, name: String): String {
        val trimmed = value.trim().lowercase(Locale.ROOT)
        require(trimmed.length == 64 && trimmed.all { it in '0'..'9' || it in 'a'..'f' }) {
            "$name must be 64 hex characters."
        }
        return trimmed
    }
}
