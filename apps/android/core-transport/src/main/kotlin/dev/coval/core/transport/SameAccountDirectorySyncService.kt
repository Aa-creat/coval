package dev.coval.core.transport

import java.security.KeyPair
import java.security.PrivateKey
import java.util.Locale

data class SameAccountDirectorySnapshot(
    val ok: Boolean,
    val statusCode: Int,
    val subject: String?,
    val reconciliation: AccountTrustReconciliationResult?,
    val error: String? = null,
    val retryAfterSec: Int? = null,
)

/**
 * High-level Android service composing [EdgeAccountDirectoryClient], [AccountDeviceTrustReconciler],
 * [EdgeQuickPairClient], and [EdgeDeviceAuthSigner] for same-account directory sync, zero-auto-pair
 * reconciliation, explicit quick-pair inbox operations, and symmetric revocation (#173, #116, #133).
 *
 * Compatible with Android KeyStore non-exportable [PrivateKey] handles via `(privateKey, spkiBytes)`
 * overloads.
 */
class SameAccountDirectorySyncService(
    private val directoryClient: EdgeAccountDirectoryClient,
    private val quickPairClient: EdgeQuickPairClient,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    fun createEs256PopSigner(
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
    ): EdgeRequestPopSigner {
        require(spkiBytes.isNotEmpty()) { "spkiBytes must not be empty." }
        val spkiCopy = spkiBytes.copyOf()
        return { method, path, body ->
            EdgeDeviceAuthSigner.signEs256(
                privateKey = privateKey,
                spkiBytes = spkiCopy,
                method = method,
                path = path,
                body = body,
                timestampMs = clockMs(),
            )
        }
    }

    fun createEs256PopSigner(keyPair: KeyPair): EdgeRequestPopSigner =
        createEs256PopSigner(keyPair.private, keyPair.public.encoded)

    /**
     * Validates [localDeviceId] before issuing a PoP-signed `GET /v1/devices` call, reconciles
     * remote devices against [localTrustedDeviceIds] without ever auto-pairing, and invokes
     * [onPurgeLocalTrust] for every remotely revoked peer.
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
        val signer = createEs256PopSigner(privateKey, spkiBytes)
        val listOutcome = directoryClient.listDevices(
            baseUrl = baseUrl,
            accessJwt = null,
            popSigner = signer,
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

    fun listIncomingRequests(
        baseUrl: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
    ): EdgeQuickPairPendingOutcome {
        val signer = createEs256PopSigner(privateKey, spkiBytes)
        return quickPairClient.listPending(baseUrl = baseUrl, popSigner = signer)
    }

    fun listIncomingRequests(
        baseUrl: String,
        keyPair: KeyPair,
    ): EdgeQuickPairPendingOutcome = listIncomingRequests(baseUrl, keyPair.private, keyPair.public.encoded)

    fun rejectIncomingRequest(
        baseUrl: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        requestId: String,
    ): EdgeQuickPairStatusOutcome {
        val normalizedRequestId = normalizeRequestId(requestId)
        val signer = createEs256PopSigner(privateKey, spkiBytes)
        return quickPairClient.rejectOrCancel(
            baseUrl = baseUrl,
            requestId = normalizedRequestId,
            action = "reject",
            popSigner = signer,
        )
    }

    fun rejectIncomingRequest(
        baseUrl: String,
        keyPair: KeyPair,
        requestId: String,
    ): EdgeQuickPairStatusOutcome =
        rejectIncomingRequest(baseUrl, keyPair.private, keyPair.public.encoded, requestId)

    fun cancelOutgoingRequest(
        baseUrl: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        requestId: String,
    ): EdgeQuickPairStatusOutcome {
        val normalizedRequestId = normalizeRequestId(requestId)
        val signer = createEs256PopSigner(privateKey, spkiBytes)
        return quickPairClient.rejectOrCancel(
            baseUrl = baseUrl,
            requestId = normalizedRequestId,
            action = "cancel",
            popSigner = signer,
        )
    }

    fun cancelOutgoingRequest(
        baseUrl: String,
        keyPair: KeyPair,
        requestId: String,
    ): EdgeQuickPairStatusOutcome =
        cancelOutgoingRequest(baseUrl, keyPair.private, keyPair.public.encoded, requestId)

    fun revokeDeviceAndPurgeLocalTrust(
        baseUrl: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        targetDeviceId: String,
        reason: String? = null,
        onPurgeLocalTrust: ((normalizedDeviceId: String) -> Unit)? = null,
    ): EdgeRevokeOutcome {
        val normalizedTarget = normalizeHex64(targetDeviceId, "targetDeviceId")
        val signer = createEs256PopSigner(privateKey, spkiBytes)
        val outcome = directoryClient.revokeDevice(
            baseUrl = baseUrl,
            deviceId = normalizedTarget,
            reason = reason,
            accessJwt = null,
            popSigner = signer,
        )
        if (outcome.ok) {
            val returnedId = outcome.record?.deviceId
                ?.trim()
                ?.lowercase(Locale.ROOT)
                ?.takeIf { it.isNotEmpty() }
            if (returnedId == null || returnedId == normalizedTarget) {
                onPurgeLocalTrust?.invoke(normalizedTarget)
            }
        }
        return outcome
    }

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

    private fun normalizeRequestId(value: String): String {
        val trimmed = value.trim().lowercase(Locale.ROOT)
        require(trimmed.length in 32..64 && trimmed.all { it in '0'..'9' || it in 'a'..'f' }) {
            "requestId must be 32 to 64 hex characters."
        }
        return trimmed
    }
}
