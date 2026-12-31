package dev.coval.core.transport

import java.security.SecureRandom

data class QuickPairInitiatorOffer(
    val callerEphemeralPubKeyB64: String,
)

data class QuickPairResponderAnswer(
    val responderEphemeralPubKeyB64: String,
    val kemCiphertextB64: String?,
    val pairSecretHex: String,
)

/**
 * Pluggable ephemeral key-exchange provider for same-account cross-network Quick Pairing (#173, #133).
 */
interface QuickPairKeyExchange {
    fun createOffer(alg: String): QuickPairInitiatorOffer

    fun completeInitiator(
        requestId: String,
        alg: String,
        localDeviceId: String,
        peerDeviceId: String,
        responderEphemeralPubKeyB64: String,
        kemCiphertextB64: String?,
    ): String

    fun respond(
        requestId: String,
        alg: String,
        callerDeviceId: String,
        localDeviceId: String,
        callerEphemeralPubKeyB64: String,
    ): QuickPairResponderAnswer
}

enum class QuickPairOrchestrationState {
    ACCEPTED,
    REJECTED,
    CANCELLED,
    EXPIRED,
    FAILED,
}

data class QuickPairOrchestrationResult(
    val state: QuickPairOrchestrationState,
    val requestId: String? = null,
    val peerDeviceId: String? = null,
    val alg: String? = null,
    val pairSecretHex: String? = null,
    val error: String? = null,
)

/**
 * Symmetric zero-auto-pair, single-step consent orchestrator over [EdgeQuickPairClient].
 * Never persists trust unless explicit peer consent succeeds end-to-end.
 */
class QuickPairOrchestrator(
    private val client: EdgeQuickPairClient,
    private val keyExchange: QuickPairKeyExchange,
    private val sleepMs: (Long) -> Unit = { ms -> if (ms > 0L) Thread.sleep(ms) },
    private val requestIdGenerator: () -> String = ::generateRequestId,
) {
    fun initiateAndPoll(
        baseUrl: String,
        localDeviceId: String,
        targetDeviceId: String,
        alg: String = EdgeQuickPairClient.ALG_X25519,
        ttlMs: Int = EdgeQuickPairClient.MAX_TTL_MS,
        pollIntervalMs: Long = 2_000L,
        maxPollAttempts: Int = 90,
        callerLabel: String? = null,
        popSigner: EdgeRequestPopSigner? = null,
        isCancelled: () -> Boolean = { false },
        onTrustEstablished: ((peerDeviceId: String, pairSecretHex: String, alg: String) -> Unit)? = null,
    ): QuickPairOrchestrationResult {
        val localId = normalizeHex64(localDeviceId, "localDeviceId")
        val targetId = normalizeHex64(targetDeviceId, "targetDeviceId")
        require(localId != targetId) { "Cannot quick-pair a device with itself." }
        require(maxPollAttempts > 0) { "maxPollAttempts must be positive." }
        require(pollIntervalMs >= 0L) { "pollIntervalMs cannot be negative." }

        val requestId = requestIdGenerator()
        val offer = keyExchange.createOffer(alg)
        val created = client.createRequest(
            baseUrl = baseUrl,
            requestId = requestId,
            targetDeviceId = targetId,
            callerEphemeralPubKeyB64 = offer.callerEphemeralPubKeyB64,
            alg = alg,
            ttlMs = ttlMs,
            callerLabel = callerLabel,
            popSigner = popSigner,
        )
        if (!created.ok) {
            return QuickPairOrchestrationResult(
                state = QuickPairOrchestrationState.FAILED,
                requestId = requestId,
                peerDeviceId = targetId,
                alg = alg,
                error = created.error ?: "http_${created.statusCode}",
            )
        }

        for (attempt in 0 until maxPollAttempts) {
            if (isCancelled()) {
                tryCancelBestEffort(baseUrl, requestId, popSigner)
                return QuickPairOrchestrationResult(
                    state = QuickPairOrchestrationState.CANCELLED,
                    requestId = requestId,
                    peerDeviceId = targetId,
                    alg = alg,
                )
            }

            val status = client.getStatus(baseUrl, requestId, popSigner)
            if (status.statusCode == 404) {
                return QuickPairOrchestrationResult(
                    state = QuickPairOrchestrationState.EXPIRED,
                    requestId = requestId,
                    peerDeviceId = targetId,
                    alg = alg,
                    error = status.error ?: "pair_request_not_found",
                )
            }
            if (!status.ok) {
                return QuickPairOrchestrationResult(
                    state = QuickPairOrchestrationState.FAILED,
                    requestId = requestId,
                    peerDeviceId = targetId,
                    alg = alg,
                    error = status.error ?: "http_${status.statusCode}",
                )
            }

            when (status.status ?: status.request?.status) {
                "accepted" -> {
                    val reportedAlg = status.request?.alg
                    if (!reportedAlg.isNullOrBlank() && reportedAlg != alg) {
                        return QuickPairOrchestrationResult(
                            state = QuickPairOrchestrationState.FAILED,
                            requestId = requestId,
                            peerDeviceId = targetId,
                            alg = alg,
                            error = "alg_mismatch",
                        )
                    }
                    val responderPub = status.request?.responderEphemeralPubKeyB64
                    if (responderPub.isNullOrBlank()) {
                        return QuickPairOrchestrationResult(
                            state = QuickPairOrchestrationState.FAILED,
                            requestId = requestId,
                            peerDeviceId = targetId,
                            alg = alg,
                            error = "missing_responder_ephemeral_key",
                        )
                    }
                    val pairSecretHex = keyExchange.completeInitiator(
                        requestId = requestId,
                        alg = alg,
                        localDeviceId = localId,
                        peerDeviceId = targetId,
                        responderEphemeralPubKeyB64 = responderPub,
                        kemCiphertextB64 = status.request.kemCiphertextB64,
                    )
                    onTrustEstablished?.invoke(targetId, pairSecretHex, alg)
                    return QuickPairOrchestrationResult(
                        state = QuickPairOrchestrationState.ACCEPTED,
                        requestId = requestId,
                        peerDeviceId = targetId,
                        alg = alg,
                        pairSecretHex = pairSecretHex,
                    )
                }
                "rejected" -> return QuickPairOrchestrationResult(
                    state = QuickPairOrchestrationState.REJECTED,
                    requestId = requestId,
                    peerDeviceId = targetId,
                    alg = alg,
                )
                "cancelled" -> return QuickPairOrchestrationResult(
                    state = QuickPairOrchestrationState.CANCELLED,
                    requestId = requestId,
                    peerDeviceId = targetId,
                    alg = alg,
                )
                "expired" -> return QuickPairOrchestrationResult(
                    state = QuickPairOrchestrationState.EXPIRED,
                    requestId = requestId,
                    peerDeviceId = targetId,
                    alg = alg,
                    error = status.error ?: "pair_request_expired",
                )
            }

            if (attempt + 1 < maxPollAttempts) {
                try {
                    sleepMs(pollIntervalMs)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    tryCancelBestEffort(baseUrl, requestId, popSigner)
                    return QuickPairOrchestrationResult(
                        state = QuickPairOrchestrationState.CANCELLED,
                        requestId = requestId,
                        peerDeviceId = targetId,
                        alg = alg,
                    )
                }
            }
        }

        tryCancelBestEffort(baseUrl, requestId, popSigner)
        return QuickPairOrchestrationResult(
            state = QuickPairOrchestrationState.EXPIRED,
            requestId = requestId,
            peerDeviceId = targetId,
            alg = alg,
            error = "poll_timeout",
        )
    }

    fun listPending(
        baseUrl: String,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeQuickPairPendingOutcome = client.listPending(baseUrl, popSigner)

    fun acceptPending(
        baseUrl: String,
        localDeviceId: String,
        pendingItem: EdgeQuickPairItem,
        popSigner: EdgeRequestPopSigner? = null,
        onTrustEstablished: ((peerDeviceId: String, pairSecretHex: String, alg: String) -> Unit)? = null,
    ): QuickPairOrchestrationResult {
        val localId = normalizeHex64(localDeviceId, "localDeviceId")
        val callerId = normalizeHex64(pendingItem.callerDeviceId, "pendingItem.callerDeviceId")
        val targetId = normalizeHex64(pendingItem.targetDeviceId, "pendingItem.targetDeviceId")
        require(targetId == localId) { "Pending request targetDeviceId does not match localDeviceId." }
        require(callerId != localId) { "Cannot accept a self-pairing request." }
        val callerPub = pendingItem.callerEphemeralPubKeyB64
        require(!callerPub.isNullOrBlank()) { "Pending request is missing callerEphemeralPubKeyB64." }

        val answer = keyExchange.respond(
            requestId = pendingItem.requestId,
            alg = pendingItem.alg,
            callerDeviceId = callerId,
            localDeviceId = localId,
            callerEphemeralPubKeyB64 = callerPub,
        )
        val accepted = client.acceptRequest(
            baseUrl = baseUrl,
            requestId = pendingItem.requestId,
            responderEphemeralPubKeyB64 = answer.responderEphemeralPubKeyB64,
            alg = pendingItem.alg,
            kemCiphertextB64 = answer.kemCiphertextB64,
            popSigner = popSigner,
        )
        if (!accepted.ok) {
            return QuickPairOrchestrationResult(
                state = QuickPairOrchestrationState.FAILED,
                requestId = pendingItem.requestId,
                peerDeviceId = callerId,
                alg = pendingItem.alg,
                error = accepted.error ?: "http_${accepted.statusCode}",
            )
        }
        onTrustEstablished?.invoke(callerId, answer.pairSecretHex, pendingItem.alg)
        return QuickPairOrchestrationResult(
            state = QuickPairOrchestrationState.ACCEPTED,
            requestId = pendingItem.requestId,
            peerDeviceId = callerId,
            alg = pendingItem.alg,
            pairSecretHex = answer.pairSecretHex,
        )
    }

    fun rejectPending(
        baseUrl: String,
        requestId: String,
        popSigner: EdgeRequestPopSigner? = null,
    ): EdgeQuickPairStatusOutcome = client.rejectOrCancel(baseUrl, requestId, "reject", popSigner)

    private fun tryCancelBestEffort(
        baseUrl: String,
        requestId: String,
        popSigner: EdgeRequestPopSigner?,
    ) {
        try {
            client.rejectOrCancel(baseUrl, requestId, "cancel", popSigner)
        } catch (_: Exception) {
            // Best-effort server cleanup on local cancellation or timeout.
        }
    }

    companion object {
        private val HEX_64 = Regex("^[0-9a-f]{64}$")
        private val RANDOM = SecureRandom()

        private fun generateRequestId(): String {
            val bytes = ByteArray(16)
            RANDOM.nextBytes(bytes)
            return bytes.joinToString("") { "%02x".format(it) }
        }

        private fun normalizeHex64(value: String, field: String): String {
            val trimmed = value.trim().lowercase()
            require(HEX_64.matches(trimmed)) { "$field must be 64 hex characters." }
            return trimmed
        }
    }
}
