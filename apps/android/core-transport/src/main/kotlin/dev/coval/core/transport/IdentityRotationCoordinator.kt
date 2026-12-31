package dev.coval.core.transport

import java.util.Base64

data class IdentityRotationApplyResult(
    val applied: Boolean,
    val errorCode: String? = null,
    val oldDeviceId: String? = null,
    val newDeviceId: String? = null,
    val newAlg: String? = null,
    val preservedPairSecret: Boolean = false,
)

/**
 * Thread-safe coordinator that signs and applies verified identity key rotations
 * (e.g., ES256 -> ML-DSA-65/87) against [QuickPairTrustStore] without forcing manual re-pairing
 * (#133 Phase C).
 */
class IdentityRotationCoordinator(
    private val trustStore: QuickPairTrustStore,
    private val maxSkewMs: Long = IdentityRotationCodec.DEFAULT_MAX_SKEW_MS,
    private val maxReplayEntries: Int = 256,
) {
    private val gate = Any()
    private val seenNonces = LinkedHashSet<String>()

    init {
        require(maxSkewMs >= 0L) { "maxSkewMs must be non-negative." }
        require(maxReplayEntries > 0) { "maxReplayEntries must be positive." }
    }

    /**
     * Verifies [payload] against [oldSpkiDer] and atomically migrates the trusted peer record
     * from `oldDeviceId` to `newDeviceId`, preserving `displayName` and `pairSecretHex`.
     * Fails closed if `oldDeviceId` is untrusted/revoked, `newDeviceId` is revoked/colliding,
     * or `(oldDeviceId, nonceHex)` has already been applied.
     */
    fun applyRotation(
        payload: IdentityRotationPayload,
        oldSpkiDer: ByteArray,
        nowMs: Long,
        monoMs: Long,
        customVerifier: IdentitySignatureVerifier? = null,
    ): IdentityRotationApplyResult {
        val verification = IdentityRotationCodec.verify(
            payload = payload,
            oldSpkiDer = oldSpkiDer,
            nowMs = nowMs,
            maxSkewMs = maxSkewMs,
            customVerifier = customVerifier,
        )
        if (!verification.isValid) {
            return fail(verification.errorCode ?: "verification_failed")
        }

        val oldId = verification.oldDeviceId ?: return fail("invalid_device_id")
        val newId = verification.newDeviceId ?: return fail("invalid_device_id")
        val newAlg = verification.newAlg ?: return fail("unsupported_alg")
        val replayKey = "$oldId|${payload.nonceHex}"

        synchronized(gate) {
            if (seenNonces.contains(replayKey)) {
                return fail("replayed_rotation_nonce")
            }
            if (trustStore.isRevoked(oldId)) {
                return fail("old_device_revoked")
            }
            val oldRecord = trustStore.listTrusted().firstOrNull { it.deviceId == oldId }
                ?: return fail("old_device_not_trusted")
            if (trustStore.isRevoked(newId)) {
                return fail("new_device_revoked")
            }
            if (trustStore.isTrusted(newId)) {
                return fail("new_device_already_trusted")
            }

            trustStore.trust(
                deviceId = newId,
                displayName = oldRecord.displayName,
                monoMs = monoMs,
                pairSecretHex = oldRecord.pairSecretHex,
            )
            trustStore.unpair(oldId)
            recordReplayKeyLocked(replayKey)

            return IdentityRotationApplyResult(
                applied = true,
                oldDeviceId = oldId,
                newDeviceId = newId,
                newAlg = newAlg,
                preservedPairSecret = !oldRecord.pairSecretHex.isNullOrBlank(),
            )
        }
    }

    private fun recordReplayKeyLocked(replayKey: String) {
        if (seenNonces.contains(replayKey)) {
            seenNonces.remove(replayKey)
        } else if (seenNonces.size >= maxReplayEntries) {
            val oldest = seenNonces.iterator().next()
            seenNonces.remove(oldest)
        }
        seenNonces.add(replayKey)
    }

    companion object {
        /**
         * Creates a dual-signed [IdentityRotationPayload] using any algorithm-agnostic
         * [IdentityKeyProvider] pair (such as ES256 -> ES256 or ES256 -> ML-DSA-65/87).
         */
        fun createSignedRotation(
            oldProvider: IdentityKeyProvider,
            newProvider: IdentityKeyProvider,
            issuedAtMs: Long,
            nonceHex: String,
        ): IdentityRotationPayload {
            require(isValidNonceHex(nonceHex)) { "Invalid nonceHex." }
            val oldId = oldProvider.deviceId
            val newId = newProvider.deviceId
            require(oldId != newId) { "New identity key must differ from old identity key." }
            val oldAlg = oldProvider.wireAlgorithm
            val newAlg = newProvider.wireAlgorithm
            require(IdentityRotationCodec.isSupportedAlg(oldAlg)) { "Unsupported oldAlg: $oldAlg" }
            require(IdentityRotationCodec.isSupportedAlg(newAlg)) { "Unsupported newAlg: $newAlg" }

            val newSpki = newProvider.exportSubjectPublicKeyInfo()
            val newSpkiB64 = encodeBase64Url(newSpki)
            val canonical = IdentityRotationCodec.buildCanonicalMessage(
                oldDeviceId = oldId,
                newDeviceId = newId,
                oldAlg = oldAlg,
                newAlg = newAlg,
                newSpkiBase64Url = newSpkiB64,
                issuedAtMs = issuedAtMs,
                nonceHex = nonceHex,
            )
            val oldSig = oldProvider.signData(canonical)
            val newSig = newProvider.signData(canonical)

            return IdentityRotationPayload(
                oldDeviceId = oldId,
                newDeviceId = newId,
                oldAlg = oldAlg,
                newAlg = newAlg,
                newSpkiBase64Url = newSpkiB64,
                issuedAtMs = issuedAtMs,
                nonceHex = nonceHex,
                endorsementSigBase64Url = encodeBase64Url(oldSig),
                newKeyPopSigBase64Url = encodeBase64Url(newSig),
            )
        }

        private fun encodeBase64Url(bytes: ByteArray): String =
            Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

        private fun isValidNonceHex(value: String): Boolean =
            value.length in 32..128 && (value.length and 1) == 0 &&
                value.all { (it in '0'..'9') || (it in 'a'..'f') }

        private fun fail(code: String) = IdentityRotationApplyResult(applied = false, errorCode = code)
    }
}
