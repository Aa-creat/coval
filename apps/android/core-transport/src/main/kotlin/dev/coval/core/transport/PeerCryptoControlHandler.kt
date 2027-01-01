package dev.coval.core.transport

import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

data class IdentityRotateControlOutcome(
    val result: IdentityRotationApplyResult,
    val ackPayloadJson: String,
)

/**
 * Wires [PqcRuntimeProviderRegistry], [CryptoCapabilitiesCodec], and
 * [IdentityRotationCoordinator] into live peer control-channel envelopes
 * (`hello`/`hello_ack` capability negotiation and `identity_rotate`/`identity_rotate_ack`),
 * symmetric with Windows `PeerCryptoControlHandler.cs` (#133).
 */
class PeerCryptoControlHandler(
    trustStore: QuickPairTrustStore,
    private val providerRegistry: PqcRuntimeProviderRegistry = PqcRuntimeProviderRegistry.DEFAULT,
    private val rotationCoordinator: IdentityRotationCoordinator = IdentityRotationCoordinator(trustStore),
) {
    fun buildLocalCapabilities(): CryptoCapabilities =
        providerRegistry.buildLocalCapabilities()

    fun buildLocalCapabilitiesJson(): String =
        CryptoCapabilitiesCodec.serialize(buildLocalCapabilities())

    fun negotiateHelloCapabilities(remoteCapabilitiesJson: String?): CryptoNegotiationResult {
        val local = providerRegistry.buildLocalCapabilities()
        val remote = if (remoteCapabilitiesJson.isNullOrBlank()) {
            CryptoCapabilities.LEGACY_DEFAULT
        } else {
            when (val parsed = CryptoCapabilitiesCodec.parse(remoteCapabilitiesJson)) {
                is CryptoCapabilitiesParseResult.Ok -> parsed.value
                is CryptoCapabilitiesParseResult.Err -> return CryptoNegotiationResult.Err(parsed.code)
            }
        }
        return CryptoCapabilitiesCodec.negotiate(local, remote)
    }

    fun handleIdentityRotateJson(
        payloadJson: String,
        authenticatedPeerDeviceId: String,
        peerCurrentSpkiDer: ByteArray,
        nowUnixMs: Long,
        nowMonoMs: Long,
    ): IdentityRotateControlOutcome {
        val normalizedPeerId = authenticatedPeerDeviceId.trim()
        if (normalizedPeerId.isEmpty()) {
            return buildRejection("missing_peer_identity")
        }

        val payload = IdentityRotationCodec.fromJson(payloadJson)
            ?: return buildRejection("invalid_payload")

        if (!payload.oldDeviceId.equals(normalizedPeerId, ignoreCase = true)) {
            return buildRejection("peer_identity_mismatch")
        }

        val result = rotationCoordinator.applyRotation(
            payload = payload,
            oldSpkiDer = peerCurrentSpkiDer,
            nowMs = nowUnixMs,
            monoMs = nowMonoMs,
            customVerifier = providerRegistry.createRotationVerifier(),
        )
        return IdentityRotateControlOutcome(
            result = result,
            ackPayloadJson = buildIdentityRotateAckPayloadJson(result),
        )
    }

    private fun buildRejection(errorCode: String): IdentityRotateControlOutcome {
        val result = IdentityRotationApplyResult(applied = false, errorCode = errorCode)
        return IdentityRotateControlOutcome(
            result = result,
            ackPayloadJson = buildIdentityRotateAckPayloadJson(result),
        )
    }

    companion object {
        const val IDENTITY_ROTATE_ENVELOPE_TYPE = "identity_rotate"
        const val IDENTITY_ROTATE_ACK_ENVELOPE_TYPE = "identity_rotate_ack"

        fun buildIdentityRotateAckPayloadJson(result: IdentityRotationApplyResult): String =
            buildJsonObject {
                put("accepted", result.applied)
                if (result.applied) {
                    result.oldDeviceId?.let { put("oldDeviceId", it) }
                    result.newDeviceId?.let { put("newDeviceId", it) }
                    result.newAlg?.let { put("newAlg", it) }
                } else {
                    put("errorCode", result.errorCode ?: "rotation_failed")
                }
            }.toString()
    }
}
