package dev.coval.core.transport

/**
 * Concrete [QuickPairKeyExchange] implementation backed by [X25519KeyAgreement] and
 * [QuickPairKeyDerivation], with optional [QuickPairPqcKemProvider] hybrid ML-KEM-768 agility,
 * symmetric with Windows `X25519QuickPairKeyExchange.cs` (#173, #133).
 */
class X25519QuickPairKeyExchange(
    pqcKem: QuickPairPqcKemProvider? = null,
) : QuickPairKeyExchange, AutoCloseable {
    private val agreement = X25519KeyAgreement(pqcKem)

    override fun createOffer(alg: String): QuickPairInitiatorOffer =
        QuickPairInitiatorOffer(agreement.createOffer(alg))

    override fun completeInitiator(
        requestId: String,
        alg: String,
        localDeviceId: String,
        peerDeviceId: String,
        responderEphemeralPubKeyB64: String,
        kemCiphertextB64: String?,
    ): String = agreement.completeInitiator(
        requestId = requestId,
        alg = alg,
        localDeviceId = localDeviceId,
        peerDeviceId = peerDeviceId,
        responderEphemeralPubKeyB64 = responderEphemeralPubKeyB64,
        kemCiphertextB64 = kemCiphertextB64,
    )

    override fun respond(
        requestId: String,
        alg: String,
        callerDeviceId: String,
        localDeviceId: String,
        callerEphemeralPubKeyB64: String,
    ): QuickPairResponderAnswer {
        val answer = agreement.respond(
            requestId = requestId,
            alg = alg,
            callerDeviceId = callerDeviceId,
            localDeviceId = localDeviceId,
            callerEphemeralPubKeyB64 = callerEphemeralPubKeyB64,
        )
        return QuickPairResponderAnswer(
            responderEphemeralPubKeyB64 = answer.responderEphemeralPubKeyB64,
            kemCiphertextB64 = answer.kemCiphertextB64,
            pairSecretHex = answer.pairSecretHex,
        )
    }

    override fun close() {
        agreement.close()
    }
}
