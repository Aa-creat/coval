package dev.coval.core.transport

import java.util.Base64

data class QuickPairPqcKeyPair(
    val publicKey: ByteArray,
    val privateKey: ByteArray,
)

data class QuickPairPqcEncapsulation(
    val ciphertext: ByteArray,
    val sharedSecret: ByteArray,
)

/**
 * Pluggable post-quantum KEM hook (e.g., ML-KEM-768) for hybrid X25519MLKEM768 quick pairing
 * (#133, #173). When omitted, X25519MLKEM768 fails closed instead of downgrading silently.
 */
interface QuickPairPqcKemProvider {
    fun generateKeyPair(): QuickPairPqcKeyPair
    fun encapsulate(peerPublicKey: ByteArray): QuickPairPqcEncapsulation
    fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray
}

data class QuickPairAgreementAnswer(
    val responderEphemeralPubKeyB64: String,
    val kemCiphertextB64: String?,
    val pairSecretHex: String,
)

/**
 * Android ephemeral X25519 / X25519MLKEM768 key agreement for same-account quick pairing,
 * bound to QuickPairKeyDerivation (HKDF-SHA256 over coval-quick-pair-v5) and byte-for-byte
 * symmetric with Windows Coval.Core.Doorbell.X25519QuickPairKeyExchange (#173, #133).
 */
class X25519KeyAgreement(
    private val pqcKem: QuickPairPqcKemProvider? = null,
) : AutoCloseable {
    private val lock = Any()
    private var pendingX25519Private: ByteArray? = null
    private var pendingPqcPrivate: ByteArray? = null
    private var pendingCallerPubB64: String? = null
    private var pendingAlg: String? = null
    private var closed = false

    fun createOffer(alg: String): String {
        synchronized(lock) {
            checkNotClosed()
            validateAlg(alg)
            clearPendingLocked()

            val xPriv = X25519Primitive.generatePrivateKey()
            var pqcPriv: ByteArray? = null
            try {
                val xPub = X25519Primitive.derivePublicKey(xPriv)
                val wirePub = if (alg == QuickPairKeyDerivation.ALG_X25519_ML_KEM_768) {
                    val kem = pqcKem ?: throw UnsupportedOperationException(
                        "X25519MLKEM768 requires a QuickPairPqcKemProvider; refusing silent downgrade.",
                    )
                    val kp = kem.generateKeyPair()
                    require(kp.publicKey.isNotEmpty() && kp.privateKey.isNotEmpty()) {
                        "PQC KEM returned an empty key pair."
                    }
                    pqcPriv = kp.privateKey
                    xPub + kp.publicKey
                } else {
                    xPub
                }

                val b64 = encodeBase64Url(wirePub)
                pendingX25519Private = xPriv
                pendingPqcPrivate = pqcPriv
                pendingCallerPubB64 = b64
                pendingAlg = alg
                return b64
            } catch (ex: Throwable) {
                xPriv.fill(0)
                pqcPriv?.fill(0)
                throw ex
            }
        }
    }

    fun completeInitiator(
        requestId: String,
        alg: String,
        localDeviceId: String,
        peerDeviceId: String,
        responderEphemeralPubKeyB64: String,
        kemCiphertextB64: String?,
    ): String {
        val xPriv: ByteArray
        val pqcPriv: ByteArray?
        val callerPubB64: String
        synchronized(lock) {
            checkNotClosed()
            xPriv = pendingX25519Private
                ?: throw IllegalStateException("No active initiator offer (already consumed or not created).")
            val expectedAlg = pendingAlg
            require(expectedAlg == alg) {
                "Initiator offer algorithm mismatch: expected $expectedAlg, got $alg."
            }
            callerPubB64 = pendingCallerPubB64
                ?: throw IllegalStateException("Missing caller ephemeral public key.")
            pqcPriv = pendingPqcPrivate
            pendingX25519Private = null
            pendingPqcPrivate = null
            pendingCallerPubB64 = null
            pendingAlg = null
        }

        var classicalSs: ByteArray? = null
        var pqcSs: ByteArray? = null
        return try {
            val responderXPub = decodeBase64Url(responderEphemeralPubKeyB64, "responderEphemeralPubKeyB64")
            require(responderXPub.size == X25519Primitive.KEY_LENGTH) {
                "responderEphemeralPubKeyB64 must decode to 32 bytes."
            }
            classicalSs = X25519Primitive.scalarMult(xPriv, responderXPub)

            if (alg == QuickPairKeyDerivation.ALG_X25519_ML_KEM_768) {
                val kem = pqcKem ?: throw UnsupportedOperationException("Missing QuickPairPqcKemProvider.")
                val priv = pqcPriv ?: throw IllegalStateException("Missing ephemeral PQC private key.")
                require(!kemCiphertextB64.isNullOrBlank()) { "kemCiphertextB64 is required for X25519MLKEM768." }
                val ct = decodeBase64Url(kemCiphertextB64, "kemCiphertextB64")
                pqcSs = kem.decapsulate(priv, ct)
            } else {
                require(kemCiphertextB64 == null) { "kemCiphertextB64 must be null for classical X25519." }
            }

            QuickPairKeyDerivation.derivePairSecretHex(
                input = QuickPairTranscriptInput(
                    requestId = requestId,
                    callerDeviceId = localDeviceId,
                    targetDeviceId = peerDeviceId,
                    alg = alg,
                    callerEphemeralPubKeyB64 = callerPubB64,
                    responderEphemeralPubKeyB64 = responderEphemeralPubKeyB64.trim(),
                    kemCiphertextB64 = kemCiphertextB64?.trim(),
                ),
                classicalSharedSecret = classicalSs,
                pqcSharedSecret = pqcSs ?: ByteArray(0),
            )
        } finally {
            xPriv.fill(0)
            pqcPriv?.fill(0)
            classicalSs?.fill(0)
            pqcSs?.fill(0)
        }
    }

    fun respond(
        requestId: String,
        alg: String,
        callerDeviceId: String,
        localDeviceId: String,
        callerEphemeralPubKeyB64: String,
    ): QuickPairAgreementAnswer {
        synchronized(lock) { checkNotClosed() }
        validateAlg(alg)

        val kem = if (alg == QuickPairKeyDerivation.ALG_X25519_ML_KEM_768) {
            pqcKem ?: throw UnsupportedOperationException(
                "X25519MLKEM768 requires a QuickPairPqcKemProvider; refusing silent downgrade.",
            )
        } else {
            null
        }

        val trimmedCallerPubB64 = callerEphemeralPubKeyB64.trim()
        val callerWire = decodeBase64Url(trimmedCallerPubB64, "callerEphemeralPubKeyB64")
        val callerXPub = if (alg == QuickPairKeyDerivation.ALG_X25519_ML_KEM_768) {
            require(callerWire.size > X25519Primitive.KEY_LENGTH) {
                "Hybrid caller ephemeral key must contain 32-byte X25519 key plus PQC key."
            }
            callerWire.copyOfRange(0, X25519Primitive.KEY_LENGTH)
        } else {
            require(callerWire.size == X25519Primitive.KEY_LENGTH) {
                "Classical caller ephemeral key must be 32 bytes."
            }
            callerWire
        }

        val responderPriv = X25519Primitive.generatePrivateKey()
        var classicalSs: ByteArray? = null
        var pqcSs: ByteArray? = null
        return try {
            val responderPub = X25519Primitive.derivePublicKey(responderPriv)
            val responderPubB64 = encodeBase64Url(responderPub)
            classicalSs = X25519Primitive.scalarMult(responderPriv, callerXPub)

            var kemCtB64: String? = null
            if (kem != null) {
                val callerPqcPub = callerWire.copyOfRange(X25519Primitive.KEY_LENGTH, callerWire.size)
                val encap = kem.encapsulate(callerPqcPub)
                pqcSs = encap.sharedSecret
                kemCtB64 = encodeBase64Url(encap.ciphertext)
            }

            val secretHex = QuickPairKeyDerivation.derivePairSecretHex(
                input = QuickPairTranscriptInput(
                    requestId = requestId,
                    callerDeviceId = callerDeviceId,
                    targetDeviceId = localDeviceId,
                    alg = alg,
                    callerEphemeralPubKeyB64 = trimmedCallerPubB64,
                    responderEphemeralPubKeyB64 = responderPubB64,
                    kemCiphertextB64 = kemCtB64,
                ),
                classicalSharedSecret = classicalSs,
                pqcSharedSecret = pqcSs ?: ByteArray(0),
            )

            QuickPairAgreementAnswer(
                responderEphemeralPubKeyB64 = responderPubB64,
                kemCiphertextB64 = kemCtB64,
                pairSecretHex = secretHex,
            )
        } finally {
            responderPriv.fill(0)
            classicalSs?.fill(0)
            pqcSs?.fill(0)
        }
    }

    override fun close() {
        synchronized(lock) {
            clearPendingLocked()
            closed = true
        }
    }

    private fun clearPendingLocked() {
        pendingX25519Private?.fill(0)
        pendingPqcPrivate?.fill(0)
        pendingX25519Private = null
        pendingPqcPrivate = null
        pendingCallerPubB64 = null
        pendingAlg = null
    }

    private fun checkNotClosed() {
        check(!closed) { "X25519KeyAgreement has been closed." }
    }

    private fun validateAlg(alg: String) {
        require(alg == QuickPairKeyDerivation.ALG_X25519 || alg == QuickPairKeyDerivation.ALG_X25519_ML_KEM_768) {
            "Unsupported quick-pair algorithm: $alg"
        }
    }

    private fun encodeBase64Url(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun decodeBase64Url(value: String, name: String): ByteArray {
        val trimmed = value.trim()
        require(trimmed.isNotEmpty() && !trimmed.contains('=')) {
            "$name must be unpadded base64url."
        }
        return Base64.getUrlDecoder().decode(trimmed)
    }
}
