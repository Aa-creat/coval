package dev.coval.core.transport

data class QuickPairTranscriptInput(
    val requestId: String,
    val callerDeviceId: String,
    val targetDeviceId: String,
    val alg: String,
    val callerEphemeralPubKeyB64: String,
    val responderEphemeralPubKeyB64: String,
    val kemCiphertextB64: String? = null,
)

/**
 * Transcript-bound HKDF-SHA256 pairSecretHex derivation for same-account cross-network quick pairing
 * (spec/edge-doorbell.md §2.7, spec/protocol.md §2.3-§2.4, Issues #173 & #133).
 * Byte-for-byte symmetric with Windows Coval.Core.Security.QuickPairKeyDerivation.
 */
object QuickPairKeyDerivation {
    const val TRANSCRIPT_PREFIX = "coval-quick-pair-v5"
    const val ALG_X25519 = HybridKemSuites.X25519
    const val ALG_X25519_ML_KEM_768 = HybridKemSuites.X25519_ML_KEM_768

    fun buildTranscriptBytes(input: QuickPairTranscriptInput): ByteArray {
        val requestId = validateHexRange(input.requestId, 32, 64, "requestId")
        val callerId = validateHexRange(input.callerDeviceId, 64, 64, "callerDeviceId")
        val targetId = validateHexRange(input.targetDeviceId, 64, 64, "targetDeviceId")
        require(callerId != targetId) { "callerDeviceId and targetDeviceId must be distinct." }

        val alg = validateAlg(input.alg)
        val callerPub = validateBase64Url(input.callerEphemeralPubKeyB64, 32, 4096, "callerEphemeralPubKeyB64")
        val responderPub = validateBase64Url(input.responderEphemeralPubKeyB64, 32, 4096, "responderEphemeralPubKeyB64")

        val sb = StringBuilder(256)
            .append(TRANSCRIPT_PREFIX).append('\n')
            .append(alg).append('\n')
            .append(requestId).append('\n')
            .append(callerId).append('\n')
            .append(targetId).append('\n')
            .append(callerPub).append('\n')
            .append(responderPub)

        if (alg == ALG_X25519_ML_KEM_768) {
            val rawCt = requireNotNull(input.kemCiphertextB64?.takeIf { it.isNotBlank() }) {
                "kemCiphertextB64 is required for X25519MLKEM768."
            }
            val kemCt = validateBase64Url(rawCt, 32, 8192, "kemCiphertextB64")
            sb.append('\n').append(kemCt)
        } else {
            require(input.kemCiphertextB64 == null) {
                "kemCiphertextB64 must be null for classical X25519."
            }
        }

        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    fun derivePairSecretBytes(
        input: QuickPairTranscriptInput,
        classicalSharedSecret: ByteArray,
        pqcSharedSecret: ByteArray = ByteArray(0),
    ): ByteArray {
        val transcript = buildTranscriptBytes(input)
        return HybridKemCombiner.combine(
            suite = input.alg,
            classicalSharedSecret = classicalSharedSecret,
            pqcSharedSecret = pqcSharedSecret,
            transcriptContext = transcript,
            outputLength = 32,
        )
    }

    fun derivePairSecretHex(
        input: QuickPairTranscriptInput,
        classicalSharedSecret: ByteArray,
        pqcSharedSecret: ByteArray = ByteArray(0),
    ): String {
        val secret = derivePairSecretBytes(input, classicalSharedSecret, pqcSharedSecret)
        return try {
            toLowerHex(secret)
        } finally {
            secret.fill(0)
        }
    }

    private fun validateAlg(alg: String): String {
        require(alg == ALG_X25519 || alg == ALG_X25519_ML_KEM_768) {
            "Unsupported quick-pair algorithm: $alg"
        }
        return alg
    }

    private fun validateHexRange(value: String, minLen: Int, maxLen: Int, name: String): String {
        val norm = value.trim().lowercase()
        require(norm.length in minLen..maxLen && norm.all { it in '0'..'9' || it in 'a'..'f' }) {
            "$name must be $minLen..$maxLen lowercase hex characters."
        }
        return norm
    }

    private fun validateBase64Url(value: String, minLen: Int, maxLen: Int, name: String): String {
        val trimmed = value.trim()
        require(
            trimmed.length in minLen..maxLen &&
                trimmed.all {
                    it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' || it == '_'
                },
        ) { "$name must be unpadded base64url with length in [$minLen, $maxLen]." }
        return trimmed
    }

    private fun toLowerHex(bytes: ByteArray): String {
        val digits = "0123456789abcdef"
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = digits[v ushr 4]
            out[i * 2 + 1] = digits[v and 0x0F]
        }
        return String(out)
    }
}
