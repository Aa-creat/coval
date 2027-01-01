package dev.coval.core.transport

import kotlinx.serialization.Serializable
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

@Serializable
data class EdgeRotateDeviceRequest(
    val oldDeviceId: String,
    val newDeviceId: String,
    val newAlg: String,
    val newDevicePubKeyB64: String,
    val timestampMs: Long,
    val nonceHex: String,
    val oldPopSignatureB64Url: String,
    val newPopSignatureB64Url: String,
    val label: String? = null,
    val reason: String? = null,
)

data class EdgeRotateDeviceOutcome(
    val statusCode: Int,
    val ok: Boolean,
    val oldDeviceId: String? = null,
    val newDeviceId: String? = null,
    val alg: String? = null,
    val rotatedAtMs: Long? = null,
    val record: EdgeEnrolledDeviceRecord? = null,
    val error: String? = null,
    val retryAfterSec: Int? = null,
)

fun interface EdgeDeviceRotationPqcVerifier {
    fun verify(alg: String, spkiDer: ByteArray, data: ByteArray, signature: ByteArray): Boolean
}

/**
 * Canonical codec and dual-proof signer/verifier for Coval Edge POST /v1/devices/rotate
 * (coval-device-rotate-v1), supporting zero-downtime ES256 -> ES256 and ES256 -> ML-DSA-65/87 rotation.
 */
object EdgeDeviceRotationCodec {
    const val TRANSCRIPT_PREFIX = "coval-device-rotate-v1"
    const val MAX_LABEL_LENGTH = 64
    const val MAX_REASON_LENGTH = 128

    private val secureRandom = SecureRandom()
    private val hexChars = "0123456789abcdef".toCharArray()
    private val b64UrlChars = Regex("^[A-Za-z0-9_-]+$")

    fun buildTranscript(
        oldDeviceId: String,
        newDeviceId: String,
        newAlg: String,
        timestampMs: Long,
        nonceHex: String,
    ): String {
        val normOld = validateHex(oldDeviceId, 64, "oldDeviceId")
        val normNew = validateHex(newDeviceId, 64, "newDeviceId")
        val normAlg = validateAlgorithm(newAlg)
        require(timestampMs > 0L) { "timestampMs must be positive." }
        val normNonce = validateHex(nonceHex, 32, "nonceHex")
        return "$TRANSCRIPT_PREFIX|$normOld|$normNew|$normAlg|$timestampMs|$normNonce|$normNew"
    }

    fun createSignedRequest(
        oldKey: IdentityKeyProvider,
        newKey: IdentityKeyProvider,
        timestampMs: Long,
        nonceHex: String? = null,
        label: String? = null,
        reason: String? = null,
    ): EdgeRotateDeviceRequest {
        require(timestampMs > 0L) { "timestampMs must be positive." }
        val normOld = validateHex(oldKey.deviceId, 64, "oldKey.deviceId")
        val normNew = validateHex(newKey.deviceId, 64, "newKey.deviceId")
        require(normOld != normNew) { "New identity key must differ from old identity key." }

        val normAlg = validateAlgorithm(newKey.wireAlgorithm)
        val newSpki = newKey.exportSubjectPublicKeyInfo()
        require(IdentityKeyAlgorithm.computeDeviceId(newSpki) == normNew) {
            "New key deviceId does not match SHA-256(SPKI)."
        }

        val normNonce = if (nonceHex == null) generateNonceHex() else validateHex(nonceHex, 32, "nonceHex")
        val cleanLabel = validateOptionalText(label, MAX_LABEL_LENGTH, "label")
        val cleanReason = validateOptionalText(reason, MAX_REASON_LENGTH, "reason")

        val transcript = buildTranscript(normOld, normNew, normAlg, timestampMs, normNonce)
        val transcriptBytes = transcript.toByteArray(Charsets.UTF_8)
        val oldSig = oldKey.signData(transcriptBytes)
        val newSig = newKey.signData(transcriptBytes)

        return validateRequest(
            EdgeRotateDeviceRequest(
                oldDeviceId = normOld,
                newDeviceId = normNew,
                newAlg = normAlg,
                newDevicePubKeyB64 = Base64.getEncoder().encodeToString(newSpki),
                timestampMs = timestampMs,
                nonceHex = normNonce,
                oldPopSignatureB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(oldSig),
                newPopSignatureB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(newSig),
                label = cleanLabel,
                reason = cleanReason,
            ),
        )
    }

    fun validateRequest(request: EdgeRotateDeviceRequest): EdgeRotateDeviceRequest {
        val normOld = validateHex(request.oldDeviceId, 64, "oldDeviceId")
        val normNew = validateHex(request.newDeviceId, 64, "newDeviceId")
        require(normOld != normNew) { "newDeviceId must differ from oldDeviceId." }

        val normAlg = validateAlgorithm(request.newAlg)
        require(request.timestampMs > 0L) { "timestampMs must be positive." }
        val normNonce = validateHex(request.nonceHex, 32, "nonceHex")

        val cleanPubKey = request.newDevicePubKeyB64.trim()
        val newSpki = decodeStrictStandardBase64(cleanPubKey, "newDevicePubKeyB64")
        require(newSpki.isNotEmpty()) { "newDevicePubKeyB64 must not be empty." }
        require(IdentityKeyAlgorithm.computeDeviceId(newSpki) == normNew) {
            "newDeviceId does not match SHA-256(newDevicePubKeyB64)."
        }

        val cleanOldSig = request.oldPopSignatureB64Url.trim()
        val cleanNewSig = request.newPopSignatureB64Url.trim()
        val oldSig = decodeStrictBase64Url(cleanOldSig, "oldPopSignatureB64Url")
        val newSig = decodeStrictBase64Url(cleanNewSig, "newPopSignatureB64Url")
        require(oldSig.isNotEmpty() && newSig.isNotEmpty()) { "Dual PoP signatures must not be empty." }
        if (normAlg == IdentityKeyAlgorithm.ES256.wireName) {
            require(newSig.size == 64) { "ES256 newPopSignatureB64Url must be 64-byte IEEE P1363." }
        }

        val cleanLabel = validateOptionalText(request.label, MAX_LABEL_LENGTH, "label")
        val cleanReason = validateOptionalText(request.reason, MAX_REASON_LENGTH, "reason")

        return request.copy(
            oldDeviceId = normOld,
            newDeviceId = normNew,
            newAlg = normAlg,
            newDevicePubKeyB64 = cleanPubKey,
            nonceHex = normNonce,
            oldPopSignatureB64Url = cleanOldSig,
            newPopSignatureB64Url = cleanNewSig,
            label = cleanLabel,
            reason = cleanReason,
        )
    }

    fun verifyDualProof(
        request: EdgeRotateDeviceRequest,
        oldSpkiDer: ByteArray,
        oldAlg: String,
        pqcVerifier: EdgeDeviceRotationPqcVerifier? = null,
    ): Boolean {
        if (oldSpkiDer.isEmpty()) return false
        val normalized = runCatching {
            validateAlgorithm(oldAlg)
            validateRequest(request)
        }.getOrNull() ?: return false

        if (IdentityKeyAlgorithm.computeDeviceId(oldSpkiDer) != normalized.oldDeviceId) return false
        val newSpki = decodeStrictStandardBase64(normalized.newDevicePubKeyB64, "newDevicePubKeyB64")
        val oldSig = decodeStrictBase64Url(normalized.oldPopSignatureB64Url, "oldPopSignatureB64Url")
        val newSig = decodeStrictBase64Url(normalized.newPopSignatureB64Url, "newPopSignatureB64Url")
        val transcriptBytes = buildTranscript(
            normalized.oldDeviceId,
            normalized.newDeviceId,
            normalized.newAlg,
            normalized.timestampMs,
            normalized.nonceHex,
        ).toByteArray(Charsets.UTF_8)

        return verifySignature(oldAlg, oldSpkiDer, transcriptBytes, oldSig, pqcVerifier) &&
            verifySignature(normalized.newAlg, newSpki, transcriptBytes, newSig, pqcVerifier)
    }

    private fun verifySignature(
        alg: String,
        spkiDer: ByteArray,
        data: ByteArray,
        sig: ByteArray,
        pqcVerifier: EdgeDeviceRotationPqcVerifier?,
    ): Boolean {
        if (alg == IdentityKeyAlgorithm.ES256.wireName) {
            if (sig.size != 64) return false
            return runCatching {
                val pubKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiDer))
                val verifier = Signature.getInstance("SHA256withECDSA")
                verifier.initVerify(pubKey)
                verifier.update(data)
                verifier.verify(ieeeP1363ToDer(sig, 32))
            }.getOrDefault(false)
        }
        return runCatching { pqcVerifier?.verify(alg, spkiDer, data, sig) == true }.getOrDefault(false)
    }

    private fun generateNonceHex(): String {
        val bytes = ByteArray(16)
        secureRandom.nextBytes(bytes)
        val out = CharArray(32)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = hexChars[v ushr 4]
            out[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return String(out)
    }

    private fun validateAlgorithm(alg: String): String {
        val parsed = IdentityKeyAlgorithm.fromWireName(alg.trim())
            ?: throw IllegalArgumentException("Unsupported identity algorithm: $alg")
        return parsed.wireName
    }

    private fun validateHex(value: String, expectedLen: Int, field: String): String {
        val norm = value.trim().lowercase()
        require(norm.length == expectedLen && norm.all { it in '0'..'9' || it in 'a'..'f' }) {
            "$field must be $expectedLen lowercase hex characters."
        }
        return norm
    }

    private fun validateOptionalText(raw: String?, maxLen: Int, field: String): String? {
        if (raw == null) return null
        require(raw.none { it.code < 0x20 || it.code == 0x7F }) {
            "$field must not contain control characters."
        }
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        require(trimmed.length <= maxLen) { "$field must not exceed $maxLen characters." }
        return trimmed
    }

    private fun decodeStrictStandardBase64(value: String, field: String): ByteArray {
        require(value.isNotBlank() && value.all { it.code in 0x21..0x7E }) {
            "$field must be valid standard Base64."
        }
        return try {
            Base64.getDecoder().decode(value)
        } catch (ex: IllegalArgumentException) {
            throw IllegalArgumentException("Invalid Base64 in $field.", ex)
        }
    }

    private fun decodeStrictBase64Url(value: String, field: String): ByteArray {
        require(value.isNotBlank() && b64UrlChars.matches(value) && value.length % 4 != 1) {
            "$field must be valid unpadded Base64URL."
        }
        return try {
            Base64.getUrlDecoder().decode(value)
        } catch (ex: IllegalArgumentException) {
            throw IllegalArgumentException("Invalid Base64URL in $field.", ex)
        }
    }

    private fun ieeeP1363ToDer(sig: ByteArray, partLen: Int): ByteArray {
        val r = encodeDerUnsigned(sig, 0, partLen)
        val s = encodeDerUnsigned(sig, partLen, partLen)
        val totalLen = r.size + s.size
        val header = if (totalLen < 128) byteArrayOf(0x30, totalLen.toByte())
        else byteArrayOf(0x30, 0x81.toByte(), totalLen.toByte())
        return header + r + s
    }

    private fun encodeDerUnsigned(src: ByteArray, off: Int, len: Int): ByteArray {
        var start = off
        var remaining = len
        while (remaining > 1 && src[start].toInt() == 0) {
            start++
            remaining--
        }
        val needZeroPad = (src[start].toInt() and 0x80) != 0
        val outLen = remaining + if (needZeroPad) 1 else 0
        val out = ByteArray(2 + outLen)
        out[0] = 0x02
        out[1] = outLen.toByte()
        var dst = 2
        if (needZeroPad) out[dst++] = 0x00
        System.arraycopy(src, start, out, dst, remaining)
        return out
    }
}
