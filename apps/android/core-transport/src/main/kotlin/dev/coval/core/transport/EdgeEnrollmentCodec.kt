package dev.coval.core.transport

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

@Serializable
data class EdgeEnrollmentRequest(
    val deviceId: String,
    val alg: String = EdgeEnrollmentCodec.ALG_ES256,
    val devicePubKeyB64: String,
    val timestampMs: Long,
    val nonceHex: String,
    val popSignatureB64Url: String
)

@Serializable
data class DeviceEdgeCert(
    val deviceId: String,
    val alg: String,
    val devicePubKeyB64: String,
    val issuedAtMs: Long,
    val expiresAtMs: Long,
    val issuerSigB64Url: String
) {
    fun isExpired(nowMs: Long): Boolean = nowMs >= expiresAtMs
}

data class EdgeEnrollmentVerifyResult(
    val isValid: Boolean,
    val suggestedHttpStatus: Int,
    val errorCode: String? = null
)

/**
 * Cross-platform codec and Proof-of-Possession (PoP) signer/verifier for POST /v1/enroll
 * per spec/edge-doorbell.md §2.5 with PQC algorithm agility (ES256, ML-DSA-65, ML-DSA-87).
 */
object EdgeEnrollmentCodec {
    const val TRANSCRIPT_PREFIX = "coval-enroll-v5"
    const val ALG_ES256 = "ES256"
    const val ALG_ML_DSA_65 = "ML-DSA-65"
    const val ALG_ML_DSA_87 = "ML-DSA-87"
    const val DEFAULT_MAX_CLOCK_SKEW_MS = 60_000L

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }
    private val secureRandom = SecureRandom()

    fun isSupportedAlgorithm(alg: String?): Boolean =
        alg == ALG_ES256 || alg == ALG_ML_DSA_65 || alg == ALG_ML_DSA_87

    fun computeDeviceIdFromSpki(spkiBytes: ByteArray): String {
        require(spkiBytes.isNotEmpty()) { "SPKI bytes cannot be empty." }
        val digest = MessageDigest.getInstance("SHA-256").digest(spkiBytes)
        return toLowerHex(digest)
    }

    fun buildEnrollTranscriptString(
        deviceId: String,
        alg: String,
        timestampMs: Long,
        nonceHex: String,
        spkiBytes: ByteArray
    ): String {
        require(isLowerHex(deviceId, 64)) { "deviceId must be 64 lowercase hex characters." }
        require(isSupportedAlgorithm(alg)) { "Unsupported enrollment algorithm: $alg" }
        require(isLowerHex(nonceHex, 32)) { "nonceHex must be 32 lowercase hex characters." }
        val spkiSha256Hex = computeDeviceIdFromSpki(spkiBytes)
        return "$TRANSCRIPT_PREFIX|$deviceId|$alg|$timestampMs|$nonceHex|$spkiSha256Hex"
    }

    fun buildEnrollTranscriptBytes(
        deviceId: String,
        alg: String,
        timestampMs: Long,
        nonceHex: String,
        spkiBytes: ByteArray
    ): ByteArray = buildEnrollTranscriptString(deviceId, alg, timestampMs, nonceHex, spkiBytes)
        .toByteArray(Charsets.UTF_8)

    fun createEnrollRequest(
        identity: IdentityKeyProvider,
        timestampMs: Long,
        nonceHex: String? = null,
    ): EdgeEnrollmentRequest {
        val alg = identity.wireAlgorithm
        require(isSupportedAlgorithm(alg)) { "Unsupported enrollment algorithm: $alg" }
        val spkiBytes = identity.exportSubjectPublicKeyInfo()
        val deviceId = computeDeviceIdFromSpki(spkiBytes)
        require(deviceId == identity.deviceId) { "Identity provider deviceId does not match SHA-256(SPKI)." }
        val resolvedNonce = if (nonceHex.isNullOrEmpty()) {
            val bytes = ByteArray(16)
            secureRandom.nextBytes(bytes)
            toLowerHex(bytes)
        } else {
            nonceHex.lowercase()
        }
        val transcript = buildEnrollTranscriptBytes(deviceId, alg, timestampMs, resolvedNonce, spkiBytes)
        val rawSig = identity.signData(transcript)
        require(rawSig.isNotEmpty()) { "Identity provider returned an empty enrollment PoP signature." }

        return EdgeEnrollmentRequest(
            deviceId = deviceId,
            alg = alg,
            devicePubKeyB64 = Base64.getEncoder().encodeToString(spkiBytes),
            timestampMs = timestampMs,
            nonceHex = resolvedNonce,
            popSignatureB64Url = base64UrlEncode(rawSig),
        )
    }

    fun createEs256EnrollRequest(
        keyPair: KeyPair,
        timestampMs: Long,
        nonceHex: String? = null
    ): EdgeEnrollmentRequest = createEs256EnrollRequest(
        spkiBytes = keyPair.public.encoded,
        privateKey = keyPair.private,
        timestampMs = timestampMs,
        nonceHex = nonceHex
    )

    fun createEs256EnrollRequest(
        spkiBytes: ByteArray,
        privateKey: PrivateKey,
        timestampMs: Long,
        nonceHex: String? = null
    ): EdgeEnrollmentRequest = createEnrollRequest(
        identity = PrivateKeyEs256IdentityKeyProvider(privateKey, spkiBytes),
        timestampMs = timestampMs,
        nonceHex = nonceHex,
    )

    fun verifyEnrollRequest(
        request: EdgeEnrollmentRequest?,
        nowMs: Long,
        maxClockSkewMs: Long = DEFAULT_MAX_CLOCK_SKEW_MS,
        customVerifier: ((alg: String, spkiBytes: ByteArray, transcriptBytes: ByteArray, sigBytes: ByteArray) -> Boolean)? = null
    ): EdgeEnrollmentVerifyResult {
        if (request == null) return EdgeEnrollmentVerifyResult(false, 400, "malformed_request")
        val alg = request.alg.ifEmpty { ALG_ES256 }
        if (!isSupportedAlgorithm(alg)) return EdgeEnrollmentVerifyResult(false, 400, "unsupported_alg")
        if (!isLowerHex(request.deviceId, 64) || !isLowerHex(request.nonceHex, 32)) {
            return EdgeEnrollmentVerifyResult(false, 400, "invalid_field_format")
        }
        val spkiBytes = tryDecodeBase64OrUrl(request.devicePubKeyB64)
            ?: return EdgeEnrollmentVerifyResult(false, 400, "invalid_pubkey_encoding")
        if (spkiBytes.isEmpty()) return EdgeEnrollmentVerifyResult(false, 400, "invalid_pubkey_encoding")

        val sigBytes = tryBase64UrlDecode(request.popSignatureB64Url)
            ?: return EdgeEnrollmentVerifyResult(false, 400, "invalid_signature_encoding")
        if (sigBytes.isEmpty()) return EdgeEnrollmentVerifyResult(false, 400, "invalid_signature_encoding")

        if (!isWithinClockSkew(nowMs, request.timestampMs, maxClockSkewMs)) {
            return EdgeEnrollmentVerifyResult(false, 409, "timestamp_out_of_window")
        }

        val expectedDeviceId = computeDeviceIdFromSpki(spkiBytes)
        if (!MessageDigest.isEqual(
                expectedDeviceId.toByteArray(Charsets.US_ASCII),
                request.deviceId.toByteArray(Charsets.US_ASCII)
            )
        ) {
            return EdgeEnrollmentVerifyResult(false, 403, "device_id_mismatch")
        }

        val transcript = buildEnrollTranscriptBytes(
            request.deviceId, alg, request.timestampMs, request.nonceHex, spkiBytes
        )

        if (alg == ALG_ES256) {
            if (sigBytes.size != 64) return EdgeEnrollmentVerifyResult(false, 403, "pop_signature_invalid")
            return try {
                val pubKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiBytes))
                if (pubKey !is ECPublicKey || pubKey.params.order.bitLength() != 256) {
                    return EdgeEnrollmentVerifyResult(false, 403, "pop_signature_invalid")
                }
                val verifier = Signature.getInstance("SHA256withECDSA")
                verifier.initVerify(pubKey)
                verifier.update(transcript)
                val ok = verifier.verify(ieeeP1363ToDer(sigBytes, 32))
                if (ok) EdgeEnrollmentVerifyResult(true, 200, null)
                else EdgeEnrollmentVerifyResult(false, 403, "pop_signature_invalid")
            } catch (_: Throwable) {
                EdgeEnrollmentVerifyResult(false, 403, "pop_signature_invalid")
            }
        }

        val custom = customVerifier ?: return EdgeEnrollmentVerifyResult(false, 403, "verifier_unavailable")
        val pqcOk = custom(alg, spkiBytes, transcript, sigBytes)
        return if (pqcOk) EdgeEnrollmentVerifyResult(true, 200, null)
        else EdgeEnrollmentVerifyResult(false, 403, "pop_signature_invalid")
    }

    fun validateCertStructure(cert: DeviceEdgeCert?): Boolean {
        if (cert == null) return false
        if (!isLowerHex(cert.deviceId, 64) || !isSupportedAlgorithm(cert.alg)) return false
        if (cert.expiresAtMs <= cert.issuedAtMs) return false
        val spki = tryDecodeBase64OrUrl(cert.devicePubKeyB64) ?: return false
        val sig = tryBase64UrlDecode(cert.issuerSigB64Url) ?: return false
        if (spki.isEmpty() || sig.isEmpty()) return false
        return computeDeviceIdFromSpki(spki) == cert.deviceId
    }

    fun serializeRequest(request: EdgeEnrollmentRequest): String = json.encodeToString(request)

    fun deserializeRequest(raw: String): EdgeEnrollmentRequest = json.decodeFromString(raw)

    fun serializeCert(cert: DeviceEdgeCert): String = json.encodeToString(cert)

    fun deserializeCert(raw: String): DeviceEdgeCert = json.decodeFromString(raw)

    fun base64UrlEncode(data: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(data)

    fun tryDecodeBase64OrUrl(encoded: String?): ByteArray? =
        tryStandardBase64Decode(encoded) ?: tryBase64UrlDecode(encoded)

    fun tryStandardBase64Decode(encoded: String?): ByteArray? {
        if (encoded.isNullOrEmpty() || encoded.length % 4 != 0) return null
        val padStart = encoded.indexOf('=')
        for (i in encoded.indices) {
            val c = encoded[i]
            if (c == '=') {
                if (i < encoded.length - 2) return null
                continue
            }
            if (padStart >= 0 && i > padStart) return null
            val valid = (c in 'A'..'Z') || (c in 'a'..'z') || (c in '0'..'9') || c == '+' || c == '/'
            if (!valid) return null
        }
        val decoded = runCatching { Base64.getDecoder().decode(encoded) }.getOrNull() ?: return null
        return if (Base64.getEncoder().encodeToString(decoded) == encoded) decoded else null
    }

    fun tryBase64UrlDecode(encoded: String?): ByteArray? {
        if (encoded.isNullOrEmpty() || encoded.length % 4 == 1) return null
        val validChars = encoded.all {
            (it in 'A'..'Z') || (it in 'a'..'z') || (it in '0'..'9') || it == '-' || it == '_'
        }
        if (!validChars) return null
        return runCatching { Base64.getUrlDecoder().decode(encoded) }.getOrNull()
    }

    internal fun derToIeeeP1363(der: ByteArray, componentLen: Int = 32): ByteArray {
        require(der.size >= 8 && der[0] == 0x30.toByte()) { "Invalid ECDSA DER sequence." }
        var offset = 1
        val seqLenByte = der[offset++].toInt() and 0xFF
        val seqLen = if ((seqLenByte and 0x80) == 0) {
            seqLenByte
        } else {
            val lenOctets = seqLenByte and 0x7F
            require(lenOctets in 1..2 && offset + lenOctets <= der.size) { "Invalid DER sequence length octets." }
            var acc = 0
            for (i in 0 until lenOctets) {
                val b = der[offset++].toInt() and 0xFF
                require(i > 0 || b != 0) { "Non-canonical DER sequence length." }
                acc = (acc shl 8) or b
            }
            require(acc >= 128) { "Non-canonical long-form DER length." }
            acc
        }
        require(offset + seqLen == der.size) { "DER sequence length mismatch or trailing bytes." }

        require(offset + 2 <= der.size && der[offset++] == 0x02.toByte()) { "Expected ASN.1 INTEGER for r." }
        val rLen = der[offset++].toInt() and 0xFF
        require(rLen in 1..(componentLen + 1) && offset + rLen <= der.size) { "Invalid DER r integer length." }
        val rBytes = der.copyOfRange(offset, offset + rLen)
        requireCanonicalPositiveAsn1Int(rBytes, componentLen)
        offset += rLen

        require(offset + 2 <= der.size && der[offset++] == 0x02.toByte()) { "Expected ASN.1 INTEGER for s." }
        val sLen = der[offset++].toInt() and 0xFF
        require(sLen in 1..(componentLen + 1) && offset + sLen <= der.size) { "Invalid DER s integer length." }
        val sBytes = der.copyOfRange(offset, offset + sLen)
        requireCanonicalPositiveAsn1Int(sBytes, componentLen)
        offset += sLen

        require(offset == der.size) { "Unexpected trailing bytes after DER s integer." }

        val out = ByteArray(componentLen * 2)
        copyFixedWidth(rBytes, out, 0, componentLen)
        copyFixedWidth(sBytes, out, componentLen, componentLen)
        return out
    }

    internal fun ieeeP1363ToDer(raw: ByteArray, componentLen: Int = 32): ByteArray {
        require(raw.size == componentLen * 2) { "Expected ${componentLen * 2}-byte IEEE P1363 signature." }
        val rDer = encodeAsn1Integer(raw.copyOfRange(0, componentLen))
        val sDer = encodeAsn1Integer(raw.copyOfRange(componentLen, componentLen * 2))
        val seqLen = rDer.size + sDer.size
        val out = ByteArray(2 + seqLen)
        out[0] = 0x30
        out[1] = seqLen.toByte()
        System.arraycopy(rDer, 0, out, 2, rDer.size)
        System.arraycopy(sDer, 0, out, 2 + rDer.size, sDer.size)
        return out
    }

    private fun isWithinClockSkew(nowMs: Long, timestampMs: Long, maxClockSkewMs: Long): Boolean {
        if (maxClockSkewMs < 0L) return false
        val diff: ULong = if (nowMs >= timestampMs) {
            (nowMs - timestampMs).toULong()
        } else {
            (timestampMs - nowMs).toULong()
        }
        return diff <= maxClockSkewMs.toULong()
    }

    private fun requireCanonicalPositiveAsn1Int(bytes: ByteArray, componentLen: Int) {
        require(bytes.isNotEmpty()) { "Empty ASN.1 INTEGER." }
        require((bytes[0].toInt() and 0x80) == 0) { "Negative ASN.1 INTEGER is not allowed." }
        require(!(bytes.size > 1 && bytes[0] == 0.toByte() && (bytes[1].toInt() and 0x80) == 0)) {
            "Non-minimal leading zero in ASN.1 INTEGER."
        }
        val effectiveLen = if (bytes.size > 1 && bytes[0] == 0.toByte()) bytes.size - 1 else bytes.size
        require(effectiveLen <= componentLen) { "ECDSA integer exceeds $componentLen bytes." }
    }

    private fun copyFixedWidth(src: ByteArray, dst: ByteArray, dstOffset: Int, width: Int) {
        val start = if (src.size > 1 && src[0] == 0.toByte()) 1 else 0
        val len = src.size - start
        require(len <= width) { "ECDSA integer exceeds $width bytes." }
        System.arraycopy(src, start, dst, dstOffset + (width - len), len)
    }

    private fun encodeAsn1Integer(unsigned: ByteArray): ByteArray {
        var start = 0
        while (start < unsigned.size - 1 && unsigned[start] == 0.toByte()) start++
        val needsLeadZero = (unsigned[start].toInt() and 0x80) != 0
        val valueLen = (unsigned.size - start) + if (needsLeadZero) 1 else 0
        val out = ByteArray(2 + valueLen)
        out[0] = 0x02
        out[1] = valueLen.toByte()
        var pos = 2
        if (needsLeadZero) out[pos++] = 0x00
        System.arraycopy(unsigned, start, out, pos, unsigned.size - start)
        return out
    }

    private fun isLowerHex(value: String?, expectedLength: Int): Boolean {
        if (value == null || value.length != expectedLength) return false
        return value.all { (it in '0'..'9') || (it in 'a'..'f') }
    }

    private fun toLowerHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            sb.append(String.format("%02x", b))
        }
        return sb.toString()
    }
}
