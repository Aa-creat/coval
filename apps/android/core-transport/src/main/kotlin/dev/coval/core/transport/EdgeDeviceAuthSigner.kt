package dev.coval.core.transport

import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlin.math.abs

data class EdgeDeviceRequestHeaders(
    val deviceId: String,
    val alg: String,
    val timestampMs: Long,
    val nonceHex: String,
    val signatureB64Url: String,
) {
    fun toHeaderMap(): Map<String, String> = mapOf(
        HEADER_DEVICE_ID to deviceId,
        HEADER_KEY_ALG to alg,
        HEADER_TIMESTAMP to timestampMs.toString(),
        HEADER_NONCE to nonceHex,
        HEADER_SIGNATURE to signatureB64Url,
    )

    companion object {
        const val HEADER_DEVICE_ID = "X-Coval-Device-Id"
        const val HEADER_KEY_ALG = "X-Coval-Key-Alg"
        const val HEADER_TIMESTAMP = "X-Coval-Timestamp"
        const val HEADER_NONCE = "X-Coval-Nonce"
        const val HEADER_SIGNATURE = "X-Coval-Signature"
    }
}

data class EdgeDeviceAuthVerifyResult(
    val isValid: Boolean,
    val errorCode: String? = null,
)

/**
 * Per-device Proof-of-Possession (PoP) HTTP request signer and verifier for Coval Edge background routes
 * (/v1/wake, /v1/signal, /v1/relay/{roomId}, /v1/turn-credentials).
 * Supports ES256 (IEEE P1363 64-byte) and crypto-agile PQC algorithms (ML-DSA-65, ML-DSA-87).
 */
object EdgeDeviceAuthSigner {
    const val TRANSCRIPT_PREFIX = "coval-edge-req-v1"
    const val DEFAULT_MAX_CLOCK_SKEW_MS = 300_000L

    private val ALLOWED_METHODS = setOf("GET", "POST", "PUT", "DELETE", "PATCH")
    private val BASE64URL_REGEX = Regex("^[A-Za-z0-9_-]+$")
    private val RNG = SecureRandom()

    fun isValidMethod(method: String?): Boolean =
        !method.isNullOrEmpty() && ALLOWED_METHODS.contains(method)

    fun isValidPath(path: String?): Boolean {
        if (path.isNullOrEmpty() || path[0] != '/') return false
        if (path.contains("..")) return false
        for (c in path) {
            if (c.code <= 0x20 || c.code >= 0x7F || c == '?' || c == '#' || c == '\\') return false
        }
        return true
    }

    fun computeBodySha256Hex(body: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(body).joinToString("") { "%02x".format(it) }

    fun buildCanonicalString(
        method: String,
        path: String,
        deviceId: String,
        alg: String,
        timestampMs: Long,
        nonceHex: String,
        body: ByteArray,
    ): String {
        require(isValidMethod(method)) { "Unsupported HTTP method: $method" }
        require(isValidPath(path)) { "Invalid Edge request path: $path" }
        require(isLowerHex(deviceId, 64)) { "deviceId must be 64 lowercase hex characters." }
        require(EdgeEnrollmentCodec.isSupportedAlgorithm(alg)) { "Unsupported algorithm: $alg" }
        require(timestampMs > 0) { "timestampMs must be positive." }
        require(isLowerHex(nonceHex, 32)) { "nonceHex must be 32 lowercase hex characters." }

        val bodyHash = computeBodySha256Hex(body)
        return "$TRANSCRIPT_PREFIX\n$method\n$path\n$deviceId\n$alg\n$timestampMs\n$nonceHex\n$bodyHash"
    }

    fun signEs256(
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        method: String,
        path: String,
        body: ByteArray,
        timestampMs: Long,
        nonceHex: String? = null,
    ): EdgeDeviceRequestHeaders {
        val deviceId = EdgeEnrollmentCodec.computeDeviceIdFromSpki(spkiBytes)
        val nonce = nonceHex ?: generateNonceHex()
        val canonical = buildCanonicalString(
            method, path, deviceId, EdgeEnrollmentCodec.ALG_ES256, timestampMs, nonce, body,
        )
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(privateKey)
        signer.update(canonical.toByteArray(Charsets.UTF_8))
        val p1363 = derToIeeeP1363(signer.sign(), 32)
        return EdgeDeviceRequestHeaders(
            deviceId = deviceId,
            alg = EdgeEnrollmentCodec.ALG_ES256,
            timestampMs = timestampMs,
            nonceHex = nonce,
            signatureB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(p1363),
        )
    }

    fun verify(
        headers: EdgeDeviceRequestHeaders,
        method: String,
        path: String,
        body: ByteArray,
        expectedSpkiBytes: ByteArray,
        nowMs: Long,
        maxClockSkewMs: Long = DEFAULT_MAX_CLOCK_SKEW_MS,
        pqcVerifier: ((alg: String, spki: ByteArray, msg: ByteArray, sig: ByteArray) -> Boolean)? = null,
    ): EdgeDeviceAuthVerifyResult {
        if (!isValidMethod(method)) return EdgeDeviceAuthVerifyResult(false, "invalid_method")
        if (!isValidPath(path)) return EdgeDeviceAuthVerifyResult(false, "invalid_path")
        if (!isLowerHex(headers.deviceId, 64)) return EdgeDeviceAuthVerifyResult(false, "invalid_device_id")
        if (!EdgeEnrollmentCodec.isSupportedAlgorithm(headers.alg)) return EdgeDeviceAuthVerifyResult(false, "unsupported_algorithm")
        if (!isLowerHex(headers.nonceHex, 32)) return EdgeDeviceAuthVerifyResult(false, "invalid_nonce")
        if (headers.timestampMs <= 0 || abs(nowMs - headers.timestampMs) > maxClockSkewMs) {
            return EdgeDeviceAuthVerifyResult(false, "timestamp_out_of_window")
        }
        if (expectedSpkiBytes.isEmpty()) return EdgeDeviceAuthVerifyResult(false, "invalid_public_key")

        val expectedDeviceId = EdgeEnrollmentCodec.computeDeviceIdFromSpki(expectedSpkiBytes)
        if (!MessageDigest.isEqual(
                expectedDeviceId.toByteArray(Charsets.US_ASCII),
                headers.deviceId.toByteArray(Charsets.US_ASCII),
            )
        ) {
            return EdgeDeviceAuthVerifyResult(false, "device_id_mismatch")
        }

        val sigBytes = decodeBase64Url(headers.signatureB64Url)
            ?: return EdgeDeviceAuthVerifyResult(false, "invalid_signature_encoding")
        if (sigBytes.isEmpty()) return EdgeDeviceAuthVerifyResult(false, "invalid_signature_encoding")

        val canonicalBytes = buildCanonicalString(
            method, path, headers.deviceId, headers.alg, headers.timestampMs, headers.nonceHex, body,
        ).toByteArray(Charsets.UTF_8)

        if (headers.alg == EdgeEnrollmentCodec.ALG_ES256) {
            if (sigBytes.size != 64) return EdgeDeviceAuthVerifyResult(false, "invalid_es256_signature_length")
            return try {
                val pubKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(expectedSpkiBytes))
                val verifier = Signature.getInstance("SHA256withECDSA")
                verifier.initVerify(pubKey)
                verifier.update(canonicalBytes)
                val ok = verifier.verify(ieeeP1363ToDer(sigBytes, 32))
                if (ok) EdgeDeviceAuthVerifyResult(true) else EdgeDeviceAuthVerifyResult(false, "invalid_signature")
            } catch (_: Exception) {
                EdgeDeviceAuthVerifyResult(false, "invalid_public_key")
            }
        }

        if (pqcVerifier == null) return EdgeDeviceAuthVerifyResult(false, "pqc_verifier_unavailable")
        val ok = pqcVerifier(headers.alg, expectedSpkiBytes, canonicalBytes, sigBytes)
        return if (ok) EdgeDeviceAuthVerifyResult(true) else EdgeDeviceAuthVerifyResult(false, "invalid_signature")
    }

    fun generateNonceHex(): String {
        val raw = ByteArray(16)
        RNG.nextBytes(raw)
        return raw.joinToString("") { "%02x".format(it) }
    }

    private fun isLowerHex(s: String?, exactLen: Int): Boolean {
        if (s == null || s.length != exactLen) return false
        for (c in s) {
            if (c !in '0'..'9' && c !in 'a'..'f') return false
        }
        return true
    }

    private fun decodeBase64Url(input: String): ByteArray? {
        if (input.isEmpty() || !BASE64URL_REGEX.matches(input)) return null
        return try {
            Base64.getUrlDecoder().decode(input)
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    internal fun derToIeeeP1363(der: ByteArray, partLen: Int): ByteArray {
        require(der.size >= 8 && der[0].toInt() == 0x30) { "Invalid DER ECDSA signature" }
        var offset = 2
        if ((der[1].toInt() and 0x80) != 0) {
            val lenBytes = der[1].toInt() and 0x7F
            offset = 2 + lenBytes
        }
        require(der[offset].toInt() == 0x02) { "Expected DER integer r" }
        val rLen = der[offset + 1].toInt() and 0xFF
        val rStart = offset + 2
        val sTag = rStart + rLen
        require(der[sTag].toInt() == 0x02) { "Expected DER integer s" }
        val sLen = der[sTag + 1].toInt() and 0xFF
        val sStart = sTag + 2

        val out = ByteArray(partLen * 2)
        copyUnsignedInt(der, rStart, rLen, out, 0, partLen)
        copyUnsignedInt(der, sStart, sLen, out, partLen, partLen)
        return out
    }

    private fun copyUnsignedInt(src: ByteArray, srcOff: Int, srcLen: Int, dst: ByteArray, dstOff: Int, dstLen: Int) {
        var off = srcOff
        var len = srcLen
        while (len > 0 && src[off].toInt() == 0) {
            off++
            len--
        }
        require(len <= dstLen) { "ECDSA integer exceeds curve size" }
        System.arraycopy(src, off, dst, dstOff + (dstLen - len), len)
    }

    internal fun ieeeP1363ToDer(sig: ByteArray, partLen: Int): ByteArray {
        require(sig.size == partLen * 2) { "Expected ${partLen * 2}-byte IEEE P1363 signature" }
        val r = encodeDerUnsignedInt(sig, 0, partLen)
        val s = encodeDerUnsignedInt(sig, partLen, partLen)
        val totalLen = r.size + s.size
        val header = if (totalLen < 128) byteArrayOf(0x30, totalLen.toByte())
        else byteArrayOf(0x30, 0x81.toByte(), totalLen.toByte())
        return header + r + s
    }

    private fun encodeDerUnsignedInt(src: ByteArray, off: Int, len: Int): ByteArray {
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
