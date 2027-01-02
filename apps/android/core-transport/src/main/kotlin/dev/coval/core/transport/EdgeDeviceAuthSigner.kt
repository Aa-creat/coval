package dev.coval.core.transport

import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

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
    private val HEX_CHARS = "0123456789abcdef".toCharArray()
    private val RNG = SecureRandom()

    fun isValidMethod(method: String?): Boolean =
        !method.isNullOrEmpty() && ALLOWED_METHODS.contains(method)

    fun isValidPath(path: String?): Boolean {
        if (path.isNullOrEmpty() || path[0] != '/') return false
        if (path.contains("..")) return false
        var i = 0
        while (i < path.length) {
            val c = path[i]
            if (c.code <= 0x20 || c.code >= 0x7F || c == '?' || c == '#' || c == '\\') return false
            if (c == '%') {
                if (i + 2 >= path.length) return false
                val hi = hexDigitValue(path[i + 1])
                val lo = hexDigitValue(path[i + 2])
                if (hi < 0 || lo < 0) return false
                val decoded = (hi shl 4) or lo
                if (decoded <= 0x20 || decoded >= 0x7F ||
                    decoded == '.'.code || decoded == '/'.code || decoded == '\\'.code ||
                    decoded == '?'.code || decoded == '#'.code || decoded == '%'.code
                ) {
                    return false
                }
                i += 3
                continue
            }
            i++
        }
        return true
    }

    fun computeBodySha256Hex(body: ByteArray): String =
        toLowerHex(MessageDigest.getInstance("SHA-256").digest(body))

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

    fun sign(
        identity: IdentityKeyProvider,
        method: String,
        path: String,
        body: ByteArray,
        timestampMs: Long,
        nonceHex: String? = null,
    ): EdgeDeviceRequestHeaders {
        val alg = identity.wireAlgorithm
        require(EdgeEnrollmentCodec.isSupportedAlgorithm(alg)) { "Unsupported algorithm: $alg" }
        val spkiBytes = identity.exportSubjectPublicKeyInfo()
        val deviceId = EdgeEnrollmentCodec.computeDeviceIdFromSpki(spkiBytes)
        require(deviceId == identity.deviceId) { "Identity provider deviceId does not match SHA-256(SPKI)." }
        val nonce = nonceHex ?: generateNonceHex()
        val canonical = buildCanonicalString(
            method, path, deviceId, alg, timestampMs, nonce, body,
        )
        val sig = identity.signData(canonical.toByteArray(Charsets.UTF_8))
        require(sig.isNotEmpty()) { "Identity provider returned an empty PoP request signature." }
        return EdgeDeviceRequestHeaders(
            deviceId = deviceId,
            alg = alg,
            timestampMs = timestampMs,
            nonceHex = nonce,
            signatureB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(sig),
        )
    }

    fun signEs256(
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        method: String,
        path: String,
        body: ByteArray,
        timestampMs: Long,
        nonceHex: String? = null,
    ): EdgeDeviceRequestHeaders = sign(
        identity = PrivateKeyEs256IdentityKeyProvider(privateKey, spkiBytes),
        method = method,
        path = path,
        body = body,
        timestampMs = timestampMs,
        nonceHex = nonceHex,
    )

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
        if (maxClockSkewMs < 0 || headers.timestampMs <= 0) {
            return EdgeDeviceAuthVerifyResult(false, "timestamp_out_of_window")
        }
        val skewDiff = if (nowMs >= headers.timestampMs) {
            nowMs.toULong() - headers.timestampMs.toULong()
        } else {
            headers.timestampMs.toULong() - nowMs.toULong()
        }
        if (skewDiff > maxClockSkewMs.toULong()) {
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
        return toLowerHex(raw)
    }

    private fun toLowerHex(bytes: ByteArray): String {
        val chars = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            chars[i * 2] = HEX_CHARS[v ushr 4]
            chars[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(chars)
    }

    private fun hexDigitValue(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> -1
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
            val decoded = Base64.getUrlDecoder().decode(input)
            if (Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) != input) null else decoded
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    internal fun derToIeeeP1363(der: ByteArray, partLen: Int): ByteArray {
        require(der.size >= 8 && der[0].toInt() == 0x30) { "Invalid DER ECDSA signature" }
        val seqLenByte = der[1].toInt() and 0xFF
        val seqContentStart: Int
        val seqLen: Int
        if ((seqLenByte and 0x80) == 0) {
            seqLen = seqLenByte
            seqContentStart = 2
        } else {
            val lenBytes = seqLenByte and 0x7F
            require(lenBytes in 1..2 && 2 + lenBytes <= der.size) { "Invalid DER sequence length" }
            var parsedLen = 0
            for (i in 0 until lenBytes) {
                val b = der[2 + i].toInt() and 0xFF
                if (i == 0 && b == 0) throw IllegalArgumentException("Non-minimal DER sequence length")
                parsedLen = (parsedLen shl 8) or b
            }
            require(parsedLen >= 128) { "Non-minimal DER sequence length" }
            seqLen = parsedLen
            seqContentStart = 2 + lenBytes
        }
        require(seqContentStart + seqLen == der.size) { "DER sequence length mismatch" }

        var offset = seqContentStart
        require(offset + 2 <= der.size && der[offset].toInt() == 0x02) { "Expected DER integer r" }
        val rLen = der[offset + 1].toInt() and 0xFF
        require(rLen > 0 && (rLen and 0x80) == 0 && offset + 2 + rLen <= der.size) { "Invalid DER integer r length" }
        val rStart = offset + 2
        offset = rStart + rLen

        require(offset + 2 <= der.size && der[offset].toInt() == 0x02) { "Expected DER integer s" }
        val sLen = der[offset + 1].toInt() and 0xFF
        require(sLen > 0 && (sLen and 0x80) == 0 && offset + 2 + sLen == der.size) { "Invalid DER integer s length" }
        val sStart = offset + 2

        val out = ByteArray(partLen * 2)
        copyUnsignedInt(der, rStart, rLen, out, 0, partLen)
        copyUnsignedInt(der, sStart, sLen, out, partLen, partLen)
        return out
    }

    private fun copyUnsignedInt(src: ByteArray, srcOff: Int, srcLen: Int, dst: ByteArray, dstOff: Int, dstLen: Int) {
        require(srcLen > 0) { "Empty DER integer" }
        val first = src[srcOff].toInt() and 0xFF
        require((first and 0x80) == 0) { "Negative DER integer" }
        var off = srcOff
        var len = srcLen
        if (first == 0 && len > 1) {
            val second = src[srcOff + 1].toInt() and 0xFF
            require((second and 0x80) != 0) { "Non-minimal leading zero in DER integer" }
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
