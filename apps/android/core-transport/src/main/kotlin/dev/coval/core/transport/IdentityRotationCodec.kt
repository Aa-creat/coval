package dev.coval.core.transport

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

@Serializable
data class IdentityRotationPayload(
    val oldDeviceId: String,
    val newDeviceId: String,
    val oldAlg: String,
    val newAlg: String,
    val newSpkiBase64Url: String,
    val issuedAtMs: Long,
    val nonceHex: String,
    val endorsementSigBase64Url: String,
    val newKeyPopSigBase64Url: String,
)

data class IdentityRotationVerificationResult(
    val isValid: Boolean,
    val errorCode: String? = null,
    val oldDeviceId: String? = null,
    val newDeviceId: String? = null,
    val newAlg: String? = null,
)

fun interface IdentitySignatureVerifier {
    fun verify(alg: String, spkiDer: ByteArray, message: ByteArray, signature: ByteArray): Boolean
}

object IdentityRotationCodec {
    const val ALG_ES256 = "ES256"
    const val ALG_ML_DSA_65 = "ML-DSA-65"
    const val ALG_ML_DSA_87 = "ML-DSA-87"
    const val DEFAULT_MAX_SKEW_MS = 300_000L

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    fun isSupportedAlg(alg: String?): Boolean =
        alg == ALG_ES256 || alg == ALG_ML_DSA_65 || alg == ALG_ML_DSA_87

    fun computeDeviceId(spkiDer: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(spkiDer).joinToString("") { "%02x".format(it) }

    fun buildCanonicalMessage(
        oldDeviceId: String,
        newDeviceId: String,
        oldAlg: String,
        newAlg: String,
        newSpkiBase64Url: String,
        issuedAtMs: Long,
        nonceHex: String,
    ): ByteArray =
        "coval-id-rotate-v1|$oldDeviceId|$newDeviceId|$oldAlg|$newAlg|$newSpkiBase64Url|$issuedAtMs|$nonceHex"
            .toByteArray(Charsets.UTF_8)

    fun createSignedEs256Rotation(
        oldKeyPair: KeyPair,
        newKeyPair: KeyPair,
        issuedAtMs: Long,
        nonceHex: String,
    ): IdentityRotationPayload {
        require(isValidNonceHex(nonceHex)) { "Invalid nonceHex." }
        val oldSpki = oldKeyPair.public.encoded
        val newSpki = newKeyPair.public.encoded
        val oldId = computeDeviceId(oldSpki)
        val newId = computeDeviceId(newSpki)
        require(oldId != newId) { "New identity key must differ from old identity key." }

        val newSpkiB64 = encodeBase64Url(newSpki)
        val msg = buildCanonicalMessage(oldId, newId, ALG_ES256, ALG_ES256, newSpkiB64, issuedAtMs, nonceHex)
        val oldSig = signEs256P1363(oldKeyPair, msg)
        val newSig = signEs256P1363(newKeyPair, msg)

        return IdentityRotationPayload(
            oldDeviceId = oldId,
            newDeviceId = newId,
            oldAlg = ALG_ES256,
            newAlg = ALG_ES256,
            newSpkiBase64Url = newSpkiB64,
            issuedAtMs = issuedAtMs,
            nonceHex = nonceHex,
            endorsementSigBase64Url = encodeBase64Url(oldSig),
            newKeyPopSigBase64Url = encodeBase64Url(newSig),
        )
    }

    fun verify(
        payload: IdentityRotationPayload,
        oldSpkiDer: ByteArray,
        nowMs: Long,
        maxSkewMs: Long = DEFAULT_MAX_SKEW_MS,
        customVerifier: IdentitySignatureVerifier? = null,
    ): IdentityRotationVerificationResult {
        if (!isSupportedAlg(payload.oldAlg) || !isSupportedAlg(payload.newAlg)) return fail("unsupported_alg")
        if (!isHex64Lower(payload.oldDeviceId) || !isHex64Lower(payload.newDeviceId)) return fail("invalid_device_id")
        if (payload.oldDeviceId == payload.newDeviceId) return fail("same_device_id")
        if (!isValidNonceHex(payload.nonceHex)) return fail("invalid_nonce")
        if (maxSkewMs < 0L) return fail("invalid_skew_window")

        val skew: ULong = if (nowMs >= payload.issuedAtMs) {
            nowMs.toULong() - payload.issuedAtMs.toULong()
        } else {
            payload.issuedAtMs.toULong() - nowMs.toULong()
        }
        if (skew > maxSkewMs.toULong()) return fail("clock_skew_exceeded")

        if (oldSpkiDer.isEmpty() || computeDeviceId(oldSpkiDer) != payload.oldDeviceId) {
            return fail("old_spki_mismatch")
        }

        val newSpkiDer = decodeBase64UrlStrict(payload.newSpkiBase64Url) ?: return fail("invalid_new_spki")
        if (newSpkiDer.isEmpty()) return fail("invalid_new_spki")
        if (computeDeviceId(newSpkiDer) != payload.newDeviceId) return fail("new_spki_mismatch")

        val oldSig = decodeBase64UrlStrict(payload.endorsementSigBase64Url) ?: return fail("invalid_endorsement_sig")
        if (oldSig.isEmpty()) return fail("invalid_endorsement_sig")
        val newSig = decodeBase64UrlStrict(payload.newKeyPopSigBase64Url) ?: return fail("invalid_new_key_pop_sig")
        if (newSig.isEmpty()) return fail("invalid_new_key_pop_sig")

        val msg = buildCanonicalMessage(
            payload.oldDeviceId,
            payload.newDeviceId,
            payload.oldAlg,
            payload.newAlg,
            payload.newSpkiBase64Url,
            payload.issuedAtMs,
            payload.nonceHex,
        )

        if (!verifySignature(payload.oldAlg, oldSpkiDer, msg, oldSig, customVerifier)) {
            return fail("endorsement_sig_failed")
        }
        if (!verifySignature(payload.newAlg, newSpkiDer, msg, newSig, customVerifier)) {
            return fail("new_key_pop_failed")
        }
        return IdentityRotationVerificationResult(
            isValid = true,
            oldDeviceId = payload.oldDeviceId,
            newDeviceId = payload.newDeviceId,
            newAlg = payload.newAlg,
        )
    }

    fun toJson(payload: IdentityRotationPayload): String = json.encodeToString(payload)

    fun fromJson(text: String): IdentityRotationPayload? =
        if (text.isBlank()) null else runCatching { json.decodeFromString<IdentityRotationPayload>(text) }.getOrNull()

    fun encodeBase64Url(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun decodeBase64UrlStrict(input: String): ByteArray? {
        if (input.isEmpty() || input.length % 4 == 1) return null
        for (c in input) {
            val ok = (c in 'A'..'Z') || (c in 'a'..'z') || (c in '0'..'9') || c == '-' || c == '_'
            if (!ok) return null
        }
        val decoded = runCatching { Base64.getUrlDecoder().decode(input) }.getOrNull() ?: return null
        return if (encodeBase64Url(decoded) == input) decoded else null
    }

    private fun verifySignature(
        alg: String,
        spkiDer: ByteArray,
        message: ByteArray,
        signature: ByteArray,
        customVerifier: IdentitySignatureVerifier?,
    ): Boolean {
        if (alg == ALG_ES256) {
            if (signature.size != 64) return false
            val der = ieeeP1363ToDer(signature) ?: return false
            return runCatching {
                val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiDer))
                val verifier = Signature.getInstance("SHA256withECDSA")
                verifier.initVerify(pub)
                verifier.update(message)
                verifier.verify(der)
            }.getOrDefault(false)
        }
        return customVerifier != null && customVerifier.verify(alg, spkiDer, message, signature)
    }

    private fun signEs256P1363(keyPair: KeyPair, message: ByteArray): ByteArray {
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(message)
        val der = signer.sign()
        return derToIeeeP1363(der) ?: error("Invalid ECDSA DER signature produced by JCA.")
    }

    internal fun derToIeeeP1363(der: ByteArray): ByteArray? {
        if (der.size < 8 || der[0] != 0x30.toByte()) return null
        val seqLen = der[1].toInt() and 0xFF
        if (seqLen >= 0x80 || seqLen + 2 != der.size) return null
        var idx = 2
        if (idx + 2 > der.size || der[idx++] != 0x02.toByte()) return null
        val rLen = der[idx++].toInt() and 0xFF
        if (rLen <= 0 || idx + rLen > der.size) return null
        val rBytes = der.copyOfRange(idx, idx + rLen)
        idx += rLen
        if (idx + 2 > der.size || der[idx++] != 0x02.toByte()) return null
        val sLen = der[idx++].toInt() and 0xFF
        if (sLen <= 0 || idx + sLen != der.size) return null
        val sBytes = der.copyOfRange(idx, idx + sLen)

        val out = ByteArray(64)
        if (!copyDerIntTo32(rBytes, out, 0)) return null
        if (!copyDerIntTo32(sBytes, out, 32)) return null
        return out
    }

    private fun copyDerIntTo32(src: ByteArray, dst: ByteArray, dstOffset: Int): Boolean {
        if (src.isEmpty()) return false
        if ((src[0].toInt() and 0x80) != 0) return false
        if (src.size > 1 && src[0] == 0.toByte() && (src[1].toInt() and 0x80) == 0) return false
        val start = if (src.size > 1 && src[0] == 0.toByte()) 1 else 0
        val len = src.size - start
        if (len !in 1..32) return false
        System.arraycopy(src, start, dst, dstOffset + (32 - len), len)
        return true
    }

    internal fun ieeeP1363ToDer(sig: ByteArray): ByteArray? {
        if (sig.size != 64) return null
        val r = encodeDerUnsignedInt(sig.copyOfRange(0, 32))
        val s = encodeDerUnsignedInt(sig.copyOfRange(32, 64))
        val total = 2 + r.size + 2 + s.size
        val out = ByteArray(2 + total)
        var i = 0
        out[i++] = 0x30
        out[i++] = total.toByte()
        out[i++] = 0x02
        out[i++] = r.size.toByte()
        System.arraycopy(r, 0, out, i, r.size); i += r.size
        out[i++] = 0x02
        out[i++] = s.size.toByte()
        System.arraycopy(s, 0, out, i, s.size)
        return out
    }

    private fun encodeDerUnsignedInt(raw: ByteArray): ByteArray {
        var start = 0
        while (start < raw.size - 1 && raw[start] == 0.toByte()) start++
        val needPad = (raw[start].toInt() and 0x80) != 0
        val len = raw.size - start
        val out = ByteArray(if (needPad) len + 1 else len)
        System.arraycopy(raw, start, out, if (needPad) 1 else 0, len)
        return out
    }

    private fun isHex64Lower(value: String): Boolean =
        value.length == 64 && value.all { (it in '0'..'9') || (it in 'a'..'f') }

    private fun isValidNonceHex(value: String): Boolean =
        value.length in 32..128 && (value.length and 1) == 0 &&
            value.all { (it in '0'..'9') || (it in 'a'..'f') || (it in 'A'..'F') }

    private fun fail(code: String) = IdentityRotationVerificationResult(isValid = false, errorCode = code)
}
