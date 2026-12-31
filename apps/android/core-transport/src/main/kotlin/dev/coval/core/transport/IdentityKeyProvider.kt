package dev.coval.core.transport

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec

enum class IdentityKeyAlgorithm(
    val wireName: String,
    val isPostQuantum: Boolean,
    val maxSignatureBytes: Int,
) {
    ES256("ES256", isPostQuantum = false, maxSignatureBytes = 64),
    ML_DSA_65("ML-DSA-65", isPostQuantum = true, maxSignatureBytes = 3309),
    ML_DSA_87("ML-DSA-87", isPostQuantum = true, maxSignatureBytes = 4627);

    companion object {
        private const val HEX_CHARS = "0123456789abcdef"

        fun fromWireName(wireName: String?): IdentityKeyAlgorithm? =
            entries.firstOrNull { it.wireName == wireName }

        fun computeDeviceId(spkiDer: ByteArray): String {
            require(spkiDer.isNotEmpty()) { "SPKI DER bytes must not be empty." }
            val digest = MessageDigest.getInstance("SHA-256").digest(spkiDer)
            val sb = StringBuilder(digest.size * 2)
            for (b in digest) {
                val v = b.toInt() and 0xFF
                sb.append(HEX_CHARS[v ushr 4]).append(HEX_CHARS[v and 0x0F])
            }
            return sb.toString()
        }
    }
}

/**
 * Algorithm-agnostic device identity key abstraction for Issue #133 Phase C,
 * decoupling callers from concrete ECDSA P-256 types while retaining full ECC compatibility.
 */
interface IdentityKeyProvider {
    val algorithm: IdentityKeyAlgorithm
    val wireAlgorithm: String get() = algorithm.wireName
    val deviceId: String
    fun exportSubjectPublicKeyInfo(): ByteArray
    fun signData(data: ByteArray): ByteArray
    fun verifyData(data: ByteArray, signature: ByteArray): Boolean
}

class EcdsaP256IdentityKeyProvider(
    private val keyPair: KeyPair,
) : IdentityKeyProvider {

    private val spkiDer: ByteArray = keyPair.public.encoded.copyOf()

    override val algorithm: IdentityKeyAlgorithm = IdentityKeyAlgorithm.ES256
    override val deviceId: String = IdentityKeyAlgorithm.computeDeviceId(spkiDer)

    override fun exportSubjectPublicKeyInfo(): ByteArray = spkiDer.copyOf()

    override fun signData(data: ByteArray): ByteArray {
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(data)
        return derToIeeeP1363(signer.sign(), 32)
    }

    override fun verifyData(data: ByteArray, signature: ByteArray): Boolean {
        if (signature.size != 64) return false
        return try {
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(keyPair.public)
            verifier.update(data)
            verifier.verify(ieeeP1363ToDer(signature, 32))
        } catch (_: Exception) {
            false
        }
    }

    companion object {
        fun createEphemeral(): EcdsaP256IdentityKeyProvider {
            val kp = KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec("secp256r1"))
            }.generateKeyPair()
            return EcdsaP256IdentityKeyProvider(kp)
        }

        internal fun derToIeeeP1363(der: ByteArray, partLen: Int): ByteArray {
            require(der.size >= 8 && der[0].toInt() == 0x30) { "Invalid DER ECDSA signature" }
            val lenByte = der[1].toInt() and 0xFF
            val seqLen: Int
            var offset: Int
            if ((lenByte and 0x80) == 0) {
                seqLen = lenByte
                offset = 2
            } else {
                val count = lenByte and 0x7F
                require(count in 1..2 && 2 + count <= der.size) { "Invalid DER SEQUENCE length" }
                var acc = 0
                for (i in 0 until count) acc = (acc shl 8) or (der[2 + i].toInt() and 0xFF)
                val minSeqLen = if (count == 1) 0x80 else 0x100
                require(acc >= minSeqLen) { "Non-minimal DER SEQUENCE length" }
                seqLen = acc
                offset = 2 + count
            }
            require(offset + seqLen == der.size) { "DER SEQUENCE length mismatch" }

            require(offset + 2 <= der.size && der[offset].toInt() == 0x02) { "Expected DER integer r" }
            val rLen = der[offset + 1].toInt() and 0xFF
            require((rLen and 0x80) == 0 && offset + 2 + rLen <= der.size) { "Invalid DER integer r length" }
            val rStart = offset + 2

            val sTag = rStart + rLen
            require(sTag + 2 <= der.size && der[sTag].toInt() == 0x02) { "Expected DER integer s" }
            val sLen = der[sTag + 1].toInt() and 0xFF
            require((sLen and 0x80) == 0 && sTag + 2 + sLen == der.size) { "Invalid DER integer s length" }
            val sStart = sTag + 2

            val out = ByteArray(partLen * 2)
            copyUnsigned(der, rStart, rLen, out, 0, partLen)
            copyUnsigned(der, sStart, sLen, out, partLen, partLen)
            return out
        }

        private fun copyUnsigned(src: ByteArray, srcOff: Int, srcLen: Int, dst: ByteArray, dstOff: Int, dstLen: Int) {
            require(srcLen > 0) { "ASN.1 INTEGER cannot be empty" }
            require((src[srcOff].toInt() and 0x80) == 0) { "ASN.1 INTEGER cannot be negative" }
            var off = srcOff
            var len = srcLen
            if (len > 1 && src[off].toInt() == 0) {
                require((src[off + 1].toInt() and 0x80) != 0) { "Non-minimal leading zero in ASN.1 INTEGER" }
                off++
                len--
            }
            require(len <= dstLen) { "ECDSA integer exceeds curve size" }
            System.arraycopy(src, off, dst, dstOff + (dstLen - len), len)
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
}

object IdentityKeyNegotiator {
    private val preferenceOrder = listOf(
        IdentityKeyAlgorithm.ML_DSA_87,
        IdentityKeyAlgorithm.ML_DSA_65,
        IdentityKeyAlgorithm.ES256,
    )

    fun negotiate(
        localSupported: Collection<IdentityKeyAlgorithm>,
        remoteSupported: Collection<IdentityKeyAlgorithm>,
    ): IdentityKeyAlgorithm? {
        val local = localSupported.toSet()
        val remote = remoteSupported.toSet()
        return preferenceOrder.firstOrNull { it in local && it in remote }
    }

    fun negotiateWireNames(
        localWireNames: Collection<String>,
        remoteWireNames: Collection<String>,
    ): String? {
        val local = localWireNames.mapNotNull(IdentityKeyAlgorithm::fromWireName)
        val remote = remoteWireNames.mapNotNull(IdentityKeyAlgorithm::fromWireName)
        return negotiate(local, remote)?.wireName
    }
}
