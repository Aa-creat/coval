package dev.coval.core.transport

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object SasAndQrCrypto {
    private val SAS_COMMIT_DOMAIN = "coval-sas-commit-v1".toByteArray(Charsets.UTF_8)
    private val SAS_DERIVE_DOMAIN = "coval-sas-v1".toByteArray(Charsets.UTF_8)
    private val QR_SCANNER_DOMAIN = "coval-qr-scanner-v1".toByteArray(Charsets.UTF_8)
    private val QR_HOST_DOMAIN = "coval-qr-host-v1".toByteArray(Charsets.UTF_8)
    private val GBOARD_BRIDGE_SAS_DOMAIN = "coval-bridge-sas-v1".toByteArray(Charsets.UTF_8)

    fun computeSasCommit(
        fpInitiator: ByteArray,
        fpResponder: ByteArray,
        nonceInitiator: ByteArray
    ): ByteArray {
        require(fpInitiator.size == 32) { "fpInitiator must be 32 bytes" }
        require(fpResponder.size == 32) { "fpResponder must be 32 bytes" }
        require(nonceInitiator.size == 32) { "nonceInitiator must be 32 bytes" }

        val md = MessageDigest.getInstance("SHA-256")
        md.update(SAS_COMMIT_DOMAIN)
        md.update(fpInitiator)
        md.update(fpResponder)
        md.update(nonceInitiator)
        return md.digest()
    }

    fun verifySasCommit(
        expectedCommit: ByteArray,
        fpInitiator: ByteArray,
        fpResponder: ByteArray,
        revealedNonceInitiator: ByteArray
    ): Boolean {
        if (expectedCommit.size != 32) return false
        val actual = computeSasCommit(fpInitiator, fpResponder, revealedNonceInitiator)
        return MessageDigest.isEqual(expectedCommit, actual)
    }

    fun deriveSixDigitSas(
        fpInitiator: ByteArray,
        fpResponder: ByteArray,
        nonceInitiator: ByteArray,
        nonceResponder: ByteArray
    ): String {
        require(fpInitiator.size == 32 && fpResponder.size == 32) { "Fingerprints must be 32 bytes" }
        require(nonceInitiator.size == 32 && nonceResponder.size == 32) { "Nonces must be 32 bytes" }

        val md = MessageDigest.getInstance("SHA-256")
        md.update(SAS_DERIVE_DOMAIN)
        md.update(fpInitiator)
        md.update(fpResponder)
        md.update(nonceInitiator)
        md.update(nonceResponder)
        val digest = md.digest()
        val u31 = ByteBuffer.wrap(digest, 0, 4).order(ByteOrder.BIG_ENDIAN).int and 0x7FFFFFFF
        val code = u31 % 1_000_000
        return "%06d".format(code)
    }

    fun computeQrScannerHmac(
        kQr: ByteArray,
        fpScanner: ByteArray,
        fpHost: ByteArray,
        sessionNonce: ByteArray
    ): ByteArray = computeDirectionalHmac(QR_SCANNER_DOMAIN, kQr, fpScanner, fpHost, sessionNonce)

    fun computeQrHostHmac(
        kQr: ByteArray,
        fpScanner: ByteArray,
        fpHost: ByteArray,
        sessionNonce: ByteArray
    ): ByteArray = computeDirectionalHmac(QR_HOST_DOMAIN, kQr, fpScanner, fpHost, sessionNonce)

    fun computeGboardBridgeSas4Digits(
        clientNonce: ByteArray,
        hostNonce: ByteArray,
        covalCertSha256: String
    ): String {
        require(clientNonce.size == 16 && hostNonce.size == 16) { "Bridge nonces must be 16 bytes" }
        val normalizedCert = covalCertSha256.trim().lowercase()
        require(normalizedCert.length == 64) { "covalCertSha256 must be 64 hex chars" }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(GBOARD_BRIDGE_SAS_DOMAIN)
        md.update(clientNonce)
        md.update(hostNonce)
        md.update(normalizedCert.toByteArray(Charsets.UTF_8))
        val digest = md.digest()
        val u31 = ByteBuffer.wrap(digest, 0, 4).order(ByteOrder.BIG_ENDIAN).int and 0x7FFFFFFF
        return "%04d".format(u31 % 10_000)
    }

    private fun computeDirectionalHmac(
        domain: ByteArray,
        kQr: ByteArray,
        fpScanner: ByteArray,
        fpHost: ByteArray,
        sessionNonce: ByteArray
    ): ByteArray {
        require(kQr.size == 32 && fpScanner.size == 32 && fpHost.size == 32 && sessionNonce.size == 32)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(kQr, "HmacSHA256"))
        mac.update(domain)
        mac.update(fpScanner)
        mac.update(fpHost)
        mac.update(sessionNonce)
        return mac.doFinal()
    }
}

data class DataChunkHeader(
    val streamId: UInt,
    val offset: ULong,
    val priority: UShort,
    val flags: UShort,
    val payloadLen: UInt
) {
    init {
        require(payloadLen <= MAX_CHUNK_PAYLOAD_BYTES) { "Chunk exceeds 256 KiB limit" }
    }

    fun encode(): ByteArray {
        val buf = ByteBuffer.allocate(SIZE_BYTES).order(ByteOrder.BIG_ENDIAN)
        buf.putInt(streamId.toInt())
        buf.putLong(offset.toLong())
        buf.putShort(priority.toShort())
        buf.putShort(flags.toShort())
        buf.putInt(payloadLen.toInt())
        return buf.array()
    }

    companion object {
        const val SIZE_BYTES = 20
        val MAX_CHUNK_PAYLOAD_BYTES: UInt = 262_144u
        val WAN_MEDIA_LOW_WATERMARK_BYTES: UInt = 32_768u

        fun decode(bytes: ByteArray): DataChunkHeader {
            require(bytes.size >= SIZE_BYTES) { "Buffer smaller than 20B DataChunkHeader" }
            val buf = ByteBuffer.wrap(bytes, 0, SIZE_BYTES).order(ByteOrder.BIG_ENDIAN)
            return DataChunkHeader(
                streamId = buf.int.toUInt(),
                offset = buf.long.toULong(),
                priority = buf.short.toUShort(),
                flags = buf.short.toUShort(),
                payloadLen = buf.int.toUInt()
            )
        }
    }
}

data class MediaFragmentHeader(
    val streamEpoch: UByte,
    val frameId: UInt,
    val fragIdx: UShort,
    val fragTotal: UShort,
    val flags: UByte,
    val captureMonoUs: Long
) {
    init {
        require(fragTotal > 0u && fragIdx < fragTotal) { "Invalid fragment bounds" }
    }

    fun encode(): ByteArray {
        val buf = ByteBuffer.allocate(SIZE_BYTES).order(ByteOrder.BIG_ENDIAN)
        buf.put(streamEpoch.toByte())
        buf.putInt(frameId.toInt())
        buf.putShort(fragIdx.toShort())
        buf.putShort(fragTotal.toShort())
        buf.put(flags.toByte())
        buf.putLong(captureMonoUs)
        return buf.array()
    }

    companion object {
        const val SIZE_BYTES = 18

        fun decode(bytes: ByteArray): MediaFragmentHeader {
            require(bytes.size >= SIZE_BYTES) { "Buffer smaller than 18B MediaFragmentHeader" }
            val buf = ByteBuffer.wrap(bytes, 0, SIZE_BYTES).order(ByteOrder.BIG_ENDIAN)
            return MediaFragmentHeader(
                streamEpoch = buf.get().toUByte(),
                frameId = buf.int.toUInt(),
                fragIdx = buf.short.toUShort(),
                fragTotal = buf.short.toUShort(),
                flags = buf.get().toUByte(),
                captureMonoUs = buf.long
            )
        }
    }
}
