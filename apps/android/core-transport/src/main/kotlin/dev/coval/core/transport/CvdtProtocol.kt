package dev.coval.core.transport

import java.io.EOFException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object CvdtOp {
    const val READ_REQ: Byte = 0x01
    const val CANCEL_REQ: Byte = 0x02
    const val WRITE_REQ: Byte = 0x03
    const val TRUNCATE_REQ: Byte = 0x04
    const val FLUSH_CLOSE_REQ: Byte = 0x05
}

object CvdtWriteFlags {
    const val NONE: Int = 0
    const val CREATE_TRUNCATE: Int = 0x01
    const val FLUSH: Int = 0x02
}

object DataChunkFlags {
    const val NONE: Int = 0
    const val FIN: Int = 0x0001
    const val RST_CANCEL: Int = 0x0002
    const val ERR: Int = 0x0004
    const val RESUME: Int = 0x0008
    const val EOF: Int = 0x0010
}

object CovalFsError {
    const val OK = 0
    const val ENOENT = 1
    const val EACCES = 2
    const val EIO = 3
    const val ESTALE = 4
    const val ENOSPC = 5
    const val EBUSY = 6
    const val EEXIST = 7
    const val EISDIR = 8
    const val ENOTDIR = 9
    const val ENOTEMPTY = 10
    const val EINVAL = 11
    const val ETIMEDOUT = 12
}

object CvdtHandshakeStatus {
    const val OK: Byte = 0x00
    const val ERR_AUTH: Byte = 0x01
    const val ERR_STALE_SESSION: Byte = 0x02
    const val ERR_VER: Byte = 0x03
}

data class DataTransportProfile(
    val maxChunkSize: Int,
    val prefetchBlocks: Int,
    val maxConcurrentConns: Int
) {
    companion object {
        val LAN_DEFAULT = DataTransportProfile(256 * 1024, 10, 6)
        val WAN_MEDIA_ACTIVE = DataTransportProfile(32 * 1024, 0, 1)
    }
}

data class CvdtSessionCredentials(val sessionId16: ByteArray, val poolToken32: ByteArray)

object CvdtProtocol {
    val MAGIC_BYTES = byteArrayOf('C'.code.toByte(), 'V'.code.toByte(), 'D'.code.toByte(), 'T'.code.toByte())
    const val PROTO_VERSION: Byte = 1
    const val HANDSHAKE_BYTES = 53
    const val HANDSHAKE_ACK_BYTES = 4
    const val LIGHT_HEAD_READ_THRESHOLD_BYTES = 64 * 1024
    const val DEFAULT_BLOCK_BYTES = 256 * 1024

    fun isCvdtMagic(first4: ByteArray): Boolean =
        first4.size >= 4 &&
            first4[0] == MAGIC_BYTES[0] &&
            first4[1] == MAGIC_BYTES[1] &&
            first4[2] == MAGIC_BYTES[2] &&
            first4[3] == MAGIC_BYTES[3]

    fun deriveSessionCredentials(fpA: ByteArray, fpB: ByteArray, sessionSalt: String): CvdtSessionCredentials {
        val aFirst = compareUnsigned(fpA, fpB) <= 0
        val first = if (aFirst) fpA else fpB
        val second = if (aFirst) fpB else fpA
        val saltBytes = sessionSalt.toByteArray(StandardCharsets.UTF_8)

        val sha = MessageDigest.getInstance("SHA-256")
        sha.update("coval-session-id-v1".toByteArray(StandardCharsets.US_ASCII))
        sha.update(first)
        sha.update(second)
        sha.update(saltBytes)
        val sessionId16 = sha.digest().copyOf(16)

        sha.reset()
        sha.update("coval-session-key-v1".toByteArray(StandardCharsets.US_ASCII))
        sha.update(first)
        sha.update(second)
        sha.update(saltBytes)
        val sessionKey = sha.digest()

        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(sessionKey, "HmacSHA256"))
        mac.update("coval-data-pool-v1".toByteArray(StandardCharsets.US_ASCII))
        mac.update(sessionId16)
        val poolToken32 = mac.doFinal()
        return CvdtSessionCredentials(sessionId16, poolToken32)
    }

    fun buildHandshake(creds: CvdtSessionCredentials): ByteArray {
        val buf = ByteArray(HANDSHAKE_BYTES)
        System.arraycopy(MAGIC_BYTES, 0, buf, 0, 4)
        buf[4] = PROTO_VERSION
        System.arraycopy(creds.sessionId16, 0, buf, 5, 16)
        System.arraycopy(creds.poolToken32, 0, buf, 21, 32)
        return buf
    }

    fun buildReadReq(streamId: Int, priority: Int, offset: Long, length: Int, posixPath: String): ByteArray {
        val pathBytes = posixPath.toByteArray(StandardCharsets.UTF_8)
        val bb = ByteBuffer.allocate(21 + pathBytes.size).order(ByteOrder.BIG_ENDIAN)
        bb.put(CvdtOp.READ_REQ)
        bb.putInt(streamId)
        bb.putShort(priority.toShort())
        bb.putLong(offset)
        bb.putInt(length)
        bb.putShort(pathBytes.size.toShort())
        bb.put(pathBytes)
        return bb.array()
    }

    fun buildCancelReq(streamId: Int): ByteArray =
        ByteBuffer.allocate(5).order(ByteOrder.BIG_ENDIAN)
            .put(CvdtOp.CANCEL_REQ)
            .putInt(streamId)
            .array()

    fun buildWriteReq(streamId: Int, flags: Int, offset: Long, posixPath: String, data: ByteArray): ByteArray {
        require(data.size <= DataChunkHeader.MAX_CHUNK_PAYLOAD_BYTES.toInt()) { "Write chunk exceeds 256 KiB" }
        val pathBytes = posixPath.toByteArray(StandardCharsets.UTF_8)
        val bb = ByteBuffer.allocate(21 + pathBytes.size + data.size).order(ByteOrder.BIG_ENDIAN)
        bb.put(CvdtOp.WRITE_REQ)
        bb.putInt(streamId)
        bb.putShort(flags.toShort())
        bb.putLong(offset)
        bb.putInt(data.size)
        bb.putShort(pathBytes.size.toShort())
        bb.put(pathBytes)
        bb.put(data)
        return bb.array()
    }

    fun buildTruncateReq(streamId: Int, newSize: Long, posixPath: String): ByteArray {
        val pathBytes = posixPath.toByteArray(StandardCharsets.UTF_8)
        val bb = ByteBuffer.allocate(15 + pathBytes.size).order(ByteOrder.BIG_ENDIAN)
        bb.put(CvdtOp.TRUNCATE_REQ)
        bb.putInt(streamId)
        bb.putLong(newSize)
        bb.putShort(pathBytes.size.toShort())
        bb.put(pathBytes)
        return bb.array()
    }

    fun buildFlushCloseReq(streamId: Int, posixPath: String): ByteArray {
        val pathBytes = posixPath.toByteArray(StandardCharsets.UTF_8)
        val bb = ByteBuffer.allocate(7 + pathBytes.size).order(ByteOrder.BIG_ENDIAN)
        bb.put(CvdtOp.FLUSH_CLOSE_REQ)
        bb.putInt(streamId)
        bb.putShort(pathBytes.size.toShort())
        bb.put(pathBytes)
        return bb.array()
    }

    fun readExact(input: InputStream, buf: ByteArray, offset: Int = 0, len: Int = buf.size): Boolean {
        var readTotal = 0
        while (readTotal < len) {
            val n = input.read(buf, offset + readTotal, len - readTotal)
            if (n < 0) {
                if (readTotal == 0) return false
                throw EOFException("Truncated CVDT frame")
            }
            readTotal += n
        }
        return true
    }

    fun discardExact(input: InputStream, len: Int) {
        val scratch = ByteArray(minOf(len, 16384))
        var rem = len
        while (rem > 0) {
            val n = input.read(scratch, 0, minOf(rem, scratch.size))
            if (n < 0) throw EOFException("Truncated CVDT payload during drain")
            rem -= n
        }
    }

    private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        val min = minOf(a.size, b.size)
        for (i in 0 until min) {
            val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (diff != 0) return diff
        }
        return a.size - b.size
    }
}
