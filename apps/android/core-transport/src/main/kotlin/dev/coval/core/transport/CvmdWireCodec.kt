package dev.coval.core.transport

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

data class CvmdWireFrame(
    val flags: Int,
    val width: Int,
    val height: Int,
    val captureMonoUs: Long,
    val payload: ByteArray
)

/**
 * Binary wire codec for same-port "CVMD" media frames:
 * `[4B payloadLen BE][1B flags][2B width BE][2B height BE][8B captureMonoUs BE][payload]`.
 */
object CvmdWireCodec {
    val MAGIC_BYTES = byteArrayOf('C'.code.toByte(), 'V'.code.toByte(), 'M'.code.toByte(), 'D'.code.toByte())
    const val FRAME_HEADER_BYTES = 17
    const val MAX_FRAME_BYTES = 4 * 1024 * 1024

    fun isCvmdMagic(first4: ByteArray): Boolean =
        first4.size >= 4 &&
            first4[0] == MAGIC_BYTES[0] &&
            first4[1] == MAGIC_BYTES[1] &&
            first4[2] == MAGIC_BYTES[2] &&
            first4[3] == MAGIC_BYTES[3]

    fun writeFrame(
        dos: DataOutputStream,
        flags: Int,
        width: Int,
        height: Int,
        captureMonoUs: Long,
        payload: ByteArray
    ) {
        require(payload.size <= MAX_FRAME_BYTES) { "CVMD frame exceeds MAX_FRAME_BYTES" }
        dos.writeInt(payload.size)
        dos.writeByte(flags)
        dos.writeShort(width.coerceIn(0, 65535))
        dos.writeShort(height.coerceIn(0, 65535))
        dos.writeLong(captureMonoUs)
        if (payload.isNotEmpty()) {
            dos.write(payload)
        }
    }

    fun encodeFrame(flags: Int, width: Int, height: Int, captureMonoUs: Long, payload: ByteArray): ByteArray {
        val baos = ByteArrayOutputStream(FRAME_HEADER_BYTES + payload.size)
        writeFrame(DataOutputStream(baos), flags, width, height, captureMonoUs, payload)
        return baos.toByteArray()
    }

    fun readFrame(dis: DataInputStream): CvmdWireFrame? {
        val len = dis.readInt()
        if (len < 0 || len > MAX_FRAME_BYTES) return null
        val flags = dis.readUnsignedByte()
        val width = dis.readUnsignedShort()
        val height = dis.readUnsignedShort()
        val captureUs = dis.readLong()
        val payload = if (len > 0) ByteArray(len) else ByteArray(0)
        if (len > 0 && !CvdtProtocol.readExact(dis, payload)) return null
        return CvmdWireFrame(flags, width, height, captureUs, payload)
    }
}
