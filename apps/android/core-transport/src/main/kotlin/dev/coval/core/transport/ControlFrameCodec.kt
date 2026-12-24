package dev.coval.core.transport

import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

object ControlFrameCodec {
    const val LENGTH_PREFIX_BYTES = 4
    const val MAX_PAYLOAD_BYTES = 4 * 1024 * 1024

    fun encodeUtf8Json(json: String): ByteArray {
        val payload = json.toByteArray(StandardCharsets.UTF_8)
        require(payload.isNotEmpty() && payload.size <= MAX_PAYLOAD_BYTES) {
            "Control frame size out of bounds: ${payload.size}"
        }
        val frame = ByteArray(LENGTH_PREFIX_BYTES + payload.size)
        ByteBuffer.wrap(frame, 0, LENGTH_PREFIX_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(payload.size)
        System.arraycopy(payload, 0, frame, LENGTH_PREFIX_BYTES, payload.size)
        return frame
    }

    fun writeFrame(output: OutputStream, json: String) {
        output.write(encodeUtf8Json(json))
        output.flush()
    }

    fun readFrameOrNull(input: InputStream): String? {
        val lenBuf = ByteArray(LENGTH_PREFIX_BYTES)
        val headerRead = readExactOrEof(input, lenBuf)
        if (headerRead == 0) return null

        val len = ByteBuffer.wrap(lenBuf).order(ByteOrder.BIG_ENDIAN).int
        require(len in 1..MAX_PAYLOAD_BYTES) { "Invalid ControlEnvelope frame length: $len" }

        val body = ByteArray(len)
        val bodyRead = readExactOrEof(input, body)
        if (bodyRead < len) throw EOFException("Truncated ControlEnvelope payload.")
        return String(body, StandardCharsets.UTF_8)
    }

    private fun readExactOrEof(input: InputStream, buffer: ByteArray): Int {
        var offset = 0
        while (offset < buffer.size) {
            val n = input.read(buffer, offset, buffer.size - offset)
            if (n < 0) {
                if (offset == 0) return 0
                throw EOFException("Unexpected EOF mid-frame.")
            }
            offset += n
        }
        return offset
    }
}

object DataChunkStreamCodec {
    fun writeChunk(output: OutputStream, header: DataChunkHeader, payload: ByteArray) {
        require(payload.size.toUInt() == header.payloadLen) { "Payload length mismatch." }
        output.write(header.encode())
        if (payload.isNotEmpty()) {
            output.write(payload)
        }
        output.flush()
    }

    fun readChunkOrNull(input: InputStream): Pair<DataChunkHeader, ByteArray>? {
        val hdrBuf = ByteArray(DataChunkHeader.SIZE_BYTES)
        var offset = 0
        while (offset < hdrBuf.size) {
            val n = input.read(hdrBuf, offset, hdrBuf.size - offset)
            if (n < 0) {
                if (offset == 0) return null
                throw EOFException("Truncated DataChunkHeader.")
            }
            offset += n
        }
        val header = DataChunkHeader.decode(hdrBuf)
        val payload = ByteArray(header.payloadLen.toInt())
        var bodyOffset = 0
        while (bodyOffset < payload.size) {
            val n = input.read(payload, bodyOffset, payload.size - bodyOffset)
            if (n < 0) throw EOFException("Truncated DataChunk payload.")
            bodyOffset += n
        }
        return header to payload
    }
}
