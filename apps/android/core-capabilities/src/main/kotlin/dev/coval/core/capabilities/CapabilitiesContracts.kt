package dev.coval.core.capabilities

import android.os.ParcelFileDescriptor
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class CloudFileIdentity(
    val deviceId: String,
    val posixPath: String
)

object FileIdentityCodec {
    const val MAX_BLOB_BYTES = 4096
    private val MAGIC = byteArrayOf(0x43, 0x56, 0x46, 0x49) // "CVFI"
    private const val VERSION: Byte = 1

    fun encode(deviceId: String, posixPath: String): ByteArray {
        require(deviceId.isNotEmpty()) { "deviceId cannot be empty" }
        require(posixPath.startsWith("/")) { "posixPath must start with '/'" }

        val devBytes = deviceId.toByteArray(Charsets.UTF_8)
        val pathBytes = posixPath.toByteArray(Charsets.UTF_8)
        require(devBytes.size in 1..128) { "deviceId UTF-8 length must be 1..128" }

        val totalLen = 8 + devBytes.size + pathBytes.size
        require(totalLen <= MAX_BLOB_BYTES) { "FileIdentity exceeds 4096-byte NTFS ceiling" }

        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        buf.put(MAGIC)
        buf.put(VERSION)
        buf.put(devBytes.size.toByte())
        buf.put(devBytes)
        buf.putShort(pathBytes.size.toShort())
        buf.put(pathBytes)
        return buf.array()
    }

    fun decode(blob: ByteArray): CloudFileIdentity {
        require(blob.size in 10..MAX_BLOB_BYTES) { "FileIdentity length out of range" }
        require(
            blob[0] == MAGIC[0] && blob[1] == MAGIC[1] && blob[2] == MAGIC[2] && blob[3] == MAGIC[3] &&
                blob[4] == VERSION
        ) { "Invalid FileIdentity magic or version" }

        val devLen = blob[5].toInt() and 0xFF
        require(devLen > 0 && 8 + devLen <= blob.size) { "Invalid deviceId length" }
        val pathLen = ByteBuffer.wrap(blob, 6 + devLen, 2).order(ByteOrder.BIG_ENDIAN).short.toInt() and 0xFFFF
        require(pathLen > 0 && 8 + devLen + pathLen == blob.size) { "Mismatched posixPath length" }

        val deviceId = String(blob, 6, devLen, Charsets.UTF_8)
        val posixPath = String(blob, 8 + devLen, pathLen, Charsets.UTF_8)
        require(posixPath.startsWith("/")) { "Decoded posixPath must start with '/'" }
        return CloudFileIdentity(deviceId, posixPath)
    }

    fun sanitizeNtfsDisplayName(segment: String): String {
        require(segment.isNotEmpty()) { "segment cannot be empty" }
        val chars = segment.toCharArray()
        for (i in chars.indices) {
            val c = chars[i]
            if (c.code < 0x20 || c == '<' || c == '>' || c == ':' || c == '"' ||
                c == '/' || c == '\\' || c == '|' || c == '?' || c == '*'
            ) {
                chars[i] = '_'
            }
        }
        if (chars.last() == ' ' || chars.last() == '.') {
            chars[chars.lastIndex] = '_'
        }
        return String(chars)
    }
}

object Tier2SelinuxSafePipeFactory {
    /**
     * Creates an already-connected socketpair (falling back to anonymous pipe pair on restrictive OEM policies)
     * inside the main app process so one FD can be handed across AgentBinder to UID 2000 CovalAgentMain
     * without triggering SELinux `unix_stream_socket { connectto }` denials.
     */
    fun createStreamPair(): Array<ParcelFileDescriptor> =
        try {
            ParcelFileDescriptor.createSocketPair()
        } catch (_: Exception) {
            ParcelFileDescriptor.createPipe()
        }
}
