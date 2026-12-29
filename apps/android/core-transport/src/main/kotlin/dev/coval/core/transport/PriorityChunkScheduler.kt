package dev.coval.core.transport

import java.util.PriorityQueue

object ChunkPriority {
    const val HIGH: UShort = 0u
    const val NORMAL: UShort = 100u
    const val BULK: UShort = 200u
}

object ChunkFlags {
    const val NONE: UShort = 0x0000u
    const val FIN: UShort = 0x0001u
    const val RST_CANCEL: UShort = 0x0002u
    const val ERR: UShort = 0x0004u
    const val RESUME: UShort = 0x0008u
    const val EOF: UShort = 0x0010u
}

data class QueuedChunk(
    val header: DataChunkHeader,
    val payload: ByteArray,
    val sequence: Long
)

class PriorityChunkScheduler {
    private val queue = PriorityQueue<QueuedChunk>(
        compareBy<QueuedChunk> { it.header.priority }.thenBy { it.sequence }
    )
    private var nextSequence = 0L

    @Synchronized
    fun size(): Int = queue.size

    @Synchronized
    fun enqueue(header: DataChunkHeader, payload: ByteArray) {
        require(payload.size.toUInt() == header.payloadLen) {
            "Payload length does not match DataChunkHeader.payloadLen."
        }
        require(header.payloadLen <= DataChunkHeader.MAX_CHUNK_PAYLOAD_BYTES) {
            "Chunk exceeds 256 KiB ceiling."
        }
        queue.add(QueuedChunk(header, payload, ++nextSequence))
    }

    @Synchronized
    fun dequeueOrNull(): QueuedChunk? = queue.poll()
}
