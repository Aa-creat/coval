package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

class PriorityChunkSchedulerTest {
    @Test
    fun highPriorityPreemptsNormalAndBulk() {
        val scheduler = PriorityChunkScheduler()
        val bulk = ByteArray(16)
        val high = ByteArray(8)

        scheduler.enqueue(DataChunkHeader(1u, 0uL, ChunkPriority.BULK, ChunkFlags.NONE, 16u), bulk)
        scheduler.enqueue(DataChunkHeader(2u, 0uL, ChunkPriority.NORMAL, ChunkFlags.NONE, 16u), bulk)
        scheduler.enqueue(DataChunkHeader(3u, 0uL, ChunkPriority.HIGH, ChunkFlags.FIN, 8u), high)

        val first = scheduler.dequeueOrNull()
        assertNotNull(first)
        assertEquals(3u, first!!.header.streamId)

        val second = scheduler.dequeueOrNull()
        assertEquals(2u, second!!.header.streamId)

        val third = scheduler.dequeueOrNull()
        assertEquals(1u, third!!.header.streamId)
    }
}
