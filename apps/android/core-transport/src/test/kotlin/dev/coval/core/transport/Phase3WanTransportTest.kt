package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class Phase3WanTransportTest {

    @Test
    fun wanBackoffSchedulerYieldsDuringActiveMedia() {
        val sched = WanBackoffScheduler()
        assertEquals(WanBackoffScheduler.NORMAL_CHUNK_BYTES, sched.currentChunkLimitBytes())
        assertFalse(sched.shouldPauseBulkData(64L * 1024L))
        assertEquals(256 * 1024, sched.computeNextChunkSize(512 * 1024, 64L * 1024L))

        sched.setMediaActive(true)
        assertEquals(WanBackoffScheduler.MEDIA_ACTIVE_CHUNK_BYTES, sched.currentChunkLimitBytes())
        assertEquals(32 * 1024, sched.computeNextChunkSize(512 * 1024, 16L * 1024L))
        assertTrue(sched.shouldPauseBulkData(32L * 1024L))
        assertEquals(0, sched.computeNextChunkSize(512 * 1024, 32L * 1024L))

        sched.updateRtt(srtt = 70.0, minRtt = 35.0)
        assertTrue(sched.shouldPauseBulkData(0L))
        assertEquals(0, sched.computeNextChunkSize(8 * 1024, 0L))

        sched.updateRtt(srtt = 45.0, minRtt = 35.0)
        assertFalse(sched.shouldPauseBulkData(8L * 1024L))
        assertEquals(8 * 1024, sched.computeNextChunkSize(8 * 1024, 8L * 1024L))
    }

    @Test
    fun edgeSignalBoxEncryptDecryptRoundTripAndAadCheck() {
        val pairKey = ByteArray(32) { (it + 1).toByte() }
        val rvId = EdgeSignalBoxClient.deriveRendezvousId(pairKey, EdgeSignalBoxClient.computeTimeBucket(1_800_000_060L))
        assertEquals(64, rvId.length)

        val plain = """{"type":"offer","sdp":"v=0"}"""
        val blob = EdgeSignalBoxClient.encryptSignalBlobB64(pairKey, plain, rvId, "offer")
        val decoded = EdgeSignalBoxClient.decryptSignalBlobB64(pairKey, blob, rvId, "offer")
        assertEquals(plain, decoded)

        val failed = runCatching {
            EdgeSignalBoxClient.decryptSignalBlobB64(pairKey, blob, rvId, "answer")
        }.isFailure
        assertTrue(failed)
    }

    @Test
    fun relayRoomIdIsDeterministicAndBackoffResets() {
        val pairKey = ByteArray(32) { (it + 3).toByte() }
        val roomA = EdgeRelayWebSocketClient.deriveRoomId(pairKey)
        val roomB = EdgeRelayWebSocketClient.deriveRoomId(pairKey)
        assertEquals(64, roomA.length)
        assertEquals(roomA, roomB)

        val sched = WanBackoffScheduler()
        sched.setMediaActive(true)
        sched.updateRtt(srtt = 80.0, minRtt = 30.0)
        assertTrue(sched.shouldPauseBulkData(0L))
        sched.resetRtt()
        assertEquals(0.0, sched.currentSrttMs, 0.0001)
        assertEquals(0.0, sched.currentMinRttMs, 0.0001)
        assertEquals(0, sched.computeNextChunkSize(0, 0L))
    }

    @Test
    fun edgeSignalBoxRejectsInvalidRoleAndOversizedBlob() {
        val pairKey = ByteArray(32) { 7 }
        val rvId = EdgeSignalBoxClient.deriveRendezvousId(pairKey, 100L)
        assertTrue(runCatching {
            EdgeSignalBoxClient.encryptSignalBlobB64(pairKey, "{}", rvId, "invalid")
        }.isFailure)
        val hugePayload = "{\"sdp\":\"" + "A".repeat(EdgeSignalBoxClient.MAX_SIGNAL_BLOB_BYTES) + "\"}"
        assertTrue(runCatching {
            EdgeSignalBoxClient.encryptSignalBlobB64(pairKey, hugePayload, rvId, "offer")
        }.isFailure)
    }
}
