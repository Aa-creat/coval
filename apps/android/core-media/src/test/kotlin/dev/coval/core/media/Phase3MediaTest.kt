package dev.coval.core.media

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Phase3MediaTest {
    @Test
    fun mediaFragmentHeaderMatchesGoldenVector() {
        val hdr = MediaFragmentHeader(
            streamEpoch = 3,
            frameId = 1024L,
            fragIdx = 1,
            fragTotal = 4,
            flags = MediaFragmentFlags.KEYFRAME_IDR,
            captureMonoUs = 9_876_543_210L
        )
        val hex = hdr.toBytes().joinToString("") { "%02x".format(it) }
        assertEquals("03000004000001000401000000024cb016ea", hex)
        assertEquals(hdr, MediaFragmentHeader.parse(hdr.toBytes()))
    }

    @Test
    fun fragmenterAndReassemblerRoundTripAndEpochDrop() {
        val frame = ByteArray(40_000) { i -> ((i * 31 + 7) and 0xFF).toByte() }
        val packets = MediaFragmenter.fragment(3, 1024L, MediaFragmentFlags.KEYFRAME_IDR, 9_876_543_210L, frame)
        assertEquals(3, packets.size)

        val reassembler = MediaFrameReassembler()
        assertNull(reassembler.ingest(packets[0], 100L, 12.0).completedFrame)
        assertNull(reassembler.ingest(packets[2], 102L, 12.0).completedFrame)
        val done = reassembler.ingest(packets[1], 105L, 12.0)
        assertNotNull(done.completedFrame)
        assertArrayEquals(frame, done.completedFrame!!.payload)

        // Epoch advance drops stale fragments
        val oldEpoch = MediaFragmenter.fragment(1, 10L, MediaFragmentFlags.NONE, 1000L, ByteArray(20_000))
        val stale = reassembler.ingest(oldEpoch[0], 200L, 15.0)
        assertNull(stale.completedFrame)
        assertEquals(3, reassembler.activeEpoch)
    }

    @Test
    fun abrClockSyncAndDeadmanGuardEnforceSpec() {
        val abr = MediaAbrController(8_000_000)
        assertEquals(131_072L, abr.computeHighWatermarkBytes())
        assertFalse(abr.shouldDropPFrame(100_000L))
        assertTrue(abr.shouldDropPFrame(150_000L))
        val reduced = abr.updateBitrate(200_000L, srttMs = 60.0, minRttMs = 20.0, pliTriggered = true)
        assertTrue(reduced in MediaAbrController.MIN_BITRATE_BPS until 8_000_000)

        val sync = MinRttClockSync()
        sync.recordSample(1000L, 1_000_000L, 2_010_000L, 1_020_000L)
        assertEquals(20_000.0, sync.minRttUs, 0.001)
        assertEquals(1.003, MinRttClockSync.computeAudioResampleRatio(500_000.0), 1e-6)
        assertEquals(0.997, MinRttClockSync.computeAudioResampleRatio(-500_000.0), 1e-6)

        val guard = InputDeadmanGuard()
        guard.onKeyState(0x11, true, 100L)
        guard.onKeyState(0x12, true, 110L)
        assertTrue(guard.onKeyState(0x1B, true, 120L))
        assertFalse(guard.isActive)

        guard.onMouseButton(1, true, 500L)
        assertFalse(guard.checkTimeoutAndRelease(1299L))
        assertTrue(guard.checkTimeoutAndRelease(1300L))
        assertTrue(guard.activeButtons.isEmpty())

        val sig = RtcSignalPayload("sess-1", "offer", sdp = "v=0", windowId = "main", bitrateBps = 8_000_000)
        val encoded = Json.encodeToString(sig)
        assertEquals(sig, Json.decodeFromString<RtcSignalPayload>(encoded))
    }
}
