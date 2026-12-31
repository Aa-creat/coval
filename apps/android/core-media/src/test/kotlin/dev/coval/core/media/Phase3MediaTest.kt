package dev.coval.core.media

import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class Phase3MediaTest {
    private fun locateGoldenVectors(): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (dir != null) {
            val candidate = File(dir, "spec/test-vectors/golden-vectors.json")
            if (candidate.isFile) return candidate
            dir = dir.parentFile
        }
        error("Could not locate spec/test-vectors/golden-vectors.json")
    }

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

    @Test
    fun rtcSignalAndInputEventMatchGoldenVectors() {
        val strictJson = Json { ignoreUnknownKeys = false }
        val root = Json.parseToJsonElement(locateGoldenVectors().readText()).jsonObject
        val p = root["phase23ControlPayloads"]!!.jsonObject

        val rtc = strictJson.decodeFromJsonElement<RtcSignalPayload>(p["rtcSignal"]!!)
        assertEquals("cast-42", rtc.sessionId)
        assertEquals("vcam_start", rtc.kind)
        assertEquals(2, rtc.streamEpoch)
        assertEquals(true, rtc.useFront)

        val input = strictJson.decodeFromJsonElement<InputEventPayload>(p["inputEvent"]!!)
        assertEquals("key_down", input.kind)
        assertEquals("win-1", input.windowId)
        assertEquals(65, input.code)
        assertTrue(input.down)
        assertEquals(99L, input.seq)

        assertThrows(SerializationException::class.java) {
            strictJson.decodeFromString<RtcSignalPayload>("""{"kind":"offer"}""")
        }
    }

    @Test
    fun inputEventCodecUnifiesNormU16LegacyAndMouseButtons() {
        val normEvt = InputEventPayload(
            kind = "mouse_abs",
            x = 0.5f,
            y = 0.25f,
            coordSpace = InputEventCodec.COORD_SPACE_NORM
        )
        assertEquals(32768 to 16384, InputEventCodec.resolveAbsoluteU16(normEvt))

        val u16Norm = InputEventCodec.resolveAbsoluteNorm(
            x = 65535.0,
            y = 0.0,
            coordSpace = InputEventCodec.COORD_SPACE_U16
        )
        assertNotNull(u16Norm)
        assertEquals(1f, u16Norm!!.first, 1e-5f)
        assertEquals(0f, u16Norm.second, 1e-5f)

        val legacyNorm = InputEventCodec.resolveAbsoluteNorm(
            x = 0.0,
            y = 0.0,
            dx = 32767.5,
            dy = 65535.0,
            coordSpace = null
        )
        assertNotNull(legacyNorm)
        assertEquals(0.5f, legacyNorm!!.first, 1e-3f)
        assertEquals(1f, legacyNorm.second, 1e-5f)

        assertEquals(InputEventCodec.MOUSE_BUTTON_LEFT, InputEventCodec.normalizeMouseButton(1))
        assertEquals(InputEventCodec.MOUSE_BUTTON_RIGHT, InputEventCodec.normalizeMouseButton(2))
        assertEquals(InputEventCodec.MOUSE_BUTTON_MIDDLE, InputEventCodec.normalizeMouseButton(3))
        assertEquals(InputEventCodec.MOUSE_BUTTON_LEFT, InputEventCodec.normalizeMouseButton(0))

        val encoded = Json.encodeToString(normEvt)
        val decoded = Json.decodeFromString<InputEventPayload>(encoded)
        assertEquals(InputEventCodec.COORD_SPACE_NORM, decoded.coordSpace)
        assertEquals(0.5f, decoded.x, 1e-5f)
        assertEquals(0.25f, decoded.y, 1e-5f)
    }
}
