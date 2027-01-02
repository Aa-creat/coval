package dev.coval.core.media

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class OpusAudioDecoderSessionTest {

    private class FakeOpusDecoderBackend : OpusDecoderBackend {
        var nextHandle = 100L
        var throwUnsatisfiedLink = false
        var failDecode = false
        val created = mutableListOf<Pair<Int, Int>>()
        val destroyed = mutableListOf<Long>()
        val decodedPackets = mutableListOf<Pair<ByteArray?, Boolean>>()

        override fun createDecoder(sampleRate: Int, channels: Int): Long {
            if (throwUnsatisfiedLink) throw UnsatisfiedLinkError("libopus unavailable in JVM test")
            created += sampleRate to channels
            return nextHandle++
        }

        override fun decodePcm16(
            decoderHandle: Long,
            packet: ByteArray?,
            packetLen: Int,
            outPcm: ShortArray,
            maxFrameSamplesPerChannel: Int,
            decodeFec: Boolean
        ): Int {
            decodedPackets += packet to decodeFec
            if (failDecode) return -4
            outPcm[0] = 0x1234.toShort()
            outPcm[1] = (-1234).toShort()
            return maxFrameSamplesPerChannel
        }

        override fun destroyDecoder(decoderHandle: Long) {
            destroyed += decoderHandle
        }
    }

    @Test
    fun decodesLittleEndianPcm16AndSupportsPlc() {
        val backend = FakeOpusDecoderBackend()
        val session = OpusAudioDecoderSession(backend)

        val pcm = session.decodeToPcm16Bytes(byteArrayOf(0x01, 0x02, 0x03), 48_000, 2)
        assertNotNull(pcm)
        assertEquals(960 * 2 * 2, pcm!!.size)

        val shorts = ByteBuffer.wrap(pcm).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer()
        assertEquals(0x1234.toShort(), shorts.get(0))
        assertEquals((-1234).toShort(), shorts.get(1))
        assertEquals(listOf(48_000 to 2), backend.created)

        // Empty packet triggers PLC (null packet forwarded to backend).
        val plc = session.decodeToPcm16Bytes(ByteArray(0), 48_000, 2, decodeFec = true)
        assertNotNull(plc)
        assertEquals(960 * 2 * 2, plc!!.size)
        assertNull(backend.decodedPackets.last().first)
        assertTrue(backend.decodedPackets.last().second)

        session.close()
        session.close() // idempotent
        assertEquals(listOf(100L), backend.destroyed)
        assertNull(session.decodeToPcm16Bytes(byteArrayOf(0x01), 48_000, 2))
    }

    @Test
    fun reconfiguresAndDestroysPreviousHandleWhenFormatChanges() {
        val backend = FakeOpusDecoderBackend()
        OpusAudioDecoderSession(backend).use { session ->
            val stereo = session.decodeToPcm16Bytes(byteArrayOf(0x01), 48_000, 2)
            assertNotNull(stereo)
            assertEquals(3840, stereo!!.size)

            val mono = session.decodeToPcm16Bytes(byteArrayOf(0x02), 24_000, 1)
            assertNotNull(mono)
            assertEquals(480 * 2, mono!!.size)

            assertEquals(listOf(48_000 to 2, 24_000 to 1), backend.created)
            assertEquals(listOf(100L), backend.destroyed)
        }
        assertEquals(listOf(100L, 101L), backend.destroyed)
    }

    @Test
    fun failsClosedOnUnsatisfiedLinkErrorOrDecodeError() {
        val unavailable = FakeOpusDecoderBackend().apply { throwUnsatisfiedLink = true }
        OpusAudioDecoderSession(unavailable).use { session ->
            assertNull(session.decodeToPcm16Bytes(byteArrayOf(0x01), 48_000, 2))
            // Second call must short-circuit without retrying native init.
            assertNull(session.decodeToPcm16Bytes(byteArrayOf(0x01), 48_000, 2))
            assertTrue(unavailable.created.isEmpty())
        }

        val decodeError = FakeOpusDecoderBackend().apply { failDecode = true }
        OpusAudioDecoderSession(decodeError).use { session ->
            assertNull(session.decodeToPcm16Bytes(byteArrayOf(0x01), 48_000, 2))
        }
    }
}
