package dev.coval.app.media

import dev.coval.core.transport.CvmdWireCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

class CvmdAudioOpusRoutingTest {

    @Test
    fun audioOpusAndPcmFlagsAreIsolatedAndWireCompatible() {
        val opusFlags = CvmdMediaTransport.FLAG_AUDIO_OPUS
        val pcmFlags = CvmdMediaTransport.FLAG_AUDIO_PCM

        assertEquals(0x08, opusFlags)
        assertEquals(0x80, pcmFlags)

        assertTrue(CvmdMediaTransport.isAudioFrame(opusFlags))
        assertTrue(CvmdMediaTransport.isAudioOpusFrame(opusFlags))
        assertFalse(CvmdMediaTransport.isAudioPcmFrame(opusFlags))
        assertFalse(CvmdMediaTransport.isVirtualCamOrMic(opusFlags))

        assertTrue(CvmdMediaTransport.isAudioFrame(pcmFlags))
        assertTrue(CvmdMediaTransport.isAudioPcmFrame(pcmFlags))
        assertFalse(CvmdMediaTransport.isAudioOpusFrame(pcmFlags))

        // Video keyframe (HEVC + IDR = 0x11) must not be classified as audio.
        assertFalse(CvmdMediaTransport.isAudioFrame(0x11))

        val payload = byteArrayOf(0xFC.toByte(), 0x11, 0x22, 0x33)
        val baos = ByteArrayOutputStream()
        CvmdWireCodec.writeFrame(DataOutputStream(baos), opusFlags, 48_000, 2, 987_654L, payload)

        val decoded = CvmdWireCodec.readFrame(DataInputStream(ByteArrayInputStream(baos.toByteArray())))
        assertNotNull(decoded)
        assertEquals(opusFlags, decoded!!.flags)
        assertEquals(48_000, decoded.width)
        assertEquals(2, decoded.height)
        assertEquals(987_654L, decoded.captureMonoUs)
        assertArrayEquals(payload, decoded.payload)
    }
}
