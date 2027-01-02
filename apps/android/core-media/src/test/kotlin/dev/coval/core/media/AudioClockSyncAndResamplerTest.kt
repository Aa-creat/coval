package dev.coval.core.media

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.sin

class AudioClockSyncAndResamplerTest {
    @Test
    fun audioClockDriftController_tracksSenderDriftAndClampsWithinPointThreePercent() {
        val ctrl = AudioClockDriftController()

        val r0 = ctrl.computeResampleRatio(1_000_000L, 1_050_000L, queuedChunks = 3)
        assertTrue(ctrl.hasBaseline)
        assertEquals(1.0, r0, 1e-6)

        var ratioFast = 1.0
        for (i in 1..20) {
            val captureUs = 1_000_000L + i * 20_000L
            val recvUs = 1_050_000L + i * 19_000L
            ratioFast = ctrl.computeResampleRatio(captureUs, recvUs, queuedChunks = 4)
        }
        assertTrue("Expected speed-up ratio > 1.0, got $ratioFast", ratioFast > 1.0)
        assertTrue(ratioFast in AudioDriftResampler.MIN_RATIO..AudioDriftResampler.MAX_RATIO)

        ctrl.reset()
        ctrl.computeResampleRatio(2_000_000L, 2_050_000L, queuedChunks = 3)
        var ratioSlow = 1.0
        for (i in 1..20) {
            val captureUs = 2_000_000L + i * 20_000L
            val recvUs = 2_050_000L + i * 21_500L
            ratioSlow = ctrl.computeResampleRatio(captureUs, recvUs, queuedChunks = 1)
        }
        assertTrue("Expected slow-down ratio < 1.0, got $ratioSlow", ratioSlow < 1.0)
        assertTrue(ratioSlow in AudioDriftResampler.MIN_RATIO..AudioDriftResampler.MAX_RATIO)
    }

    @Test
    fun audioClockDriftController_reanchorsAfterStallOrRestart() {
        val ctrl = AudioClockDriftController()
        ctrl.computeResampleRatio(1_000_000L, 1_020_000L, queuedChunks = 3)

        val afterStall = ctrl.computeResampleRatio(1_020_000L, 1_900_000L, queuedChunks = 3)
        assertEquals(0.0, ctrl.smoothedDriftUs, 1e-6)
        assertEquals(1.0, afterStall, 1e-6)

        val afterRestart = ctrl.computeResampleRatio(500_000L, 1_920_000L, queuedChunks = 3)
        assertEquals(0.0, ctrl.smoothedDriftUs, 1e-6)
        assertEquals(1.0, afterRestart, 1e-6)
    }

    @Test
    fun audioClockDriftController_zeroTimestampFallsBackToQueueDepth() {
        val ctrl = AudioClockDriftController()
        val high = ctrl.computeResampleRatio(0L, 1_000_000L, queuedChunks = 6, targetQueuedChunks = 3)
        val low = ctrl.computeResampleRatio(0L, 1_020_000L, queuedChunks = 0, targetQueuedChunks = 3)
        val nominal = ctrl.computeResampleRatio(0L, 1_040_000L, queuedChunks = 3, targetQueuedChunks = 3)

        assertFalse(ctrl.hasBaseline)
        assertTrue(high > 1.0)
        assertTrue(low < 1.0)
        assertEquals(1.0, nominal, 1e-6)
    }

    @Test
    fun audioDriftResampler_handlesSingleFrameAndStandardChunksContinuously() {
        val resampler = AudioDriftResampler(channels = 2)
        val outBuf = ShortArray(64)
        var totalOutFrames = 0

        for (i in 0 until 100) {
            val v = (i * 100).toShort()
            val single = shortArrayOf(v, (-v).toShort())
            val samples = resampler.resample(single, single.size, 1.0, outBuf)
            assertEquals(0, samples % 2)
            totalOutFrames += samples / 2
        }
        assertEquals(99, totalOutFrames)

        resampler.reset()
        val chunk = ShortArray(960 * 2)
        for (i in 0 until 960) {
            val s = (sin(i * 0.05) * 10_000.0).toInt().toShort()
            chunk[i * 2] = s
            chunk[i * 2 + 1] = s
        }
        val maxOut = AudioDriftResampler.computeResampleBufferSamples(chunk.size, 2, AudioDriftResampler.MIN_RATIO)
        val largeOut = ShortArray(maxOut)
        val slowSamples = resampler.resample(chunk, chunk.size, AudioDriftResampler.MIN_RATIO, largeOut)
        val fastSamples = resampler.resample(chunk, chunk.size, AudioDriftResampler.MAX_RATIO, largeOut)
        assertTrue(slowSamples > fastSamples)
        assertTrue(slowSamples <= maxOut)
    }

    @Test
    fun audioDriftResampler_undersizedOutputBufferClampsPhaseSafely() {
        val resampler = AudioDriftResampler(channels = 2)
        val chunk = ShortArray(64 * 2) { i -> (i * 10).toShort() }
        val tinyOut = ShortArray(4 * 2)

        val firstOut = resampler.resample(chunk, chunk.size, 1.0, tinyOut)
        assertEquals(tinyOut.size, firstOut)

        // Subsequent call must not throw ArrayIndexOutOfBoundsException due to phase < -1.0.
        val normalOut = ShortArray(AudioDriftResampler.computeResampleBufferSamples(chunk.size, 2, 1.0))
        val secondOut = resampler.resample(chunk, chunk.size, 1.0, normalOut)
        assertTrue(secondOut > 0)
    }
}
