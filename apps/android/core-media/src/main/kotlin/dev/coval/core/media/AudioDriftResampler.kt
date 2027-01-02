package dev.coval.core.media

import kotlin.math.abs
import kotlin.math.ceil
import kotlin.math.floor
import kotlin.math.roundToInt

/**
 * Stereo/mono PCM16 micro-resampler strictly clamped to +/-0.3% (ratio 0.997 .. 1.003)
 * to absorb 20-100 ppm crystal oscillator drift against the local hardware audio clock.
 * Symmetric with Windows `AudioDriftResampler.cs` (#115 P1-9).
 */
class AudioDriftResampler(private val channels: Int = 2) {
    private val prevFrame: ShortArray
    private var hasPrev: Boolean = false
    private var phase: Double = 0.0

    init {
        require(channels in 1..2) { "channels must be 1 or 2, got $channels" }
        prevFrame = ShortArray(channels)
    }

    /**
     * Resamples interleaved PCM16 samples into [outputInterleaved]. Callers should size
     * [outputInterleaved] with [computeResampleBufferSamples] to avoid truncation; if a smaller
     * buffer is supplied, [phase] is clamped to at least `-1.0` so subsequent calls never index
     * out of bounds.
     */
    fun resample(
        inputInterleaved: ShortArray,
        inputLength: Int,
        ratio: Double,
        outputInterleaved: ShortArray,
    ): Int {
        val safeLen = inputLength.coerceIn(0, inputInterleaved.size)
        val clampedRatio = if (ratio.isFinite()) ratio.coerceIn(MIN_RATIO, MAX_RATIO) else 1.0
        val inFrames = safeLen / channels
        if (inFrames <= 0) return 0

        val maxOutFrames = outputInterleaved.size / channels
        var outFrames = 0

        while (outFrames < maxOutFrames) {
            val idx0 = floor(phase).toInt()
            if (idx0 >= inFrames - 1) break
            val frac = phase - idx0
            val outBase = outFrames * channels

            for (c in 0 until channels) {
                val s0 = if (idx0 < 0) {
                    if (hasPrev) prevFrame[c] else inputInterleaved[c]
                } else {
                    inputInterleaved[idx0 * channels + c]
                }
                val s1 = inputInterleaved[(idx0 + 1) * channels + c]
                val sample = s0 + (s1 - s0) * frac
                outputInterleaved[outBase + c] = sample.roundToInt()
                    .coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt())
                    .toShort()
            }

            outFrames++
            phase += clampedRatio
        }

        for (c in 0 until channels) {
            prevFrame[c] = inputInterleaved[(inFrames - 1) * channels + c]
        }
        hasPrev = true
        phase = (phase - inFrames).coerceAtLeast(-1.0)
        return outFrames * channels
    }

    fun reset() {
        hasPrev = false
        phase = 0.0
        prevFrame.fill(0)
    }

    companion object {
        const val MIN_RATIO = 0.997
        const val MAX_RATIO = 1.003

        fun computeResampleBufferSamples(inputSamples: Int, channels: Int, ratio: Double): Int {
            if (inputSamples <= 0 || channels !in 1..2) return 0
            val inputFrames = inputSamples / channels
            if (inputFrames <= 0) return 0
            val clampedRatio = if (ratio.isFinite()) ratio.coerceIn(MIN_RATIO, MAX_RATIO) else 1.0
            val maxFramesD = ceil(inputFrames / clampedRatio) + 8.0
            if (!maxFramesD.isFinite() || maxFramesD > (Int.MAX_VALUE / channels).toDouble()) return 0
            return maxFramesD.toInt() * channels
        }
    }
}

/**
 * Estimates incoming audio stream clock drift from sender monotonic capture timestamps and
 * playback queue depth, feeding [MinRttClockSync.computeAudioResampleRatio] for smooth
 * +/-0.3% micro-resampling. Symmetric with Windows `AudioClockDriftController.cs` (#115 P1-9).
 *
 * The embedded [minRttSync] instance ([recordRttSample], [estimatedClockOffsetUs], [minRttUs])
 * is a reserved integration hook for future transport-layer RTT ping/pong sampling; playback
 * currently drives [computeResampleRatio] from arrival-offset EWMA and queue-depth error.
 */
class AudioClockDriftController(rttWindowMs: Long = 15_000L) {
    private val lock = Any()
    private val minRttSync = MinRttClockSync(rttWindowMs)

    private var hasBaselineFlag = false
    private var baselineOffsetUs = 0L
    private var lastCaptureMonoUs = 0L
    private var smoothedDriftUsVal = 0.0
    private var lastResampleRatioVal = 1.0

    val hasBaseline: Boolean get() = synchronized(lock) { hasBaselineFlag }
    val smoothedDriftUs: Double get() = synchronized(lock) { smoothedDriftUsVal }
    val lastResampleRatio: Double get() = synchronized(lock) { lastResampleRatioVal }

    /** Reserved RTT-sync hook: estimated clock offset from [recordRttSample] feeds. */
    val estimatedClockOffsetUs: Double get() = synchronized(lock) { minRttSync.estimatedOffsetUs }

    /** Reserved RTT-sync hook: sliding-window minimum RTT from [recordRttSample] feeds. */
    val minRttUs: Double get() = synchronized(lock) { minRttSync.minRttUs }

    /** Reserved RTT-sync hook for transport-layer ping/pong clock offset sampling. */
    fun recordRttSample(nowMonoMs: Long, localSendUs: Long, remoteRecvUs: Long, localRecvUs: Long) {
        synchronized(lock) {
            minRttSync.recordSample(nowMonoMs, localSendUs, remoteRecvUs, localRecvUs)
        }
    }

    fun computeResampleRatio(
        captureMonoUs: Long,
        localRecvMonoUs: Long,
        queuedChunks: Int,
        targetQueuedChunks: Int = 3,
        chunkDurationUs: Double = DEFAULT_CHUNK_DURATION_US,
    ): Double {
        val safeChunkUs = if (chunkDurationUs.isFinite() && chunkDurationUs >= 1_000.0) {
            chunkDurationUs
        } else {
            DEFAULT_CHUNK_DURATION_US
        }
        val bufferErrorUs = (queuedChunks - targetQueuedChunks) * safeChunkUs

        return synchronized(lock) {
            val totalDriftUs = if (captureMonoUs > 0L && localRecvMonoUs > 0L) {
                val offsetUs = localRecvMonoUs - captureMonoUs
                if (!hasBaselineFlag || captureMonoUs < lastCaptureMonoUs) {
                    baselineOffsetUs = offsetUs
                    lastCaptureMonoUs = captureMonoUs
                    smoothedDriftUsVal = 0.0
                    hasBaselineFlag = true
                } else {
                    val rawDriftUs = (offsetUs - baselineOffsetUs).toDouble()
                    if (abs(rawDriftUs) > RESET_THRESHOLD_US) {
                        baselineOffsetUs = offsetUs
                        smoothedDriftUsVal = 0.0
                    } else {
                        smoothedDriftUsVal = smoothedDriftUsVal * (1.0 - DRIFT_EMA_ALPHA) + rawDriftUs * DRIFT_EMA_ALPHA
                    }
                    lastCaptureMonoUs = captureMonoUs
                }
                -smoothedDriftUsVal + bufferErrorUs * BUFFER_ERROR_WEIGHT
            } else {
                bufferErrorUs
            }

            val ratio = MinRttClockSync.computeAudioResampleRatio(totalDriftUs)
            lastResampleRatioVal = ratio
            ratio
        }
    }

    fun reset() {
        synchronized(lock) {
            hasBaselineFlag = false
            baselineOffsetUs = 0L
            lastCaptureMonoUs = 0L
            smoothedDriftUsVal = 0.0
            lastResampleRatioVal = 1.0
        }
    }

    companion object {
        const val DEFAULT_CHUNK_DURATION_US = 20_000.0
        const val RESET_THRESHOLD_US = 500_000.0
        private const val DRIFT_EMA_ALPHA = 0.10
        private const val BUFFER_ERROR_WEIGHT = 0.50
    }
}
