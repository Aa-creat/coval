package dev.coval.app.media

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.os.Build
import android.os.SystemClock
import dev.coval.core.media.AudioClockDriftController
import dev.coval.core.media.AudioDriftResampler
import dev.coval.core.media.OpusAudioDecoderSession
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Low-latency PCM16 AudioTrack player for incoming CVMD screencast audio frames with
 * MinRttClockSync-driven +/-0.3% AudioDriftResampler clock-drift compensation (#115 P1-9).
 */
class AndroidAudioPlayer(private val peerId: String) {
    private val lock = Any()
    private val clockDrift = AudioClockDriftController()
    private val opusDecoder = OpusAudioDecoderSession()
    private var track: AudioTrack? = null
    private var resampler: AudioDriftResampler? = null
    private var configuredRate = 0
    private var configuredChannels = 0
    private var writtenFrames = 0L
    private var lastRawHeadFrames = 0L
    private var unwrappedHeadFrames = 0L
    private var inScratch = ShortArray(0)
    private var outScratch = ShortArray(0)
    private var outByteScratch = ByteArray(0)

    @Volatile var muted: Boolean = false
    @Volatile private var released: Boolean = false

    val lastResampleRatio: Double get() = clockDrift.lastResampleRatio

    private val listener: (CvmdVideoFrame) -> Unit = { frame ->
        if (!released && !muted && frame.peerId == peerId && frame.payload.isNotEmpty()) {
            val pcm = if (CvmdMediaTransport.isAudioOpusFrame(frame.flags)) {
                opusDecoder.decodeToPcm16Bytes(frame.payload, frame.width, frame.height)
            } else {
                frame.payload
            }
            if (pcm != null && pcm.isNotEmpty()) {
                playPcm16(pcm, frame.width, frame.height, frame.captureMonoUs)
            }
        }
    }

    fun start() {
        CvmdMediaTransport.addAudioListener(listener)
    }

    private fun playPcm16(pcmBytes: ByteArray, sampleRate: Int, channels: Int, captureMonoUs: Long = 0L) {
        synchronized(lock) {
            if (released || muted) return
            val sr = (if (sampleRate > 0) sampleRate else 48_000).coerceIn(8_000, 96_000)
            val ch = if (channels in 1..2) channels else 2
            val frameBytes = ch * 2
            val alignedBytes = (pcmBytes.size / frameBytes) * frameBytes
            if (alignedBytes < frameBytes) return

            if (track == null || configuredRate != sr || configuredChannels != ch) {
                releaseTrackLocked()
                val channelMask = if (ch == 1) AudioFormat.CHANNEL_OUT_MONO else AudioFormat.CHANNEL_OUT_STEREO
                val minBuf = AudioTrack.getMinBufferSize(sr, channelMask, AudioFormat.ENCODING_PCM_16BIT)
                if (minBuf <= 0) return
                val attrs = AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(AudioAttributes.CONTENT_TYPE_MOVIE)
                    .build()
                val fmt = AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(sr)
                    .setChannelMask(channelMask)
                    .build()
                val builder = AudioTrack.Builder()
                    .setAudioAttributes(attrs)
                    .setAudioFormat(fmt)
                    .setBufferSizeInBytes(maxOf(minBuf, alignedBytes * 4))
                    .setTransferMode(AudioTrack.MODE_STREAM)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    builder.setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
                }
                val created = runCatching { builder.build() }.getOrNull() ?: return
                if (created.state != AudioTrack.STATE_INITIALIZED) {
                    runCatching { created.release() }
                    return
                }
                runCatching { created.play() }
                track = created
                resampler = AudioDriftResampler(ch)
                clockDrift.reset()
                writtenFrames = 0L
                lastRawHeadFrames = 0L
                unwrappedHeadFrames = 0L
                configuredRate = sr
                configuredChannels = ch
            }

            val active = track ?: return
            val activeResampler = resampler ?: return

            val inSamples = alignedBytes / 2
            val inFrames = inSamples / ch
            val chunkDurationUs = inFrames.toDouble() * 1_000_000.0 / sr.toDouble()
            val rawHead = runCatching { active.playbackHeadPosition.toLong() and UNSIGNED_32_MASK }.getOrNull()
            val queuedFrames = if (rawHead != null) {
                unwrappedHeadFrames = unwrapPlaybackHeadFrames(lastRawHeadFrames, rawHead, unwrappedHeadFrames)
                lastRawHeadFrames = rawHead
                (writtenFrames - unwrappedHeadFrames).coerceAtLeast(0L)
            } else {
                0L
            }
            val queuedChunks = (queuedFrames / inFrames.coerceAtLeast(1)).toInt().coerceIn(0, 16)
            val localRecvMonoUs = SystemClock.elapsedRealtimeNanos() / 1_000L

            val ratio = clockDrift.computeResampleRatio(
                captureMonoUs = captureMonoUs,
                localRecvMonoUs = localRecvMonoUs,
                queuedChunks = queuedChunks,
                targetQueuedChunks = TARGET_QUEUED_CHUNKS,
                chunkDurationUs = chunkDurationUs,
            )

            val maxOutSamples = AudioDriftResampler.computeResampleBufferSamples(inSamples, ch, ratio)
            if (maxOutSamples <= 0) return
            if (inScratch.size < inSamples) inScratch = ShortArray(inSamples)
            if (outScratch.size < maxOutSamples) outScratch = ShortArray(maxOutSamples)

            ByteBuffer.wrap(pcmBytes, 0, alignedBytes)
                .order(ByteOrder.LITTLE_ENDIAN)
                .asShortBuffer()
                .get(inScratch, 0, inSamples)

            val outSamples = activeResampler.resample(inScratch, inSamples, ratio, outScratch)
            if (outSamples <= 0) return

            val outBytes = outSamples * 2
            if (outByteScratch.size < outBytes) outByteScratch = ByteArray(outBytes)
            ByteBuffer.wrap(outByteScratch, 0, outBytes)
                .order(ByteOrder.LITTLE_ENDIAN)
                .asShortBuffer()
                .put(outScratch, 0, outSamples)

            val written = runCatching {
                active.write(outByteScratch, 0, outBytes, AudioTrack.WRITE_NON_BLOCKING)
            }.getOrDefault(0)
            if (written > 0) {
                writtenFrames += (written / frameBytes)
            }
        }
    }

    fun release() {
        if (released) return
        released = true
        CvmdMediaTransport.removeAudioListener(listener)
        opusDecoder.close()
        synchronized(lock) { releaseTrackLocked() }
    }

    private fun releaseTrackLocked() {
        runCatching { track?.pause() }
        runCatching { track?.flush() }
        runCatching { track?.stop() }
        runCatching { track?.release() }
        track = null
        resampler = null
        clockDrift.reset()
        writtenFrames = 0L
        lastRawHeadFrames = 0L
        unwrappedHeadFrames = 0L
        configuredRate = 0
        configuredChannels = 0
    }

    companion object {
        private const val TARGET_QUEUED_CHUNKS = 3
        private const val UNSIGNED_32_MASK = 0xFFFF_FFFFL

        /**
         * Expands AudioTrack's 32-bit unsigned playbackHeadPosition into a monotonic 64-bit frame
         * count so sessions running beyond ~24.85 hours at 48 kHz (2^32 frames) do not wrap.
         */
        internal fun unwrapPlaybackHeadFrames(
            previousRawUnsigned32: Long,
            currentRawUnsigned32: Long,
            previousUnwrapped: Long,
        ): Long {
            val delta = (currentRawUnsigned32 - previousRawUnsigned32) and UNSIGNED_32_MASK
            return previousUnwrapped + delta
        }
    }
}
