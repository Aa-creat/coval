package dev.coval.app.media

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.os.Build

/**
 * Low-latency PCM16 AudioTrack player for incoming CVMD screencast audio frames.
 */
class AndroidAudioPlayer(private val peerId: String) {
    private val lock = Any()
    private var track: AudioTrack? = null
    private var configuredRate = 0
    private var configuredChannels = 0
    @Volatile var muted: Boolean = false
    @Volatile private var released: Boolean = false

    private val listener: (CvmdVideoFrame) -> Unit = { frame ->
        if (!released && !muted && frame.peerId == peerId && frame.payload.isNotEmpty()) {
            playPcm16(frame.payload, frame.width, frame.height)
        }
    }

    fun start() {
        CvmdMediaTransport.addAudioListener(listener)
    }

    private fun playPcm16(pcmBytes: ByteArray, sampleRate: Int, channels: Int) {
        synchronized(lock) {
            if (released || muted) return
            val sr = (if (sampleRate > 0) sampleRate else 48_000).coerceIn(8_000, 96_000)
            val ch = (if (channels in 1..2) channels else 2)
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
                    .setBufferSizeInBytes(maxOf(minBuf, pcmBytes.size * 3))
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
                configuredRate = sr
                configuredChannels = ch
            }
            val active = track ?: return
            runCatching {
                active.write(pcmBytes, 0, pcmBytes.size, AudioTrack.WRITE_NON_BLOCKING)
            }
        }
    }

    fun release() {
        if (released) return
        released = true
        CvmdMediaTransport.removeAudioListener(listener)
        synchronized(lock) { releaseTrackLocked() }
    }

    private fun releaseTrackLocked() {
        runCatching { track?.pause() }
        runCatching { track?.flush() }
        runCatching { track?.stop() }
        runCatching { track?.release() }
        track = null
        configuredRate = 0
        configuredChannels = 0
    }
}
