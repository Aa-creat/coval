package dev.coval.app.media

import android.annotation.SuppressLint
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioPlaybackCaptureConfiguration
import android.media.AudioRecord
import android.media.MediaRecorder
import android.media.projection.MediaProjection
import android.os.Build
import android.os.SystemClock
import dev.coval.core.media.CovalRtcNative
import dev.coval.core.media.MediaFragmentFlags
import dev.coval.core.media.MediaFragmenter
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Captures 48 kHz stereo 20 ms PCM16 audio (via AudioPlaybackCapture on Android 10+ when a
 * MediaProjection is provided, or microphone AudioSource otherwise), encodes with native libopus
 * In-band FEC, and optionally emits raw PCM16 chunks for same-port CVMD audio multiplexing.
 */
class AndroidAudioCaptureEngine(
    private val sampleRate: Int = 48_000,
    private val channels: Int = 2,
    private val bitrateBps: Int = 96_000,
    private val audioSource: Int = MediaRecorder.AudioSource.VOICE_COMMUNICATION,
    private val projection: MediaProjection? = null,
    private val onPacketReady: (ByteArray) -> Unit = {},
    private val onOpusFrame: ((sampleRate: Int, channels: Int, captureMonoUs: Long, opusBytes: ByteArray) -> Unit)? = null,
    private val onRawPcm16: ((sampleRate: Int, channels: Int, captureMonoUs: Long, pcmBytes: ByteArray) -> Unit)? = null
) {
    private val running = AtomicBoolean(false)
    private val frameSeq = AtomicLong(1)
    private var captureThread: Thread? = null

    @SuppressLint("MissingPermission")
    fun start(): Boolean {
        if (!running.compareAndSet(false, true)) return false
        val frameSamplesPerChannel = sampleRate / 50 // 20ms = 960 samples @ 48kHz
        val channelMask = if (channels == 1) AudioFormat.CHANNEL_IN_MONO else AudioFormat.CHANNEL_IN_STEREO
        val minBuf = AudioRecord.getMinBufferSize(sampleRate, channelMask, AudioFormat.ENCODING_PCM_16BIT)
        if (minBuf <= 0) {
            running.set(false)
            return false
        }
        val encHandle = runCatching { CovalRtcNative.nativeOpusCreateEncoder(sampleRate, channels, bitrateBps) }.getOrDefault(0L)
        if (encHandle == 0L && onRawPcm16 == null) {
            running.set(false)
            return false
        }

        val frameBytes = frameSamplesPerChannel * channels * 2
        val bufBytes = maxOf(minBuf, frameBytes * 4)
        val recorder = buildRecorder(channelMask, bufBytes)
        if (recorder == null || recorder.state != AudioRecord.STATE_INITIALIZED) {
            runCatching { recorder?.release() }
            if (encHandle != 0L) CovalRtcNative.nativeOpusDestroyEncoder(encHandle)
            running.set(false)
            return false
        }

        captureThread = Thread({
            val pcm = ShortArray(frameSamplesPerChannel * channels)
            val opusOut = ByteArray(1276)
            try {
                recorder.startRecording()
                while (running.get()) {
                    var filled = 0
                    while (filled < pcm.size && running.get()) {
                        val n = recorder.read(pcm, filled, pcm.size - filled)
                        if (n <= 0) break
                        filled += n
                    }
                    if (filled < pcm.size || !running.get()) continue
                    val captureUs = SystemClock.elapsedRealtimeNanos() / 1000L

                    var sentOpusOverCvmd = false
                    if (encHandle != 0L) {
                        val encodedLen = CovalRtcNative.nativeOpusEncodePcm16(encHandle, pcm, frameSamplesPerChannel, opusOut)
                        if (encodedLen > 0) {
                            val opusPacket = opusOut.copyOf(encodedLen)
                            if (onOpusFrame != null) {
                                onOpusFrame.invoke(sampleRate, channels, captureUs, opusPacket)
                                sentOpusOverCvmd = true
                            }
                            val fid = frameSeq.getAndIncrement()
                            val frags = MediaFragmenter.fragment(
                                streamEpoch = 1,
                                frameId = fid,
                                flags = MediaFragmentFlags.OPUS_FEC,
                                captureMonoUs = captureUs,
                                payload = opusPacket
                            )
                            frags.forEach(onPacketReady)
                        }
                    }

                    if (!sentOpusOverCvmd && onRawPcm16 != null) {
                        val raw = ByteArray(pcm.size * 2)
                        ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer().put(pcm)
                        onRawPcm16.invoke(sampleRate, channels, captureUs, raw)
                    }
                }
            } finally {
                runCatching { recorder.stop() }
                runCatching { recorder.release() }
                if (encHandle != 0L) CovalRtcNative.nativeOpusDestroyEncoder(encHandle)
            }
        }, "CovalAudioCap").apply { isDaemon = true; start() }
        return true
    }

    @SuppressLint("MissingPermission")
    private fun buildRecorder(channelMask: Int, bufBytes: Int): AudioRecord? {
        val proj = projection
        if (proj != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val playbackRec = runCatching {
                val cfg = AudioPlaybackCaptureConfiguration.Builder(proj)
                    .addMatchingUsage(AudioAttributes.USAGE_MEDIA)
                    .addMatchingUsage(AudioAttributes.USAGE_GAME)
                    .addMatchingUsage(AudioAttributes.USAGE_UNKNOWN)
                    .build()
                val fmt = AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(sampleRate)
                    .setChannelMask(channelMask)
                    .build()
                AudioRecord.Builder()
                    .setAudioFormat(fmt)
                    .setBufferSizeInBytes(bufBytes)
                    .setAudioPlaybackCaptureConfig(cfg)
                    .build()
            }.getOrNull()
            if (playbackRec != null && playbackRec.state == AudioRecord.STATE_INITIALIZED) {
                return playbackRec
            }
            runCatching { playbackRec?.release() }
        }
        return runCatching {
            AudioRecord(audioSource, sampleRate, channelMask, AudioFormat.ENCODING_PCM_16BIT, bufBytes)
        }.getOrNull()
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        captureThread?.interrupt()
        captureThread = null
    }
}
