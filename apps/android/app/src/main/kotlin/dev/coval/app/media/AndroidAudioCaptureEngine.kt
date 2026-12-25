package dev.coval.app.media

import android.annotation.SuppressLint
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import android.os.SystemClock
import dev.coval.core.media.CovalRtcNative
import dev.coval.core.media.MediaFragmentFlags
import dev.coval.core.media.MediaFragmenter
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Captures 48 kHz stereo 20 ms PCM16 audio, encodes with native libopus In-band FEC,
 * and emits 18-byte MediaFragmentHeader packets for the unordered audio-main PR-SCTP channel.
 */
class AndroidAudioCaptureEngine(
    private val sampleRate: Int = 48_000,
    private val channels: Int = 2,
    private val bitrateBps: Int = 96_000,
    private val audioSource: Int = MediaRecorder.AudioSource.VOICE_COMMUNICATION,
    private val onPacketReady: (ByteArray) -> Unit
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
        val encHandle = CovalRtcNative.nativeOpusCreateEncoder(sampleRate, channels, bitrateBps)
        if (encHandle == 0L) {
            running.set(false)
            return false
        }

        val frameBytes = frameSamplesPerChannel * channels * 2
        val recorder = runCatching {
            AudioRecord(audioSource, sampleRate, channelMask, AudioFormat.ENCODING_PCM_16BIT, maxOf(minBuf, frameBytes * 4))
        }.getOrNull()
        if (recorder == null || recorder.state != AudioRecord.STATE_INITIALIZED) {
            runCatching { recorder?.release() }
            CovalRtcNative.nativeOpusDestroyEncoder(encHandle)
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
                    val encodedLen = CovalRtcNative.nativeOpusEncodePcm16(encHandle, pcm, frameSamplesPerChannel, opusOut)
                    if (encodedLen > 0) {
                        val captureUs = SystemClock.elapsedRealtimeNanos() / 1000L
                        val fid = frameSeq.getAndIncrement()
                        val frags = MediaFragmenter.fragment(
                            streamEpoch = 1,
                            frameId = fid,
                            flags = MediaFragmentFlags.OPUS_FEC,
                            captureMonoUs = captureUs,
                            payload = opusOut.copyOf(encodedLen)
                        )
                        frags.forEach(onPacketReady)
                    }
                }
            } finally {
                runCatching { recorder.stop() }
                runCatching { recorder.release() }
                CovalRtcNative.nativeOpusDestroyEncoder(encHandle)
            }
        }, "CovalAudioCap").apply { isDaemon = true; start() }
        return true
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        captureThread?.interrupt()
        captureThread = null
    }
}
