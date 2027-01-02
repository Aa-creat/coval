package dev.coval.core.media

import java.io.Closeable
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Injectable backend interface for native Opus decoding so JVM unit tests can exercise
 * reconfiguration, PLC, and lifecycle invariants without loading Android NDK libraries.
 */
interface OpusDecoderBackend {
    fun createDecoder(sampleRate: Int, channels: Int): Long
    fun decodePcm16(
        decoderHandle: Long,
        packet: ByteArray?,
        packetLen: Int,
        outPcm: ShortArray,
        maxFrameSamplesPerChannel: Int,
        decodeFec: Boolean
    ): Int
    fun destroyDecoder(decoderHandle: Long)
}

object NativeOpusDecoderBackend : OpusDecoderBackend {
    override fun createDecoder(sampleRate: Int, channels: Int): Long =
        CovalRtcNative.nativeOpusCreateDecoder(sampleRate, channels)

    override fun decodePcm16(
        decoderHandle: Long,
        packet: ByteArray?,
        packetLen: Int,
        outPcm: ShortArray,
        maxFrameSamplesPerChannel: Int,
        decodeFec: Boolean
    ): Int = CovalRtcNative.nativeOpusDecodePcm16(
        decoderHandle,
        packet,
        packetLen,
        outPcm,
        maxFrameSamplesPerChannel,
        decodeFec
    )

    override fun destroyDecoder(decoderHandle: Long) {
        CovalRtcNative.nativeOpusDestroyDecoder(decoderHandle)
    }
}

/**
 * Lazy, auto-reconfiguring Opus decoder that converts incoming 20ms CVMD Opus packets
 * (or empty packets via PLC) into 16-bit little-endian interleaved PCM bytes.
 */
class OpusAudioDecoderSession(
    private val backend: OpusDecoderBackend = NativeOpusDecoderBackend
) : Closeable {
    private val lock = Any()
    private var handle: Long = 0L
    private var configuredRate: Int = 0
    private var configuredChannels: Int = 0
    private var pcmScratch: ShortArray = ShortArray(0)
    private var nativeUnavailable: Boolean = false
    private var closed: Boolean = false

    fun decodeToPcm16Bytes(
        opusPacket: ByteArray?,
        sampleRate: Int,
        channels: Int,
        decodeFec: Boolean = false
    ): ByteArray? {
        val sr = if (sampleRate in VALID_SAMPLE_RATES) sampleRate else DEFAULT_SAMPLE_RATE
        val ch = if (channels in 1..2) channels else DEFAULT_CHANNELS
        val maxFrameSamplesPerChannel = sr / 50 // 20 ms

        synchronized(lock) {
            if (closed || nativeUnavailable) return null

            if (handle == 0L || configuredRate != sr || configuredChannels != ch) {
                destroyHandleLocked()
                val created = runCatching { backend.createDecoder(sr, ch) }
                    .onFailure {
                        if (it is UnsatisfiedLinkError) nativeUnavailable = true
                    }
                    .getOrDefault(0L)
                if (created == 0L) return null
                handle = created
                configuredRate = sr
                configuredChannels = ch
                val requiredShorts = maxFrameSamplesPerChannel * ch
                if (pcmScratch.size < requiredShorts) {
                    pcmScratch = ShortArray(requiredShorts)
                }
            }

            val pkt = opusPacket?.takeIf { it.isNotEmpty() }
            val decodedPerChannel = runCatching {
                backend.decodePcm16(
                    decoderHandle = handle,
                    packet = pkt,
                    packetLen = pkt?.size ?: 0,
                    outPcm = pcmScratch,
                    maxFrameSamplesPerChannel = maxFrameSamplesPerChannel,
                    decodeFec = decodeFec
                )
            }.getOrDefault(-1)

            if (decodedPerChannel <= 0) return null
            val totalSamples = decodedPerChannel * ch
            if (totalSamples > pcmScratch.size) return null

            val outBytes = ByteArray(totalSamples * 2)
            ByteBuffer.wrap(outBytes)
                .order(ByteOrder.LITTLE_ENDIAN)
                .asShortBuffer()
                .put(pcmScratch, 0, totalSamples)
            return outBytes
        }
    }

    override fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            destroyHandleLocked()
        }
    }

    private fun destroyHandleLocked() {
        val h = handle
        handle = 0L
        configuredRate = 0
        configuredChannels = 0
        if (h != 0L) {
            runCatching { backend.destroyDecoder(h) }
        }
    }

    companion object {
        const val DEFAULT_SAMPLE_RATE = 48_000
        const val DEFAULT_CHANNELS = 2
        private val VALID_SAMPLE_RATES = setOf(8_000, 12_000, 16_000, 24_000, 48_000)
    }
}
