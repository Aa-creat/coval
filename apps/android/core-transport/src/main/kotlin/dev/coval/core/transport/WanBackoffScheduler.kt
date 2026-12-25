package dev.coval.core.transport

import kotlin.math.min

/**
 * Schedules WAN SCTP bulk data chunks so background transfers yield to active media streams.
 * Normal mode: 256 KiB chunks. Media-active mode: <= 32 KiB chunks and pauses pumping when
 * bufferedAmount >= 32 KiB or SRTT > minRTT + 25 ms.
 */
class WanBackoffScheduler {
    companion object {
        const val NORMAL_CHUNK_BYTES = 256 * 1024
        const val MEDIA_ACTIVE_CHUNK_BYTES = 32 * 1024
        const val MEDIA_ACTIVE_LOW_WATERMARK_BYTES = 32L * 1024L
        const val SRTT_BACKOFF_DELTA_MS = 25.0
    }

    private val lock = Any()
    private var mediaActive: Boolean = false
    private var srttMs: Double = 0.0
    private var minRttMs: Double = 0.0

    val isMediaActive: Boolean
        get() = synchronized(lock) { mediaActive }

    val currentSrttMs: Double
        get() = synchronized(lock) { srttMs }

    val currentMinRttMs: Double
        get() = synchronized(lock) { minRttMs }

    fun setMediaActive(active: Boolean) {
        synchronized(lock) {
            mediaActive = active
        }
    }

    fun updateRtt(srtt: Double, minRtt: Double) {
        synchronized(lock) {
            srttMs = srtt.coerceAtLeast(0.0)
            if (minRtt > 0.0) {
                minRttMs = if (minRttMs <= 0.0) minRtt else min(minRttMs, minRtt)
            }
        }
    }

    fun resetRtt() {
        synchronized(lock) {
            srttMs = 0.0
            minRttMs = 0.0
        }
    }

    fun currentChunkLimitBytes(): Int = synchronized(lock) {
        if (mediaActive) MEDIA_ACTIVE_CHUNK_BYTES else NORMAL_CHUNK_BYTES
    }

    fun shouldPauseBulkData(dataChannelBufferedBytes: Long): Boolean = synchronized(lock) {
        if (!mediaActive) return false
        if (dataChannelBufferedBytes >= MEDIA_ACTIVE_LOW_WATERMARK_BYTES) return true
        if (minRttMs > 0.0 && srttMs > minRttMs + SRTT_BACKOFF_DELTA_MS) return true
        false
    }

    fun computeNextChunkSize(remainingBytes: Int, dataChannelBufferedBytes: Long): Int {
        if (remainingBytes <= 0) return 0
        if (shouldPauseBulkData(dataChannelBufferedBytes)) return 0
        return min(remainingBytes, currentChunkLimitBytes())
    }
}
