package dev.coval.core.media

import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.max
import kotlin.math.min

object MediaFragmentFlags {
    const val NONE: Int = 0x00
    const val KEYFRAME_IDR: Int = 0x01
    const val CODEC_CSD: Int = 0x02
    const val OPUS_FEC: Int = 0x04
    const val EOS: Int = 0x08
}

data class MediaFragmentHeader(
    val streamEpoch: Int,
    val frameId: Long,
    val fragIdx: Int,
    val fragTotal: Int,
    val flags: Int,
    val captureMonoUs: Long
) {
    fun toBytes(): ByteArray {
        require(fragTotal in 1..65535 && fragIdx in 0 until fragTotal) { "Invalid fragment bounds" }
        val buf = ByteBuffer.allocate(SIZE_BYTES).order(ByteOrder.BIG_ENDIAN)
        buf.put((streamEpoch and 0xFF).toByte())
        buf.putInt((frameId and 0xFFFFFFFFL).toInt())
        buf.putShort((fragIdx and 0xFFFF).toShort())
        buf.putShort((fragTotal and 0xFFFF).toShort())
        buf.put((flags and 0xFF).toByte())
        buf.putLong(captureMonoUs)
        return buf.array()
    }

    companion object {
        const val SIZE_BYTES = 18
        const val MAX_FRAGMENT_PAYLOAD_BYTES = 16_384

        fun parse(bytes: ByteArray, offset: Int = 0): MediaFragmentHeader {
            require(bytes.size - offset >= SIZE_BYTES) { "Packet smaller than 18-byte MediaFragmentHeader" }
            val buf = ByteBuffer.wrap(bytes, offset, SIZE_BYTES).order(ByteOrder.BIG_ENDIAN)
            val epoch = buf.get().toInt() and 0xFF
            val frameId = buf.int.toLong() and 0xFFFFFFFFL
            val fragIdx = buf.short.toInt() and 0xFFFF
            val fragTotal = buf.short.toInt() and 0xFFFF
            val flags = buf.get().toInt() and 0xFF
            val captureMonoUs = buf.long
            require(fragTotal > 0 && fragIdx < fragTotal) { "Corrupt MediaFragmentHeader bounds" }
            return MediaFragmentHeader(epoch, frameId, fragIdx, fragTotal, flags, captureMonoUs)
        }
    }
}

object MediaFragmenter {
    fun fragment(
        streamEpoch: Int,
        frameId: Long,
        flags: Int,
        captureMonoUs: Long,
        payload: ByteArray,
        maxPayloadBytes: Int = MediaFragmentHeader.MAX_FRAGMENT_PAYLOAD_BYTES
    ): List<ByteArray> {
        require(maxPayloadBytes in 1..MediaFragmentHeader.MAX_FRAGMENT_PAYLOAD_BYTES)
        val total = if (payload.isEmpty()) 1 else (payload.size + maxPayloadBytes - 1) / maxPayloadBytes
        require(total <= 65535) { "Frame exceeds max fragment count" }
        val result = ArrayList<ByteArray>(total)
        for (i in 0 until total) {
            val offset = i * maxPayloadBytes
            val len = min(maxPayloadBytes, payload.size - offset)
            val out = ByteArray(MediaFragmentHeader.SIZE_BYTES + len)
            val hdr = MediaFragmentHeader(streamEpoch, frameId, i, total, flags, captureMonoUs).toBytes()
            System.arraycopy(hdr, 0, out, 0, MediaFragmentHeader.SIZE_BYTES)
            if (len > 0) System.arraycopy(payload, offset, out, MediaFragmentHeader.SIZE_BYTES, len)
            result.add(out)
        }
        return result
    }
}

data class AssembledMediaFrame(
    val streamEpoch: Int,
    val frameId: Long,
    val flags: Int,
    val captureMonoUs: Long,
    val payload: ByteArray
)

data class ReassembleResult(
    val completedFrame: AssembledMediaFrame?,
    val requestPli: Boolean
)

class MediaFrameReassembler {
    private class FrameBucket(
        val streamEpoch: Int,
        val frameId: Long,
        val flags: Int,
        val captureMonoUs: Long,
        val firstArrivalMonoMs: Long,
        val fragments: Array<ByteArray?>,
        var receivedCount: Int = 0,
        var totalBytes: Int = 0
    )

    private val lock = Any()
    private val pending = LinkedHashMap<Long, FrameBucket>()
    private var pendingTotalBytes = 0L
    private var hasEpoch = false
    @Volatile var activeEpoch: Int = 0
        private set

    fun ingest(packet: ByteArray, nowMonoMs: Long, srttMs: Double): ReassembleResult {
        if (packet.size < MediaFragmentHeader.SIZE_BYTES) return ReassembleResult(null, false)
        val hdr = runCatching { MediaFragmentHeader.parse(packet) }.getOrNull() ?: return ReassembleResult(null, false)
        if (hdr.fragTotal <= 0 || hdr.fragTotal > 512 || hdr.fragIdx < 0 || hdr.fragIdx >= hdr.fragTotal) {
            return ReassembleResult(null, false)
        }
        val payload = packet.copyOfRange(MediaFragmentHeader.SIZE_BYTES, packet.size)

        synchronized(lock) {
            if (!hasEpoch) {
                activeEpoch = hdr.streamEpoch
                hasEpoch = true
            } else if (hdr.streamEpoch != activeEpoch) {
                val delta = (hdr.streamEpoch - activeEpoch) and 0xFF
                if (delta < 128) {
                    activeEpoch = hdr.streamEpoch
                    pending.clear()
                    pendingTotalBytes = 0L
                } else {
                    return ReassembleResult(null, false)
                }
            }

            val bucket = pending[hdr.frameId] ?: run {
                if (pending.size >= 32 || pendingTotalBytes + payload.size > 8L * 1024 * 1024) {
                    return ReassembleResult(null, pruneExpiredLocked(nowMonoMs, srttMs))
                }
                FrameBucket(
                    streamEpoch = hdr.streamEpoch,
                    frameId = hdr.frameId,
                    flags = hdr.flags,
                    captureMonoUs = hdr.captureMonoUs,
                    firstArrivalMonoMs = nowMonoMs,
                    fragments = arrayOfNulls(hdr.fragTotal)
                ).also { pending[hdr.frameId] = it }
            }

            if (hdr.fragIdx < bucket.fragments.size && bucket.fragments[hdr.fragIdx] == null) {
                bucket.fragments[hdr.fragIdx] = payload
                bucket.receivedCount++
                bucket.totalBytes += payload.size
                pendingTotalBytes += payload.size
            }

            var completed: AssembledMediaFrame? = null
            if (bucket.receivedCount == bucket.fragments.size) {
                val assembled = ByteArray(bucket.totalBytes)
                var cursor = 0
                for (frag in bucket.fragments) {
                    if (frag != null) {
                        System.arraycopy(frag, 0, assembled, cursor, frag.size)
                        cursor += frag.size
                    }
                }
                pending.remove(hdr.frameId)
                pendingTotalBytes = max(0L, pendingTotalBytes - bucket.totalBytes)
                completed = AssembledMediaFrame(
                    bucket.streamEpoch,
                    bucket.frameId,
                    bucket.flags,
                    bucket.captureMonoUs,
                    assembled
                )
            }
            val needPli = pruneExpiredLocked(nowMonoMs, srttMs)
            return ReassembleResult(completed, needPli)
        }
    }

    fun pruneExpiredAndDetectGap(nowMonoMs: Long, srttMs: Double): Boolean = synchronized(lock) { pruneExpiredLocked(nowMonoMs, srttMs) }

    private fun pruneExpiredLocked(nowMonoMs: Long, srttMs: Double): Boolean {
        val deadlineMs = max(80.0, 2.5 * max(0.0, srttMs))
        val expired = pending.entries
            .filter { nowMonoMs - it.value.firstArrivalMonoMs >= deadlineMs }
            .map { it.key }
        if (expired.isEmpty()) return false
        expired.forEach { k -> pending.remove(k)?.let { b -> pendingTotalBytes = max(0L, pendingTotalBytes - b.totalBytes) } }
        return true
    }
}

class MediaAbrController(initialBitrateBps: Int = 8_000_000) {
    var currentBitrateBps: Int = initialBitrateBps.coerceIn(MIN_BITRATE_BPS, MAX_BITRATE_BPS)
        private set

    fun computeHighWatermarkBytes(): Long =
        max(MIN_QUEUE_FLOOR_BYTES, (currentBitrateBps * 0.06 / 8.0).toLong())

    fun shouldDropPFrame(bufferedAmountBytes: Long): Boolean =
        bufferedAmountBytes > computeHighWatermarkBytes()

    fun updateBitrate(
        bufferedAmountBytes: Long,
        srttMs: Double,
        minRttMs: Double,
        pliTriggered: Boolean
    ): Int {
        val highWatermark = computeHighWatermarkBytes()
        val congested = pliTriggered ||
            bufferedAmountBytes > highWatermark ||
            (minRttMs > 0.0 && srttMs > minRttMs + 25.0)
        currentBitrateBps = when {
            congested -> (currentBitrateBps * if (pliTriggered) 0.72 else 0.85).toInt()
                .coerceIn(MIN_BITRATE_BPS, MAX_BITRATE_BPS)
            bufferedAmountBytes < highWatermark / 3 -> (currentBitrateBps * 1.08).toInt()
                .coerceIn(MIN_BITRATE_BPS, MAX_BITRATE_BPS)
            else -> currentBitrateBps
        }
        return currentBitrateBps
    }

    companion object {
        const val MIN_BITRATE_BPS = 1_500_000
        const val MAX_BITRATE_BPS = 16_000_000
        private const val MIN_QUEUE_FLOOR_BYTES = 131_072L
    }
}

class MinRttClockSync(private val windowMs: Long = 15_000L) {
    private data class Sample(val sampleMonoMs: Long, val rttUs: Double, val offsetUs: Double)
    private val window = ArrayDeque<Sample>()
    var estimatedOffsetUs: Double = 0.0
        private set
    var minRttUs: Double = Double.POSITIVE_INFINITY
        private set

    fun recordSample(nowMonoMs: Long, localSendUs: Long, remoteRecvUs: Long, localRecvUs: Long) {
        val rttUs = max(0.0, (localRecvUs - localSendUs).toDouble())
        val offsetUs = remoteRecvUs - (localSendUs + rttUs * 0.5)
        window.addLast(Sample(nowMonoMs, rttUs, offsetUs))
        while (window.isNotEmpty() && nowMonoMs - window.first().sampleMonoMs > windowMs) {
            window.removeFirst()
        }
        var bestRtt = Double.POSITIVE_INFINITY
        var bestOffset = offsetUs
        for (item in window) {
            if (item.rttUs < bestRtt) {
                bestRtt = item.rttUs
                bestOffset = item.offsetUs
            }
        }
        minRttUs = bestRtt
        estimatedOffsetUs = if (window.size == 1) bestOffset else estimatedOffsetUs * 0.85 + bestOffset * 0.15
    }

    companion object {
        fun computeAudioResampleRatio(driftUs: Double): Double =
            1.0 + (driftUs / 1_000_000.0 * 0.1).coerceIn(-0.003, 0.003)
    }
}

class InputDeadmanGuard {
    private val lock = Any()
    private val pressedKeys = LinkedHashSet<Int>()
    private val pressedButtons = LinkedHashSet<Int>()
    private var lastHeartbeatMonoMs = 0L
    @Volatile var isActive: Boolean = false
        private set

    val activeKeys: Set<Int> get() = synchronized(lock) { pressedKeys.toSet() }
    val activeButtons: Set<Int> get() = synchronized(lock) { pressedButtons.toSet() }

    fun onHeartbeat(nowMonoMs: Long) = synchronized(lock) {
        lastHeartbeatMonoMs = nowMonoMs
        isActive = true
    }

    fun onKeyState(virtualKey: Int, down: Boolean, nowMonoMs: Long): Boolean = synchronized(lock) {
        lastHeartbeatMonoMs = nowMonoMs
        isActive = true
        if (down) pressedKeys.add(virtualKey) else pressedKeys.remove(virtualKey)
        if (0x11 in pressedKeys && 0x12 in pressedKeys && 0x1B in pressedKeys) {
            pressedKeys.clear()
            pressedButtons.clear()
            isActive = false
            return true
        }
        false
    }

    fun onMouseButton(button: Int, down: Boolean, nowMonoMs: Long) = synchronized(lock) {
        lastHeartbeatMonoMs = nowMonoMs
        isActive = true
        if (down) pressedButtons.add(button) else pressedButtons.remove(button)
    }

    fun checkTimeoutAndRelease(nowMonoMs: Long): Boolean = synchronized(lock) {
        if (!isActive) return false
        if (nowMonoMs - lastHeartbeatMonoMs >= HEARTBEAT_TIMEOUT_MS) {
            pressedKeys.clear()
            pressedButtons.clear()
            isActive = false
            return true
        }
        false
    }

    fun releaseAll(): Pair<IntArray, IntArray> = synchronized(lock) {
        val keys = pressedKeys.toIntArray()
        val buttons = pressedButtons.toIntArray()
        pressedKeys.clear()
        pressedButtons.clear()
        isActive = false
        keys to buttons
    }

    companion object {
        const val HEARTBEAT_TIMEOUT_MS = 800L
    }
}
