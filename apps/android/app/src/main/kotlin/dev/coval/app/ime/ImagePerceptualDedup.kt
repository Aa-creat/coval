package dev.coval.app.ime

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.SystemClock

/**
 * 4-second monotonic window perceptual deduplicator (dimensions + 64-bit dHash).
 * Prevents duplicate cross-device image pushes when both AndroidScreenshotObserver (MediaStore)
 * and Gboard clipboard hook observe the same screenshot with slightly different re-encoding.
 */
class ImagePerceptualDedup(
    private val windowMs: Long = DEFAULT_WINDOW_MS,
    private val maxHammingDistance: Int = DEFAULT_MAX_HAMMING
) {
    data class Entry(
        val width: Int,
        val height: Int,
        val dHash: Long,
        val monoMs: Long
    )

    private val recent = ArrayDeque<Entry>()

    @Synchronized
    fun isDuplicateOrRecord(width: Int, height: Int, dHash: Long, nowMonoMs: Long): Boolean {
        evictExpired(nowMonoMs)
        val duplicate = recent.any { e ->
            e.width == width &&
                e.height == height &&
                hammingDistance(e.dHash, dHash) <= maxHammingDistance
        }
        if (duplicate) return true
        recent.addLast(Entry(width, height, dHash, nowMonoMs))
        while (recent.size > MAX_ENTRIES) recent.removeFirst()
        return false
    }

    fun isDuplicateOrRecordBytes(bytes: ByteArray, nowMonoMs: Long = SystemClock.elapsedRealtime()): Boolean {
        val sig = computeSignatureFromBytes(bytes) ?: return false
        return isDuplicateOrRecord(sig.width, sig.height, sig.dHash, nowMonoMs)
    }

    private fun evictExpired(nowMonoMs: Long) {
        while (recent.isNotEmpty() && nowMonoMs - recent.first().monoMs > windowMs) {
            recent.removeFirst()
        }
    }

    data class ImageSignature(val width: Int, val height: Int, val dHash: Long)

    companion object {
        const val DEFAULT_WINDOW_MS = 4_000L
        const val DEFAULT_MAX_HAMMING = 6
        private const val MAX_ENTRIES = 16

        fun hammingDistance(a: Long, b: Long): Int = java.lang.Long.bitCount(a xor b)

        /** Pure-JVM 64-bit difference hash (dHash) over a 9x8 luminance matrix (72 samples). */
        fun computeDHashFromLuma9x8(luma9x8: IntArray): Long {
            require(luma9x8.size == 72) { "Expected 9x8=72 luminance samples" }
            var hash = 0L
            var bit = 0
            for (y in 0 until 8) {
                val rowOffset = y * 9
                for (x in 0 until 8) {
                    if (luma9x8[rowOffset + x] > luma9x8[rowOffset + x + 1]) {
                        hash = hash or (1L shl bit)
                    }
                    bit++
                }
            }
            return hash
        }

        fun computeSignatureFromBytes(bytes: ByteArray): ImageSignature? {
            if (bytes.isEmpty()) return null
            return runCatching {
                val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
                val origW = bounds.outWidth
                val origH = bounds.outHeight
                if (origW <= 0 || origH <= 0) return null

                var sample = 1
                while (origW / (sample * 2) >= 64 && origH / (sample * 2) >= 64) {
                    sample *= 2
                }
                val decodeOpts = BitmapFactory.Options().apply {
                    inSampleSize = sample
                    inPreferredConfig = Bitmap.Config.ARGB_8888
                }
                val decoded = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, decodeOpts) ?: return null
                val scaled = Bitmap.createScaledBitmap(decoded, 9, 8, true)
                val luma = IntArray(72)
                for (y in 0 until 8) {
                    for (x in 0 until 9) {
                        val px = scaled.getPixel(x, y)
                        val r = (px ushr 16) and 0xFF
                        val g = (px ushr 8) and 0xFF
                        val b = px and 0xFF
                        luma[y * 9 + x] = (r * 77 + g * 150 + b * 29) ushr 8
                    }
                }
                if (scaled !== decoded) scaled.recycle()
                decoded.recycle()
                ImageSignature(origW, origH, computeDHashFromLuma9x8(luma))
            }.getOrNull()
        }
    }
}
