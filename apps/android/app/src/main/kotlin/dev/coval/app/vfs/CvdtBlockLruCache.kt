package dev.coval.app.vfs

data class CvdtBlockCacheKey(
    val peerId: String,
    val posixPath: String,
    val fileSize: Long,
    val mtimeMs: Long,
    val blockIndex: Long,
)

class CvdtCachedBlock(val data: ByteArray, val eof: Boolean)

/**
 * Thread-safe bounded LRU cache for versioned CVDT file blocks, symmetric with Windows CvdtBlockLruCache.
 */
class CvdtBlockLruCache(val maxBlocks: Int = DEFAULT_MAX_BLOCKS) {
    init {
        require(maxBlocks > 0) { "maxBlocks must be positive" }
    }

    private val lock = Any()
    private val map = object : LinkedHashMap<CvdtBlockCacheKey, CvdtCachedBlock>(maxBlocks + 1, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<CvdtBlockCacheKey, CvdtCachedBlock>?): Boolean =
            size > maxBlocks
    }

    fun get(key: CvdtBlockCacheKey): CvdtCachedBlock? = synchronized(lock) { map[key] }

    fun put(key: CvdtBlockCacheKey, data: ByteArray, eof: Boolean) {
        synchronized(lock) {
            map[key] = CvdtCachedBlock(data, eof)
        }
    }

    fun invalidatePath(peerId: String, posixPath: String): Int = synchronized(lock) {
        var removed = 0
        val iter = map.keys.iterator()
        while (iter.hasNext()) {
            val k = iter.next()
            if (k.peerId == peerId && k.posixPath == posixPath) {
                iter.remove()
                removed++
            }
        }
        removed
    }

    fun invalidatePeer(peerId: String): Int = synchronized(lock) {
        var removed = 0
        val iter = map.keys.iterator()
        while (iter.hasNext()) {
            if (iter.next().peerId == peerId) {
                iter.remove()
                removed++
            }
        }
        removed
    }

    fun clear() {
        synchronized(lock) { map.clear() }
    }

    fun size(): Int = synchronized(lock) { map.size }

    companion object {
        const val DEFAULT_MAX_BLOCKS = 64 // 64 * 256 KiB = 16 MiB
    }
}

/**
 * Pure read-planning helpers for CVDT block reads, sequential detection, and read-ahead scheduling.
 */
object CvdtReadPolicy {
    fun isLightHeadRead(offset: Long, length: Int, thresholdBytes: Int): Boolean =
        offset == 0L && length > 0 && length <= thresholdBytes

    fun isSequentialBlock(prevBlock: Long, startBlock: Long): Boolean =
        startBlock == prevBlock || startBlock == prevBlock + 1L

    fun computePrefetchBlocks(endBlock: Long, prefetchCount: Int, blockSize: Int, knownSize: Long): LongArray {
        if (prefetchCount <= 0 || blockSize <= 0) return LongArray(0)
        val result = ArrayList<Long>(prefetchCount)
        val blockSizeLong = blockSize.toLong()
        for (p in 1..prefetchCount) {
            val nextBlk = endBlock + p
            if (knownSize > 0L && nextBlk * blockSizeLong >= knownSize) break
            result.add(nextBlk)
        }
        return result.toLongArray()
    }

    fun computeBlockSlice(offset: Long, blockStart: Long, blockDataSize: Int, remainingBytes: Int): Pair<Int, Int> {
        val relStart = (offset - blockStart).coerceAtLeast(0L).toInt()
        val avail = (blockDataSize - relStart).coerceAtLeast(0)
        val need = minOf(avail, remainingBytes.coerceAtLeast(0))
        return relStart to need
    }
}
