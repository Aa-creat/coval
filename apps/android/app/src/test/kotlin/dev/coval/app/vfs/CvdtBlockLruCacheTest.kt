package dev.coval.app.vfs

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CvdtBlockLruCacheTest {
    private fun key(peer: String, path: String, idx: Long) =
        CvdtBlockCacheKey(peer, path, fileSize = 1024L, mtimeMs = 100L, blockIndex = idx)

    @Test(expected = IllegalArgumentException::class)
    fun rejectsZeroMaxBlocks() {
        CvdtBlockLruCache(0)
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsNegativeMaxBlocks() {
        CvdtBlockLruCache(-4)
    }

    @Test
    fun evictsLeastRecentlyUsedAndPromotesOnGet() {
        val cache = CvdtBlockLruCache(maxBlocks = 2)
        val k0 = key("p1", "/a.bin", 0)
        val k1 = key("p1", "/a.bin", 1)
        val k2 = key("p1", "/a.bin", 2)

        cache.put(k0, byteArrayOf(0), eof = false)
        cache.put(k1, byteArrayOf(1), eof = false)
        assertNotNull(cache.get(k0)) // Promote k0; k1 becomes LRU
        cache.put(k2, byteArrayOf(2), eof = true)

        assertEquals(2, cache.size())
        assertNull(cache.get(k1))
        assertArrayEquals(byteArrayOf(0), cache.get(k0)?.data)
        assertTrue(cache.get(k2)?.eof == true)
    }

    @Test
    fun overwriteExistingKeyUpdatesValueAndPromotes() {
        val cache = CvdtBlockLruCache(maxBlocks = 2)
        val k0 = key("p1", "/a.bin", 0)
        val k1 = key("p1", "/a.bin", 1)
        val k2 = key("p1", "/a.bin", 2)

        cache.put(k0, byteArrayOf(1), eof = false)
        cache.put(k1, byteArrayOf(2), eof = false)
        cache.put(k0, byteArrayOf(9), eof = true) // Overwrite & promote k0
        cache.put(k2, byteArrayOf(3), eof = false)

        assertNull(cache.get(k1))
        val updated = cache.get(k0)
        assertNotNull(updated)
        assertArrayEquals(byteArrayOf(9), updated?.data)
        assertTrue(updated?.eof == true)
    }

    @Test
    fun invalidatePathRemovesOnlyMatchingPeerAndPath() {
        val cache = CvdtBlockLruCache(maxBlocks = 8)
        cache.put(key("p1", "/a.bin", 0), byteArrayOf(1), false)
        cache.put(key("p1", "/a.bin", 1), byteArrayOf(2), false)
        cache.put(key("p1", "/b.bin", 0), byteArrayOf(3), false)
        cache.put(key("p2", "/a.bin", 0), byteArrayOf(4), false)

        val removed = cache.invalidatePath("p1", "/a.bin")
        assertEquals(2, removed)
        assertEquals(2, cache.size())
        assertNull(cache.get(key("p1", "/a.bin", 0)))
        assertNotNull(cache.get(key("p1", "/b.bin", 0)))
        assertNotNull(cache.get(key("p2", "/a.bin", 0)))
    }

    @Test
    fun invalidatePeerRemovesAllPathsForPeerOnly() {
        val cache = CvdtBlockLruCache(maxBlocks = 8)
        cache.put(key("p1", "/a.bin", 0), byteArrayOf(1), false)
        cache.put(key("p1", "/b.bin", 0), byteArrayOf(2), false)
        cache.put(key("p2", "/a.bin", 0), byteArrayOf(3), false)

        val removed = cache.invalidatePeer("p1")
        assertEquals(2, removed)
        assertEquals(1, cache.size())
        assertNotNull(cache.get(key("p2", "/a.bin", 0)))
        cache.clear()
        assertEquals(0, cache.size())
    }

    @Test
    fun readPolicyLightHeadAndSequentialChecks() {
        assertTrue(CvdtReadPolicy.isLightHeadRead(0L, 65_536, 65_536))
        assertFalse(CvdtReadPolicy.isLightHeadRead(1L, 65_536, 65_536))
        assertFalse(CvdtReadPolicy.isLightHeadRead(0L, 65_537, 65_536))
        assertFalse(CvdtReadPolicy.isLightHeadRead(0L, 0, 65_536))

        assertTrue(CvdtReadPolicy.isSequentialBlock(5L, 5L))
        assertTrue(CvdtReadPolicy.isSequentialBlock(5L, 6L))
        assertFalse(CvdtReadPolicy.isSequentialBlock(5L, 7L))
        assertFalse(CvdtReadPolicy.isSequentialBlock(5L, 4L))
    }

    @Test
    fun readPolicyPrefetchAndSliceCalculations() {
        assertArrayEquals(longArrayOf(3L, 4L), CvdtReadPolicy.computePrefetchBlocks(2L, 2, 1024, 0L))
        assertArrayEquals(longArrayOf(3L), CvdtReadPolicy.computePrefetchBlocks(2L, 3, 1024, 4096L))
        assertArrayEquals(longArrayOf(), CvdtReadPolicy.computePrefetchBlocks(2L, 0, 1024, 8192L))
        assertArrayEquals(longArrayOf(), CvdtReadPolicy.computePrefetchBlocks(2L, 2, 0, 8192L))

        assertEquals(24 to 76, CvdtReadPolicy.computeBlockSlice(1024L, 1000L, 100, 200))
        assertEquals(0 to 50, CvdtReadPolicy.computeBlockSlice(1000L, 2000L, 100, 50))
        assertEquals(150 to 0, CvdtReadPolicy.computeBlockSlice(1150L, 1000L, 100, 50))
    }
}
