package dev.coval.app.vfs

import java.io.File
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class GalleryThumbDiskCacheTest {
    private lateinit var tempDir: File

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("coval_gallery_cache_test").toFile()
    }

    @After
    fun tearDown() {
        tempDir.deleteRecursively()
    }

    @Test
    fun putAndGetRoundTripAndMetadataInvalidation() {
        val cache = GalleryThumbDiskCache(tempDir)
        val payload = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 1, 2, 3, 4)

        assertTrue(cache.put("peer-a", "/DCIM/Camera/IMG_001.jpg", 1024L, 1_700_000_000L, payload))
        assertArrayEquals(payload, cache.get("peer-a", "/DCIM/Camera/IMG_001.jpg", 1024L, 1_700_000_000L))
        assertNull(cache.get("peer-a", "/DCIM/Camera/IMG_001.jpg", 1024L, 1_700_000_001L))
        assertNull(cache.get("peer-a", "/DCIM/Camera/IMG_001.jpg", 2048L, 1_700_000_000L))
        assertNull(cache.get("peer-b", "/DCIM/Camera/IMG_001.jpg", 1024L, 1_700_000_000L))
    }

    @Test
    fun evictsOldestWhenMaxEntriesExceeded() {
        val cache = GalleryThumbDiskCache(tempDir, maxBytes = 1024L * 1024L, maxEntries = 2)
        val a = ByteArray(16) { 1 }
        val b = ByteArray(16) { 2 }
        val c = ByteArray(16) { 3 }

        cache.put("p", "/1.jpg", 10L, 1L, a)
        File(tempDir, "${cache.cacheKey("p", "/1.jpg", 10L, 1L)}.jpg").setLastModified(1_000L)
        cache.put("p", "/2.jpg", 10L, 2L, b)
        File(tempDir, "${cache.cacheKey("p", "/2.jpg", 10L, 2L)}.jpg").setLastModified(2_000L)
        cache.put("p", "/3.jpg", 10L, 3L, c)

        assertNull(cache.get("p", "/1.jpg", 10L, 1L))
        assertNotNull(cache.get("p", "/2.jpg", 10L, 2L))
        assertNotNull(cache.get("p", "/3.jpg", 10L, 3L))
        assertEquals(2, cache.stats().entryCount)
    }

    @Test
    fun evictsOldestWhenMaxBytesExceeded() {
        val cache = GalleryThumbDiskCache(tempDir, maxBytes = 120L, maxEntries = 10)
        val chunk = ByteArray(64) { 7 }

        cache.put("p", "/a.jpg", 100L, 1L, chunk)
        File(tempDir, "${cache.cacheKey("p", "/a.jpg", 100L, 1L)}.jpg").setLastModified(1_000L)
        cache.put("p", "/b.jpg", 100L, 2L, chunk)

        val stats = cache.stats()
        assertEquals(1, stats.entryCount)
        assertTrue(stats.totalBytes <= 120L)
        assertNull(cache.get("p", "/a.jpg", 100L, 1L))
        assertArrayEquals(chunk, cache.get("p", "/b.jpg", 100L, 2L))
    }

    @Test
    fun ignoresEmptyOrOversizedPayloadsAndCleansCorruptZeroByteEntry() {
        val cache = GalleryThumbDiskCache(tempDir, maxSingleEntryBytes = 32)
        assertFalse(cache.put("p", "/empty.jpg", 1L, 1L, ByteArray(0)))
        assertFalse(cache.put("p", "/big.jpg", 1L, 1L, ByteArray(64) { 9 }))

        val corruptKey = cache.cacheKey("p", "/corrupt.jpg", 1L, 1L)
        val corruptFile = File(tempDir, "$corruptKey.jpg")
        corruptFile.writeBytes(ByteArray(0))
        assertTrue(corruptFile.exists())

        assertNull(cache.get("p", "/corrupt.jpg", 1L, 1L))
        assertFalse(corruptFile.exists())
    }
}
