package dev.coval.app.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ClipboardDedupHistoryTest {
    @Test
    fun isBlockedSensitive_detectsPemPrivateKeysOnly() {
        assertTrue(ClipboardDedupHistory.isBlockedSensitive("-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----"))
        assertTrue(ClipboardDedupHistory.isBlockedSensitive("-----BEGIN EC PRIVATE KEY-----\nXYZ"))
        assertFalse(ClipboardDedupHistory.isBlockedSensitive("-----BEGIN PUBLIC KEY-----\nABC\n-----END PUBLIC KEY-----"))
        assertFalse(ClipboardDedupHistory.isBlockedSensitive("ordinary clipboard text"))
    }

    @Test
    fun formatPreview_normalizesNewlinesAndTruncatesLongStrings() {
        assertEquals("hello  world", ClipboardDedupHistory.formatPreview("  hello\r\nworld  "))
        assertEquals("hello world", ClipboardDedupHistory.formatPreview("  hello\nworld  "))
        val longText = "a".repeat(150)
        val preview = ClipboardDedupHistory.formatPreview(longText)
        assertEquals(143, preview.length)
        assertTrue(preview.endsWith("..."))
        assertEquals("a".repeat(140), ClipboardDedupHistory.formatPreview("a".repeat(140)))
    }

    @Test
    fun formatPreview_backsOffBeforeHighSurrogateBoundary() {
        val rocket = "\uD83D\uDE80" // 🚀 (2 UTF-16 code units)
        val text = "aaa${rocket}b"
        assertEquals("aaa...", ClipboardDedupHistory.formatPreview(text, maxLen = 4))
        assertEquals("aaa${rocket}...", ClipboardDedupHistory.formatPreview(text, maxLen = 5))
        assertEquals("...", ClipboardDedupHistory.formatPreview(text, maxLen = 0))
    }

    @Test
    fun sha256Hex_matchesKnownVectorAndBytesOverload() {
        val expected = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        assertEquals(expected, ClipboardDedupHistory.sha256Hex("hello"))
        assertEquals(expected, ClipboardDedupHistory.sha256BytesHex("hello".toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun syncedClipHashRing_evictsOldestAndRefreshesRecency() {
        val ring = SyncedClipHashRing(maxEntries = 3)
        ring.markSynced("h1")
        ring.markSynced("h2")
        ring.markSynced("h3")
        assertTrue(ring.isSynced("h1"))
        assertEquals("h3", ring.lastSyncedHash)

        // Refresh h1 so h2 becomes oldest
        ring.markSynced("h1")
        ring.markSynced("h4")
        assertTrue(ring.isSynced("h1"))
        assertFalse(ring.isSynced("h2"))
        assertTrue(ring.isSynced("h3"))
        assertTrue(ring.isSynced("h4"))
    }

    @Test
    fun syncedClipHashRing_restoreIfEmpty_onlyAppliesOnce() {
        val ring = SyncedClipHashRing(maxEntries = 4)
        assertFalse(ring.restoreIfEmpty(""))
        assertTrue(ring.restoreIfEmpty("persisted-hash"))
        assertTrue(ring.isSynced("persisted-hash"))
        assertFalse(ring.restoreIfEmpty("later-hash"))
        assertFalse(ring.isSynced("later-hash"))
    }

    @Test
    fun pruneAndPrepend_deduplicatesExpiresCapsAndEnforcesImageBudget() {
        val now = 100_000_000L
        fun item(key: String, mono: Long, imgSize: Int? = null) = DeviceClipboardState(
            deviceKey = key,
            deviceName = "Pixel",
            preview = key,
            fullText = key,
            timeText = "12:00:00",
            createdAtMs = 1_000L,
            imageBytes = imgSize?.let { ByteArray(it) },
            createdAtMonoMs = mono,
        )

        val existing = listOf(
            item("dup", now - 1_000L, imgSize = 40),
            item("fresh-img", now - 2_000L, imgSize = 60),
            item("old-img", now - 3_000L, imgSize = 50),
            item("expired", now - 86_400_001L, imgSize = 10),
        )
        val incoming = item("dup", now, imgSize = 50)

        val result = ClipboardDedupHistory.pruneAndPrepend(
            existing = existing,
            incoming = incoming,
            nowMonoMs = now,
            maxItems = 3,
            ttlMs = 86_400_000L,
            maxImageBudgetBytes = 100L,
        )

        assertEquals(listOf("dup", "fresh-img", "old-img"), result.map { it.deviceKey })
        assertEquals(now, result[0].createdAtMonoMs)
        // incoming (50B) fits; fresh-img (60B) would exceed 100B so stripped; old-img (50B) fits (50+50=100B)
        assertNotNull(result[0].imageBytes)
        assertNull(result[1].imageBytes)
        assertNotNull(result[2].imageBytes)
    }
}
