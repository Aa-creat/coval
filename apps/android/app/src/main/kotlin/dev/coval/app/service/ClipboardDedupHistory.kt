package dev.coval.app.service

import java.security.MessageDigest

/**
 * Pure-Kotlin clipboard sanitization, SHA-256 hashing, preview formatting,
 * synced-hash LRU ring, and bounded clipboard history pruning for [AndroidSynergyHub].
 * Kept free of Android framework dependencies so every boundary runs under JVM unit tests.
 */
object ClipboardDedupHistory {
    const val MAX_HISTORY_ITEMS = 50
    const val MAX_SYNCED_HASHES = 64
    const val HISTORY_TTL_MS = 86_400_000L
    const val MAX_IMAGE_BUDGET_BYTES = 48L * 1024 * 1024
    const val MAX_PREVIEW_CHARS = 140

    fun isBlockedSensitive(text: String): Boolean =
        text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----")

    fun formatPreview(text: String, maxLen: Int = MAX_PREVIEW_CHARS): String {
        require(maxLen >= 0) { "maxLen must be >= 0" }
        val cleaned = text.replace('\r', ' ').replace('\n', ' ').trim()
        if (cleaned.length <= maxLen) return cleaned
        val cut = if (maxLen > 0 && Character.isHighSurrogate(cleaned[maxLen - 1])) maxLen - 1 else maxLen
        return cleaned.take(cut) + "..."
    }

    fun sha256Hex(text: String): String =
        sha256BytesHex(text.toByteArray(Charsets.UTF_8))

    fun sha256BytesHex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }

    /**
     * Deduplicates by [DeviceClipboardState.deviceKey], drops entries older than [ttlMs]
     * against [nowMonoMs], prepends [incoming], caps list length at [maxItems], and strips
     * oldest image byte payloads once cumulative image memory exceeds [maxImageBudgetBytes].
     */
    fun pruneAndPrepend(
        existing: List<DeviceClipboardState>,
        incoming: DeviceClipboardState,
        nowMonoMs: Long,
        maxItems: Int = MAX_HISTORY_ITEMS,
        ttlMs: Long = HISTORY_TTL_MS,
        maxImageBudgetBytes: Long = MAX_IMAGE_BUDGET_BYTES,
    ): List<DeviceClipboardState> {
        if (maxItems <= 0) return emptyList()
        val updated = ArrayList<DeviceClipboardState>(minOf(existing.size + 1, maxItems))
        updated.add(incoming)
        for (item in existing) {
            if (updated.size >= maxItems) break
            if (item.deviceKey == incoming.deviceKey) continue
            if ((nowMonoMs - item.createdAtMonoMs) > ttlMs) continue
            updated.add(item)
        }
        var imgBytes = 0L
        for (i in updated.indices) {
            val bytes = updated[i].imageBytes ?: continue
            if (imgBytes + bytes.size > maxImageBudgetBytes) {
                updated[i] = updated[i].copy(imageBytes = null)
            } else {
                imgBytes += bytes.size
            }
        }
        return updated
    }
}

/**
 * Thread-safe bounded LRU ring of recently synced clipboard content hashes.
 */
class SyncedClipHashRing(
    private val maxEntries: Int = ClipboardDedupHistory.MAX_SYNCED_HASHES,
) {
    init { require(maxEntries > 0) { "maxEntries must be > 0" } }

    private val hashes = LinkedHashSet<String>()

    @Volatile
    var lastSyncedHash: String = ""
        private set

    fun isSynced(hash: String): Boolean = synchronized(hashes) {
        hash == lastSyncedHash || hashes.contains(hash)
    }

    fun markSynced(hash: String) {
        synchronized(hashes) {
            lastSyncedHash = hash
            hashes.remove(hash)
            hashes.add(hash)
            while (hashes.size > maxEntries) {
                hashes.remove(hashes.iterator().next())
            }
        }
    }

    fun restoreIfEmpty(savedHash: String): Boolean {
        if (savedHash.isEmpty()) return false
        synchronized(hashes) {
            if (lastSyncedHash.isNotEmpty()) return false
            lastSyncedHash = savedHash
            hashes.remove(savedHash)
            hashes.add(savedHash)
            while (hashes.size > maxEntries) {
                hashes.remove(hashes.iterator().next())
            }
            return true
        }
    }
}
