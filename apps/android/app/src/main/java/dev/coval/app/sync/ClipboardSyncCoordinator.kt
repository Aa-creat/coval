package dev.coval.app.sync

import java.security.MessageDigest

class ClipboardSyncCoordinator(
    private val ttlMs: Long = 5_000L,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
) {
    private val seenDigests = LinkedHashMap<String, Long>()

    @Synchronized
    fun shouldApplyRemote(text: String): Boolean {
        val now = nowMs()
        prune(now)
        val digest = sha256Hex(text)
        val prev = seenDigests[digest]
        if (prev != null && (now - prev) < ttlMs) {
            return false
        }
        seenDigests[digest] = now
        return true
    }

    @Synchronized
    fun recordLocalPush(text: String): String {
        val now = nowMs()
        prune(now)
        val digest = sha256Hex(text)
        seenDigests[digest] = now
        return digest
    }

    private fun prune(now: Long) {
        val iter = seenDigests.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next()
            if ((now - entry.value) >= ttlMs) {
                iter.remove()
            }
        }
    }

    companion object {
        fun sha256Hex(text: String): String {
            val bytes = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
            return bytes.joinToString("") { "%02x".format(it) }
        }
    }
}
