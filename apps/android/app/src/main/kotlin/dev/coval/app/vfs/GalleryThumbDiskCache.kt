package dev.coval.app.vfs

import android.content.Context
import java.io.File
import java.security.MessageDigest
import java.util.UUID

/**
 * Bounded on-disk LRU cache for remote gallery thumbnails.
 * Keys incorporate peerId, posixPath, file size, and mtime so edited files
 * automatically invalidate stale cached thumbnails.
 */
class GalleryThumbDiskCache(
    private val cacheDir: File,
    private val maxBytes: Long = DEFAULT_MAX_BYTES,
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
    private val maxSingleEntryBytes: Int = DEFAULT_MAX_SINGLE_ENTRY_BYTES
) {
    data class CacheStats(val entryCount: Int, val totalBytes: Long)

    private val lock = Any()

    fun get(peerId: String, posixPath: String, sizeBytes: Long, modifiedMs: Long): ByteArray? = synchronized(lock) {
        val file = entryFile(cacheKey(peerId, posixPath, sizeBytes, modifiedMs))
        if (!file.isFile) return@synchronized null
        val len = file.length()
        if (len <= 0L || len > maxSingleEntryBytes) {
            runCatching { file.delete() }
            return@synchronized null
        }
        val bytes = runCatching { file.readBytes() }.getOrNull()
        if (bytes == null || bytes.isEmpty()) {
            runCatching { file.delete() }
            return@synchronized null
        }
        runCatching { file.setLastModified(System.currentTimeMillis()) }
        bytes
    }

    fun put(peerId: String, posixPath: String, sizeBytes: Long, modifiedMs: Long, jpegBytes: ByteArray): Boolean =
        synchronized(lock) {
            if (jpegBytes.isEmpty() || jpegBytes.size > maxSingleEntryBytes) return@synchronized false
            if (!cacheDir.exists() && !cacheDir.mkdirs()) return@synchronized false
            val target = entryFile(cacheKey(peerId, posixPath, sizeBytes, modifiedMs))
            val tmp = File(cacheDir, "${target.name}.${UUID.randomUUID()}.tmp")
            val written = runCatching {
                tmp.writeBytes(jpegBytes)
                if (target.exists()) target.delete()
                if (!tmp.renameTo(target)) {
                    target.writeBytes(jpegBytes)
                    tmp.delete()
                }
                target.setLastModified(System.currentTimeMillis())
                true
            }.getOrElse {
                runCatching { tmp.delete() }
                false
            }
            if (written) pruneLocked(keepFileName = target.name)
            written
        }

    fun stats(): CacheStats = synchronized(lock) {
        val files = listEntryFilesLocked()
        CacheStats(entryCount = files.size, totalBytes = files.sumOf { it.length() })
    }

    fun clear() = synchronized(lock) {
        cacheDir.listFiles()?.forEach { runCatching { it.delete() } }
    }

    private fun pruneLocked(keepFileName: String) {
        val files = listEntryFilesLocked()
        var count = files.size
        var total = files.sumOf { it.length() }
        if (count <= maxEntries && total <= maxBytes) return
        val sorted = files.sortedWith(compareBy<File> { it.lastModified() }.thenBy { it.name })
        for (file in sorted) {
            if (count <= maxEntries && total <= maxBytes) break
            if (file.name == keepFileName) continue
            val len = file.length()
            if (runCatching { file.delete() }.getOrDefault(false)) {
                count--
                total -= len
            }
        }
    }

    private fun listEntryFilesLocked(): List<File> =
        cacheDir.listFiles { f -> f.isFile && f.name.endsWith(ENTRY_EXT) }?.toList().orEmpty()

    private fun entryFile(key: String): File = File(cacheDir, "$key$ENTRY_EXT")

    internal fun cacheKey(peerId: String, posixPath: String, sizeBytes: Long, modifiedMs: Long): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$peerId|$posixPath|$sizeBytes|$modifiedMs".toByteArray(Charsets.UTF_8))
        return buildString(digest.size * 2) {
            for (b in digest) append("%02x".format(b.toInt() and 0xFF))
        }
    }

    companion object {
        private const val DIR_NAME = "coval_gallery_thumbs"
        private const val ENTRY_EXT = ".jpg"
        const val DEFAULT_MAX_BYTES: Long = 48L * 1024L * 1024L
        const val DEFAULT_MAX_ENTRIES: Int = 512
        const val DEFAULT_MAX_SINGLE_ENTRY_BYTES: Int = 2 * 1024 * 1024

        @Volatile
        private var shared: GalleryThumbDiskCache? = null

        fun forContext(context: Context): GalleryThumbDiskCache =
            shared ?: synchronized(this) {
                shared ?: GalleryThumbDiskCache(File(context.applicationContext.cacheDir, DIR_NAME)).also { shared = it }
            }
    }
}
