package dev.coval.app.ui

import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.RemoteVfsEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

internal data class PeerVfsSummaryState(
    val rootFolders: List<RemoteVfsEntry> = emptyList(),
    val galleryPhotos: List<RemoteVfsEntry> = emptyList(),
    val recentFiles: List<RemoteVfsEntry> = emptyList(),
    val loadingFolders: Boolean = false,
    val loadingPhotos: Boolean = false,
    val loadingRecent: Boolean = false
)

internal object PeerVfsSummaryLoader {
    private const val CACHE_TTL_MS = 30_000L
    private val imgExts = setOf("jpg", "jpeg", "png", "webp", "gif", "bmp", "heic", "heif")
    private val ignoredRecentExts = setOf("lnk", "url", "ini", "tmp", "db")
    private val photoPaths = listOf("/DCIM/Camera", "/DCIM/Screenshots", "/Pictures/Screenshots", "/Pictures")
    private val recentOnlyPaths = listOf("/Download", "/Documents", "/Desktop")

    private data class CacheEntry(val fetchedAtMs: Long, val state: PeerVfsSummaryState)
    private val cache = ConcurrentHashMap<String, CacheEntry>()

    fun getFreshCached(peerId: String): PeerVfsSummaryState? {
        val entry = cache[peerId] ?: return null
        return if (System.currentTimeMillis() - entry.fetchedAtMs < CACHE_TTL_MS) entry.state else null
    }

    suspend fun loadProgressive(
        peerId: String,
        onUpdate: (PeerVfsSummaryState) -> Unit
    ) {
        getFreshCached(peerId)?.let { cached ->
            onUpdate(cached)
            return
        }

        var current = PeerVfsSummaryState(
            loadingFolders = true,
            loadingPhotos = true,
            loadingRecent = true
        )
        onUpdate(current)

        withContext(Dispatchers.IO) {
            // Stage 1: Root folders first so the Files card responds immediately
            val root = AndroidSynergyHub.requestRemoteVfsListBlocking(peerId, "/").orEmpty()
            ensureActive()
            val dirs = root.filter { it.isDirectory && !it.name.startsWith(".") && !it.name.startsWith("$") }
            current = current.copy(rootFolders = dirs, loadingFolders = false)
            withContext(Dispatchers.Main) { onUpdate(current) }

            // Stage 2: Fetch each directory at most once in parallel (no duplicate /DCIM/Camera or /Pictures scans)
            coroutineScope {
                val photoDeferreds = photoPaths.associateWith { path ->
                    async { AndroidSynergyHub.requestRemoteVfsListBlocking(peerId, path).orEmpty() }
                }
                val recentOnlyDeferreds = recentOnlyPaths.associateWith { path ->
                    async { AndroidSynergyHub.requestRemoteVfsListBlocking(peerId, path).orEmpty() }
                }

                // Update Recent as soon as recent-only dirs + Camera/Pictures finish; update Gallery as soon as photo dirs finish
                val photoResults = photoDeferreds.mapValues { it.value.await() }
                ensureActive()
                val photos = photoResults.values.asSequence()
                    .flatten()
                    .filter { !it.isDirectory && it.name.substringAfterLast('.', "").lowercase() in imgExts }
                    .distinctBy { it.posixPath }
                    .sortedByDescending { it.modifiedMs }
                    .toList()
                current = current.copy(galleryPhotos = photos, loadingPhotos = false)
                withContext(Dispatchers.Main) { onUpdate(current) }

                val recentExtra = recentOnlyDeferreds.values.awaitAll().flatten()
                ensureActive()
                val recent = buildList {
                    addAll(root)
                    addAll(recentExtra)
                    addAll(photoResults["/DCIM/Camera"].orEmpty())
                    addAll(photoResults["/Pictures"].orEmpty())
                }.asSequence()
                    .filter { !it.isDirectory && !it.name.startsWith(".") && it.name.substringAfterLast('.', "").lowercase() !in ignoredRecentExts }
                    .distinctBy { it.posixPath }
                    .sortedByDescending { it.modifiedMs }
                    .take(24)
                    .toList()
                current = current.copy(recentFiles = recent, loadingRecent = false)
                cache[peerId] = CacheEntry(System.currentTimeMillis(), current)
                withContext(Dispatchers.Main) { onUpdate(current) }
            }
        }
    }
}
