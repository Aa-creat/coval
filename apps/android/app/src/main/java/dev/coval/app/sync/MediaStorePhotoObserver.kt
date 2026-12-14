package dev.coval.app.sync

import android.content.Context
import android.database.ContentObserver
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore

/**
 * Pure, unit-testable filter & deduplication guard for MediaStore screenshot / photo events.
 */
class ScreenshotMediaFilter(
    private val dedupWindowMs: Long = 10_000L,
    private val includeAllNewPhotos: Boolean = false,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
) {
    private val seenKeys = LinkedHashMap<String, Long>()

    fun isScreenshot(displayName: String, relativePath: String?): Boolean {
        val combined = "${relativePath.orEmpty()} $displayName".lowercase()
        return combined.contains("screenshot") ||
            combined.contains("screen_shot") ||
            combined.contains("截屏") ||
            combined.contains("截图")
    }

    @Synchronized
    fun accept(
        mediaKey: String,
        displayName: String,
        relativePath: String?,
        isPending: Boolean,
    ): Boolean {
        if (mediaKey.isBlank() || displayName.isBlank() || isPending) {
            return false
        }
        if (!includeAllNewPhotos && !isScreenshot(displayName, relativePath)) {
            return false
        }

        val now = nowMs()
        val prev = seenKeys[mediaKey]
        if (prev != null && (now - prev) < dedupWindowMs) {
            return false
        }
        seenKeys[mediaKey] = now
        if (seenKeys.size > 64) {
            val iterator = seenKeys.entries.iterator()
            if (iterator.hasNext()) {
                iterator.next()
                iterator.remove()
            }
        }
        return true
    }
}

/**
 * Zero-tap MediaStore observer that detects newly captured screenshots and automatically
 * stages them into ShareHubRepository for instant push to the paired Windows PC.
 */
class MediaStorePhotoObserver(
    private val context: Context,
    private val repository: ShareHubRepository = ShareHubRepository.shared,
    private val filter: ScreenshotMediaFilter = ScreenshotMediaFilter(),
    private val onAutoStaged: (ShareHubEntry) -> Unit = {},
) : ContentObserver(Handler(Looper.getMainLooper())) {

    fun register() {
        runCatching {
            context.contentResolver.registerContentObserver(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                true,
                this,
            )
        }
    }

    fun unregister() {
        runCatching {
            context.contentResolver.unregisterContentObserver(this)
        }
    }

    override fun onChange(selfChange: Boolean, uri: Uri?) {
        super.onChange(selfChange, uri)
        inspectLatestImage(uri ?: MediaStore.Images.Media.EXTERNAL_CONTENT_URI)
    }

    private fun inspectLatestImage(targetUri: Uri) {
        val projection = arrayOf(
            MediaStore.Images.Media._ID,
            MediaStore.Images.Media.DISPLAY_NAME,
            MediaStore.Images.Media.MIME_TYPE,
            MediaStore.Images.Media.SIZE,
            MediaStore.Images.Media.RELATIVE_PATH,
            MediaStore.Images.Media.IS_PENDING,
        )
        runCatching {
            context.contentResolver.query(
                targetUri,
                projection,
                null,
                null,
                "${MediaStore.Images.Media.DATE_ADDED} DESC",
            )?.use { cursor ->
                if (!cursor.moveToFirst()) return
                val idIdx = cursor.getColumnIndex(MediaStore.Images.Media._ID)
                val nameIdx = cursor.getColumnIndex(MediaStore.Images.Media.DISPLAY_NAME)
                val mimeIdx = cursor.getColumnIndex(MediaStore.Images.Media.MIME_TYPE)
                val sizeIdx = cursor.getColumnIndex(MediaStore.Images.Media.SIZE)
                val pathIdx = cursor.getColumnIndex(MediaStore.Images.Media.RELATIVE_PATH)
                val pendingIdx = cursor.getColumnIndex(MediaStore.Images.Media.IS_PENDING)

                val id = if (idIdx >= 0) cursor.getLong(idIdx) else return
                val displayName = if (nameIdx >= 0) cursor.getString(nameIdx).orEmpty() else return
                val mimeType = if (mimeIdx >= 0) cursor.getString(mimeIdx) ?: "image/png" else "image/png"
                val sizeBytes = if (sizeIdx >= 0) cursor.getLong(sizeIdx) else 0L
                val relativePath = if (pathIdx >= 0) cursor.getString(pathIdx) else null
                val isPending = if (pendingIdx >= 0) cursor.getInt(pendingIdx) != 0 else false

                val contentUri = Uri.withAppendedPath(
                    MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                    id.toString(),
                ).toString()

                if (filter.accept(contentUri, displayName, relativePath, isPending)) {
                    val entry = repository.stageUri(
                        uriString = contentUri,
                        displayName = displayName,
                        mimeType = mimeType,
                        sizeBytes = sizeBytes,
                    )
                    onAutoStaged(entry)
                }
            }
        }
    }
}
