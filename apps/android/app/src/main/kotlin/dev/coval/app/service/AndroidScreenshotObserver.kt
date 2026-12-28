package dev.coval.app.service

import android.content.Context
import android.database.ContentObserver
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.util.Collections
import java.util.concurrent.Executors

/**
 * Watches Android MediaStore for new system screenshots and automatically pushes them
 * to Coval's cross-device clipboard (deduped by MediaStore ID & SHA-256).
 */
internal object AndroidScreenshotObserver {
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val seenIds = Collections.synchronizedSet(LinkedHashSet<Long>())
    @Volatile private var started = false
    private var pendingCheck: Runnable? = null

    fun start(context: Context) {
        if (started) return
        started = true
        val appCtx = context.applicationContext
        val observer = object : ContentObserver(mainHandler) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                scheduleCheck(appCtx)
            }
        }
        runCatching {
            appCtx.contentResolver.registerContentObserver(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                true,
                observer
            )
        }
    }

    private fun scheduleCheck(context: Context) {
        pendingCheck?.let { mainHandler.removeCallbacks(it) }
        val task = Runnable { ioExecutor.execute { checkLatestScreenshot(context) } }
        pendingCheck = task
        mainHandler.postDelayed(task, 500L)
    }

    private fun checkLatestScreenshot(context: Context) {
        val cols = buildList {
            add(MediaStore.Images.Media._ID)
            add(MediaStore.Images.Media.DISPLAY_NAME)
            add(MediaStore.Images.Media.MIME_TYPE)
            add(MediaStore.Images.Media.DATE_ADDED)
            add(MediaStore.Images.Media.SIZE)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                add(MediaStore.Images.Media.RELATIVE_PATH)
                add(MediaStore.Images.Media.IS_PENDING)
            }
        }.toTypedArray()

        val nowSec = System.currentTimeMillis() / 1000L
        runCatching {
            context.contentResolver.query(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                cols,
                "${MediaStore.Images.Media.DATE_ADDED} >= ?",
                arrayOf((nowSec - 15L).toString()),
                "${MediaStore.Images.Media.DATE_ADDED} DESC"
            )?.use { cursor ->
                if (!cursor.moveToFirst()) return
                val id = cursor.getLong(cursor.getColumnIndexOrThrow(MediaStore.Images.Media._ID))
                val name = cursor.getString(cursor.getColumnIndexOrThrow(MediaStore.Images.Media.DISPLAY_NAME)).orEmpty()
                val mime = cursor.getString(cursor.getColumnIndexOrThrow(MediaStore.Images.Media.MIME_TYPE)).orEmpty().ifBlank { "image/png" }
                val size = cursor.getLong(cursor.getColumnIndexOrThrow(MediaStore.Images.Media.SIZE))
                val relPath = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    cursor.getString(cursor.getColumnIndexOrThrow(MediaStore.Images.Media.RELATIVE_PATH)).orEmpty()
                } else ""
                val isPending = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    cursor.getInt(cursor.getColumnIndexOrThrow(MediaStore.Images.Media.IS_PENDING)) != 0
                } else false

                if (isPending || size <= 0L || size > 20L * 1024L * 1024L) return
                val combined = "$relPath/$name".lowercase()
                val isScreenshot = combined.contains("screenshot") || combined.contains("截屏") || combined.contains("截图")
                if (!isScreenshot) return
                if (!seenIds.add(id)) return
                if (seenIds.size > 64) seenIds.remove(seenIds.first())

                val uri = Uri.withAppendedPath(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, id.toString())
                val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return
                if (bytes.isNotEmpty() && !dev.coval.app.ime.RemoteImeRouter.imageDedup.isDuplicateOrRecordBytes(bytes)) {
                    AndroidSynergyHub.publishLocalImageClipboard(context, bytes) { hash, devName ->
                        JSONObject().apply {
                            put("text", ""); put("sha256", hash); put("sourceDeviceName", devName); put("isSensitive", false); put("imageMime", mime)
                            if (bytes.size > 256 * 1024) {
                                val ext = if (mime.contains("jpeg", true) || mime.contains("jpg", true)) "jpg" else "png"
                                val blobDir = File(Environment.getExternalStorageDirectory(), ".coval_clip_blobs").apply { mkdirs() }
                                val blobFile = File(blobDir, "${hash.take(16)}.$ext")
                                runCatching { blobFile.writeBytes(bytes) }
                                put("blobPath", "/.coval_clip_blobs/${blobFile.name}"); put("blobSize", bytes.size.toLong())
                            } else {
                                put("imageB64", Base64.encodeToString(bytes, Base64.NO_WRAP))
                            }
                        }
                    }
                }
            }
        }
    }
}
