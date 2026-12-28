package dev.coval.app.service

import android.content.ClipData
import android.content.ClipDescription
import android.content.Context
import android.net.Uri
import android.os.Build
import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.Executor

/**
 * Shared Android clipboard image reader & cacheDir-backed blob offloader.
 * Avoids requiring MANAGE_EXTERNAL_STORAGE for >256 KB clipboard/screenshot image transfers.
 */
internal object AndroidClipboardImageHelper {
    const val MAX_CLIPBOARD_IMAGE_BYTES = 20L * 1024L * 1024L
    private const val INLINE_IMAGE_THRESHOLD_BYTES = 256 * 1024
    private const val MAX_FALLBACK_INLINE_BYTES = 1536 * 1024
    private const val BLOB_PREFIX = "/.coval_clip_blobs/"
    private const val BLOB_DIR_NAME = "coval_clip_blobs"
    private const val MAX_CACHED_BLOBS = 16

    fun findImageClipUri(context: Context, clip: ClipData?): Pair<Uri, String>? {
        if (clip == null || clip.itemCount == 0) return null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            clip.description?.extras?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false) == true
        ) return null
        val descHasImage = clip.description?.hasMimeType("image/*") == true
        for (i in 0 until clip.itemCount) {
            val uri = clip.getItemAt(i).uri ?: continue
            if (!"content".equals(uri.scheme, ignoreCase = true)) continue
            val resolvedMime = runCatching { context.contentResolver.getType(uri) }.getOrNull().orEmpty()
            if (resolvedMime.startsWith("image/", ignoreCase = true)) {
                return uri to resolvedMime
            }
            if (descHasImage) {
                val fallbackMime = (0 until (clip.description?.mimeTypeCount ?: 0))
                    .mapNotNull { idx -> clip.description?.getMimeType(idx) }
                    .firstOrNull { it.startsWith("image/", ignoreCase = true) && it != "image/*" }
                    ?: "image/png"
                return uri to fallbackMime
            }
        }
        return null
    }

    fun readImageBytes(context: Context, uri: Uri): ByteArray? = runCatching {
        context.contentResolver.openInputStream(uri)?.use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0L
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                total += n
                if (total > MAX_CLIPBOARD_IMAGE_BYTES) return@runCatching null
                out.write(buf, 0, n)
            }
            out.toByteArray().takeIf { it.isNotEmpty() }
        }
    }.getOrNull()

    fun buildImageClipboardPayload(
        context: Context,
        bytes: ByteArray,
        mimeType: String,
        hash: String,
        devName: String,
        clipSeq: Long = 0L
    ): JSONObject? {
        var blobPath: String? = null
        var inlineB64: String? = null
        if (bytes.size > INLINE_IMAGE_THRESHOLD_BYTES) {
            val ext = when {
                mimeType.contains("jpeg", true) || mimeType.contains("jpg", true) -> "jpg"
                mimeType.contains("webp", true) -> "webp"
                mimeType.contains("gif", true) -> "gif"
                else -> "png"
            }
            val written = writeCachedBlob(context, "${hash.take(16)}.$ext", bytes)
            if (written != null) {
                blobPath = "$BLOB_PREFIX${written.name}"
            } else if (bytes.size <= MAX_FALLBACK_INLINE_BYTES) {
                inlineB64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
            } else {
                return null
            }
        } else {
            inlineB64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
        }
        return JSONObject().apply {
            put("text", "")
            put("sha256", hash)
            put("sourceDeviceName", devName)
            put("sourcePeerId", dev.coval.app.security.AndroidIdentityStore.loadOrCreate().deviceId)
            if (clipSeq > 0L) put("clipSeq", clipSeq)
            put("isSensitive", false)
            put("imageMime", mimeType.ifBlank { "image/png" })
            if (blobPath != null) {
                put("blobPath", blobPath)
                put("blobSize", bytes.size.toLong())
            } else if (inlineB64 != null) {
                put("imageB64", inlineB64)
            }
        }
    }

    fun resolveCachedBlobFile(context: Context?, safePath: String): File? {
        if (context == null || !safePath.startsWith(BLOB_PREFIX)) return null
        val fileName = safePath.removePrefix(BLOB_PREFIX)
        if (fileName.isEmpty() || fileName.contains('/') || fileName.contains("..")) return null
        val blobDir = File(context.applicationContext.cacheDir, BLOB_DIR_NAME)
        val target = File(blobDir, fileName)
        val canonDir = runCatching { blobDir.canonicalPath }.getOrNull() ?: return null
        val canonTarget = runCatching { target.canonicalPath }.getOrNull() ?: return null
        return if (canonTarget.startsWith("$canonDir/") && target.exists() && target.isFile) target else null
    }

    fun pushImageUriAsync(context: Context, uri: Uri, mimeType: String, executor: Executor) {
        executor.execute {
            val bytes = readImageBytes(context, uri) ?: return@execute
            AndroidSynergyHub.publishLocalImageClipboard(context, bytes) { hash, devName ->
                buildImageClipboardPayload(context, bytes, mimeType, hash, devName)
            }
        }
    }

    fun tryPushImageClipAsync(context: Context, clip: ClipData?, executor: Executor): Boolean {
        val imgRef = findImageClipUri(context, clip) ?: return false
        pushImageUriAsync(context, imgRef.first, imgRef.second, executor)
        return true
    }

    private fun writeCachedBlob(context: Context, fileName: String, bytes: ByteArray): File? = runCatching {
        val blobDir = File(context.applicationContext.cacheDir, BLOB_DIR_NAME).apply { mkdirs() }
        val target = File(blobDir, fileName)
        target.writeBytes(bytes)
        val files = blobDir.listFiles()?.sortedByDescending { it.lastModified() }.orEmpty()
        if (files.size > MAX_CACHED_BLOBS) {
            files.drop(MAX_CACHED_BLOBS).forEach { runCatching { it.delete() } }
        }
        target
    }.getOrNull()
}