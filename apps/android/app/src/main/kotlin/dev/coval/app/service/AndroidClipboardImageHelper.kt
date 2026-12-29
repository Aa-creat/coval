package dev.coval.app.service

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import android.util.Base64
import android.util.Log
import androidx.core.content.FileProvider
import dev.coval.app.ime.CovalGboardBridgeContract
import dev.coval.app.ime.CovalGboardBridgeService
import dev.coval.app.vfs.CvdtDataClientPool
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
        val extras = clip.description?.extras
        if (extras?.containsKey(CovalGboardBridgeContract.EXTRA_COVAL_ORIGIN_SEQ) == true) return null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            extras?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false) == true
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

    fun readRemoteBlobBlocking(peerId: String, blobPath: String, blobSize: Long): ByteArray? {
        val limit = blobSize.coerceIn(1L, MAX_CLIPBOARD_IMAGE_BYTES)
        val out = ByteArrayOutputStream()
        var off = 0L
        var useVfsFallback = !CvdtDataClientPool.hasEndpoint(peerId)
        while (off < limit) {
            val want = minOf(512 * 1024, (limit - off).toInt())
            if (!useVfsFallback) {
                val res = CvdtDataClientPool.readBlocking(peerId, blobPath, off, want, limit, 0L, priority = 20)
                if (res.ok && res.data.isNotEmpty()) {
                    out.write(res.data)
                    off += res.data.size
                    if (res.eof) break
                    continue
                }
                useVfsFallback = true
            }
            val vfs = AndroidSynergyHub.requestRemoteVfsReadBlocking(peerId, blobPath, off, want)
            if (vfs == null || !vfs.ok || vfs.data.isEmpty()) break
            out.write(vfs.data)
            off += vfs.data.size
            if (vfs.eof) break
        }
        return out.toByteArray().takeIf { it.isNotEmpty() }
    }

    fun writeRemoteImageToSystemClipboard(
        context: Context,
        bytes: ByteArray,
        mimeType: String,
        hash: String,
        clipSeq: Long
    ): Boolean = runCatching {
        val ext = extensionForMime(mimeType)
        val file = writeCachedBlob(context, "${hash.take(16)}.$ext", bytes) ?: return@runCatching false
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.clipfileprovider", file)
        val clientPkg = CovalGboardBridgeService.connectedClientPkg
        if (clientPkg.isNotBlank()) {
            runCatching { context.grantUriPermission(clientPkg, uri, Intent.FLAG_GRANT_READ_URI_PERMISSION) }
        }
        val safeMime = if (mimeType.startsWith("image/", ignoreCase = true)) mimeType else "image/png"
        val desc = ClipDescription("Coval", arrayOf(safeMime)).apply {
            extras = PersistableBundle().apply {
                putLong(CovalGboardBridgeContract.EXTRA_COVAL_ORIGIN_SEQ, clipSeq)
            }
        }
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return@runCatching false
        cm.setPrimaryClip(ClipData(desc, ClipData.Item(uri)))
        Log.i("CovalClip", "writeRemoteImageToSystemClipboard ok bytes=${bytes.size} uri=$uri granted=$clientPkg")
        true
    }.onFailure {
        Log.w("CovalClip", "writeRemoteImageToSystemClipboard failed: ${it.message}")
    }.getOrDefault(false)

    private fun extensionForMime(mimeType: String): String = when {
        mimeType.contains("jpeg", true) || mimeType.contains("jpg", true) -> "jpg"
        mimeType.contains("webp", true) -> "webp"
        mimeType.contains("gif", true) -> "gif"
        else -> "png"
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