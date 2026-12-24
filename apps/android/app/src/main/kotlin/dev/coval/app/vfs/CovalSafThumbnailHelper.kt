package dev.coval.app.vfs

import android.content.Context
import android.content.res.AssetFileDescriptor
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Point
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import dev.coval.app.service.AndroidSynergyHub
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.security.MessageDigest

/**
 * Generates and caches native SAF thumbnails for remote image files so Android's
 * system Files app renders real previews without downloading full originals repeatedly.
 */
internal object CovalSafThumbnailHelper {
    private const val MAX_IMAGE_BYTES = 12L * 1024L * 1024L
    private const val MAX_CACHE_FILES = 96

    fun openThumbnail(
        context: Context?,
        peerId: String,
        posixPath: String,
        sizeHint: Point?,
        signal: CancellationSignal?
    ): AssetFileDescriptor {
        val ctx = context ?: throw FileNotFoundException("No context")
        if (signal?.isCanceled == true) throw FileNotFoundException("Cancelled")
        val targetW = (sizeHint?.x ?: 320).coerceIn(96, 640)
        val targetH = (sizeHint?.y ?: 320).coerceIn(96, 640)
        val cachedMeta = AndroidSynergyHub.getCachedVfsEntry(peerId, posixPath)
        val mtime = cachedMeta?.modifiedMs ?: 0L
        val cacheDir = File(ctx.cacheDir, "saf-thumbs").apply { mkdirs() }
        val key = sha16("$peerId:$posixPath:$mtime:${maxOf(targetW, targetH)}")
        val thumbFile = File(cacheDir, "$key.jpg")
        if (thumbFile.exists() && thumbFile.length() > 0L) {
            thumbFile.setLastModified(System.currentTimeMillis())
            val pfd = ParcelFileDescriptor.open(thumbFile, ParcelFileDescriptor.MODE_READ_ONLY)
            return AssetFileDescriptor(pfd, 0L, AssetFileDescriptor.UNKNOWN_LENGTH)
        }

        val knownSize = cachedMeta?.sizeBytes?.takeIf { it > 0L }
            ?: AndroidSynergyHub.requestRemoteVfsStatBlocking(peerId, posixPath)?.sizeBytes
            ?: MAX_IMAGE_BYTES
        val raw = readRemoteImageBytes(peerId, posixPath, knownSize, mtime, signal)
            ?: throw FileNotFoundException("Failed to read remote image")
        val bmp = decodeSampled(raw, targetW, targetH)
            ?: throw FileNotFoundException("Failed to decode thumbnail")
        try {
            val tmp = File(cacheDir, "$key.tmp")
            FileOutputStream(tmp).use { out -> bmp.compress(Bitmap.CompressFormat.JPEG, 82, out) }
            if (!tmp.renameTo(thumbFile)) {
                tmp.copyTo(thumbFile, overwrite = true)
                tmp.delete()
            }
            pruneCache(cacheDir)
        } finally {
            bmp.recycle()
        }
        val pfd = ParcelFileDescriptor.open(thumbFile, ParcelFileDescriptor.MODE_READ_ONLY)
        return AssetFileDescriptor(pfd, 0L, AssetFileDescriptor.UNKNOWN_LENGTH)
    }

    private fun readRemoteImageBytes(
        peerId: String,
        posixPath: String,
        knownSize: Long,
        mtimeMs: Long,
        signal: CancellationSignal?
    ): ByteArray? = runCatching {
        val limit = knownSize.coerceIn(1L, MAX_IMAGE_BYTES).toInt()
        val out = ByteArrayOutputStream(minOf(limit, 256 * 1024))
        var offset = 0L
        val useCvdt = CvdtDataClientPool.hasEndpoint(peerId)
        while (offset < limit) {
            if (signal?.isCanceled == true) return null
            val want = minOf(512 * 1024, (limit - offset).toInt())
            if (useCvdt) {
                val res = CvdtDataClientPool.readBlocking(peerId, posixPath, offset, want, knownSize, mtimeMs, priority = 60)
                if (!res.ok || res.data.isEmpty()) break
                out.write(res.data)
                offset += res.data.size
                if (res.eof) break
            } else {
                val chunk = AndroidSynergyHub.requestRemoteVfsReadBlocking(peerId, posixPath, offset, want) ?: break
                if (!chunk.ok || chunk.data.isEmpty()) break
                out.write(chunk.data)
                offset += chunk.data.size
                if (chunk.eof) break
            }
        }
        out.toByteArray().takeIf { it.isNotEmpty() }
    }.getOrNull()

    private fun decodeSampled(bytes: ByteArray, reqW: Int, reqH: Int): Bitmap? = runCatching {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        var sample = 1
        while ((bounds.outWidth / (sample * 2)) >= reqW && (bounds.outHeight / (sample * 2)) >= reqH) {
            sample *= 2
        }
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
    }.getOrNull()

    private fun pruneCache(dir: File) {
        runCatching {
            val files = dir.listFiles()?.filter { it.isFile } ?: return
            if (files.size <= MAX_CACHE_FILES) return
            files.sortedBy { it.lastModified() }.take(files.size - MAX_CACHE_FILES).forEach { it.delete() }
        }
    }

    private fun sha16(text: String): String =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
            .take(8).joinToString("") { "%02x".format(it) }
}
