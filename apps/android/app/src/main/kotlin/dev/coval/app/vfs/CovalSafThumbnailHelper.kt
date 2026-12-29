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
        // Fast path: 64 KiB light head read to extract embedded EXIF JPEG thumbnail without full download.
        // If embedded thumbnail is absent or corrupted/undecodable, fall back to full remote image read.
        val bmp = tryReadEmbeddedExifThumbnail(peerId, posixPath, knownSize, mtime, signal)
            ?.let { decodeSampled(it, targetW, targetH) }
            ?: readRemoteImageBytes(peerId, posixPath, knownSize, mtime, signal)
                ?.let { decodeSampled(it, targetW, targetH) }
            ?: throw FileNotFoundException("Failed to decode thumbnail")
        val tmp = File(cacheDir, "$key.${java.util.UUID.randomUUID()}.tmp")
        try {
            FileOutputStream(tmp).use { out -> bmp.compress(Bitmap.CompressFormat.JPEG, 82, out) }
            if (!tmp.renameTo(thumbFile)) {
                tmp.copyTo(thumbFile, overwrite = true)
                tmp.delete()
            }
            pruneCache(cacheDir)
        } finally {
            if (tmp.exists()) runCatching { tmp.delete() }
            bmp.recycle()
        }
        val pfd = ParcelFileDescriptor.open(thumbFile, ParcelFileDescriptor.MODE_READ_ONLY)
        return AssetFileDescriptor(pfd, 0L, AssetFileDescriptor.UNKNOWN_LENGTH)
    }

    private fun tryReadEmbeddedExifThumbnail(
        peerId: String,
        posixPath: String,
        knownSize: Long,
        mtimeMs: Long,
        signal: CancellationSignal?
    ): ByteArray? = runCatching {
        if (signal?.isCanceled == true || !posixPath.endsWith(".jpg", ignoreCase = true) && !posixPath.endsWith(".jpeg", ignoreCase = true)) {
            return null
        }
        val want = minOf(65_536L, knownSize.coerceAtLeast(1L)).toInt()
        val head = if (CvdtDataClientPool.hasEndpoint(peerId)) {
            CvdtDataClientPool.readBlocking(peerId, posixPath, 0L, want, knownSize, mtimeMs, priority = 20)
                .takeIf { it.ok && it.data.size >= 32 }?.data
        } else {
            AndroidSynergyHub.requestRemoteVfsReadBlocking(peerId, posixPath, 0L, want)
                ?.takeIf { it.ok && it.data.size >= 32 }?.data
        } ?: return null
        extractEmbeddedJpegFromExif(head)
    }.getOrNull()

    internal fun extractEmbeddedJpegFromExif(head: ByteArray): ByteArray? {
        if (head.size < 32 || (head[0].toInt() and 0xFF) != 0xFF || (head[1].toInt() and 0xFF) != 0xD8) return null
        var pos = 2
        while (pos + 4 <= head.size) {
            if ((head[pos].toInt() and 0xFF) != 0xFF) return null
            while (pos < head.size && (head[pos].toInt() and 0xFF) == 0xFF) pos++
            if (pos >= head.size) return null
            val marker = head[pos++].toInt() and 0xFF
            if (marker == 0xD9 || marker == 0xDA) return null
            if (marker in 0xD0..0xD8 || marker == 0x01) continue
            if (pos + 2 > head.size) return null
            val segLen = ((head[pos].toInt() and 0xFF) shl 8) or (head[pos + 1].toInt() and 0xFF)
            if (segLen < 2 || pos + segLen > head.size) return null
            if (marker == 0xE1 && segLen >= 16) {
                val base = pos + 2
                if (head[base] == 'E'.code.toByte() && head[base + 1] == 'x'.code.toByte() &&
                    head[base + 2] == 'i'.code.toByte() && head[base + 3] == 'f'.code.toByte() &&
                    head[base + 4].toInt() == 0 && head[base + 5].toInt() == 0
                ) {
                    val tiff = base + 6
                    val tiffLen = segLen - 8
                    if (tiffLen >= 8) {
                        val le = head[tiff] == 'I'.code.toByte() && head[tiff + 1] == 'I'.code.toByte()
                        val be = head[tiff] == 'M'.code.toByte() && head[tiff + 1] == 'M'.code.toByte()
                        if (le || be) {
                            fun u16(o: Int): Int = if (le) ((head[o].toInt() and 0xFF) or ((head[o + 1].toInt() and 0xFF) shl 8))
                            else (((head[o].toInt() and 0xFF) shl 8) or (head[o + 1].toInt() and 0xFF))
                            fun u32(o: Int): Long = if (le) ((u16(o).toLong()) or (u16(o + 2).toLong() shl 16))
                            else ((u16(o).toLong() shl 16) or u16(o + 2).toLong())
                            val ifd0 = u32(tiff + 4).toInt()
                            if (ifd0 in 8..(tiffLen - 2)) {
                                val c0 = u16(tiff + ifd0)
                                val nextPos = ifd0 + 2 + c0 * 12
                                if (nextPos in 0..(tiffLen - 4)) {
                                    val ifd1 = u32(tiff + nextPos).toInt()
                                    if (ifd1 in 8..(tiffLen - 2)) {
                                        val c1 = u16(tiff + ifd1)
                                        var tOff = 0L
                                        var tLen = 0L
                                        for (i in 0 until c1) {
                                            val eo = tiff + ifd1 + 2 + i * 12
                                            if (eo + 12 > tiff + tiffLen) break
                                            val tag = u16(eo)
                                            val type = u16(eo + 2)
                                            if (tag == 0x0201) tOff = if (type == 3) u16(eo + 8).toLong() else u32(eo + 8)
                                            if (tag == 0x0202) tLen = if (type == 3) u16(eo + 8).toLong() else u32(eo + 8)
                                        }
                                        if (tOff >= 8L && tLen >= 4L && tOff + tLen <= tiffLen.toLong()) {
                                            val start = tiff + tOff.toInt()
                                            val end = start + tLen.toInt()
                                            if ((head[start].toInt() and 0xFF) == 0xFF &&
                                                (head[start + 1].toInt() and 0xFF) == 0xD8 &&
                                                (head[end - 2].toInt() and 0xFF) == 0xFF &&
                                                (head[end - 1].toInt() and 0xFF) == 0xD9
                                            ) {
                                                return head.copyOfRange(start, end)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            pos += segLen
        }
        return null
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
