package dev.coval.app.ui

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.RemoteVfsEntry
import dev.coval.app.vfs.CovalSafThumbnailHelper
import dev.coval.app.vfs.CvdtDataClientPool
import dev.coval.app.vfs.GalleryThumbDiskCache
import java.io.ByteArrayOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Semaphore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private val thumbDecodeSemaphore = Semaphore(2)

@Composable
internal fun <T> StaggeredMasonryGrid(
    items: List<T>,
    columns: Int,
    modifier: Modifier = Modifier,
    spacing: androidx.compose.ui.unit.Dp = 10.dp,
    estimateWeight: (T) -> Int = { 100 },
    itemContent: @Composable (T) -> Unit
) {
    val colCount = columns.coerceAtLeast(1)
    val buckets = remember(items, colCount) {
        val cols = List(colCount) { ArrayList<T>() }
        val heights = IntArray(colCount)
        items.forEach { item ->
            var minIdx = 0
            for (i in 1 until colCount) {
                if (heights[i] < heights[minIdx]) minIdx = i
            }
            cols[minIdx].add(item)
            heights[minIdx] += estimateWeight(item).coerceAtLeast(40)
        }
        cols
    }
    Row(modifier = modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(spacing)) {
        buckets.forEach { colItems ->
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(spacing)) {
                colItems.forEach { item -> itemContent(item) }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
internal fun RemotePhotoThumbCard(
    peerId: String,
    entry: RemoteVfsEntry,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    fillWidth: Boolean = false,
    onLongClick: (() -> Unit)? = null
) {
    val context = LocalContext.current
    var thumb by remember(peerId, entry.posixPath, entry.sizeBytes, entry.modifiedMs) { mutableStateOf<ImageBitmap?>(null) }
    LaunchedEffect(peerId, entry.posixPath, entry.sizeBytes, entry.modifiedMs) {
        thumb = withContext(Dispatchers.IO) {
            val diskCache = GalleryThumbDiskCache.forContext(context)
            diskCache.get(peerId, entry.posixPath, entry.sizeBytes, entry.modifiedMs)?.let { cached ->
                decodeSampledBitmap(cached, 360)?.asImageBitmap()?.let { return@withContext it }
            }
            thumbDecodeSemaphore.acquire()
            try {
                val bytes = readRemoteImageForThumb(peerId, entry)
                if (bytes != null && bytes.isNotEmpty()) {
                    val bmp = decodeSampledBitmap(bytes, 360)
                    if (bmp != null) {
                        encodeThumbJpeg(bmp)?.let { encoded ->
                            diskCache.put(peerId, entry.posixPath, entry.sizeBytes, entry.modifiedMs, encoded)
                        }
                        bmp.asImageBitmap()
                    } else null
                } else null
            } finally {
                thumbDecodeSemaphore.release()
            }
        }
    }
    val ext = entry.name.substringAfterLast('.', "").uppercase().ifBlank { "IMG" }
    val img = thumb
    val previewHeight = 148.dp
    val imgWidth = if (img != null && img.height > 0) {
        (previewHeight * (img.width.toFloat() / img.height.toFloat())).coerceIn(84.dp, 240.dp)
    } else 124.dp
    val cardInnerWidth = maxOf(imgWidth, 126.dp)
    Surface(
        modifier = (if (fillWidth) modifier.fillMaxWidth() else modifier)
            .combinedClickable(
                role = Role.Button,
                onClickLabel = "打开照片 ${entry.name}",
                onLongClickLabel = if (onLongClick != null) "更多操作 ${entry.name}" else null,
                onClick = onClick,
                onLongClick = onLongClick
            ),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        Column(
            modifier = (if (fillWidth) Modifier.fillMaxWidth() else Modifier.width(cardInnerWidth + 16.dp)).padding(8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            if (img != null) {
                Image(
                    bitmap = img,
                    contentDescription = entry.name,
                    contentScale = ContentScale.Fit,
                    modifier = if (fillWidth) Modifier.height(previewHeight).fillMaxWidth().clip(RoundedCornerShape(10.dp))
                    else Modifier.height(previewHeight).width(imgWidth).clip(RoundedCornerShape(10.dp))
                )
            } else {
                Column(
                    modifier = if (fillWidth) Modifier.height(previewHeight).fillMaxWidth() else Modifier.height(previewHeight).width(imgWidth),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Icon(Icons.Rounded.PhotoLibrary, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(32.dp))
                }
            }
            Text(
                text = "${formatHubBytes(entry.sizeBytes)} · $ext",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                softWrap = false
            )
            if (entry.modifiedMs > 0L) {
                Text(
                    text = formatHubTime(entry.modifiedMs),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.72f),
                    maxLines = 1,
                    softWrap = false
                )
            }
        }
    }
}

private fun encodeThumbJpeg(bitmap: Bitmap): ByteArray? = runCatching {
    ByteArrayOutputStream(16 * 1024).use { out ->
        if (bitmap.compress(Bitmap.CompressFormat.JPEG, 82, out)) out.toByteArray() else null
    }
}.getOrNull()

private fun readRemoteImageForThumb(peerId: String, entry: RemoteVfsEntry): ByteArray? = runCatching {
    val limit = minOf(entry.sizeBytes.coerceAtLeast(1L), 12L * 1024L * 1024L).toInt()
    val ext = entry.name.substringAfterLast('.', "").lowercase()
    val out = ByteArrayOutputStream(minOf(limit, 512 * 1024))
    var offset = 0L
    val useCvdt = CvdtDataClientPool.hasEndpoint(peerId)
    if ((ext == "jpg" || ext == "jpeg") && limit > 65_536) {
        val head = if (useCvdt) {
            CvdtDataClientPool.readBlocking(peerId, entry.posixPath, 0L, 65_536, entry.sizeBytes, entry.modifiedMs, priority = 50)
                .takeIf { it.ok && it.data.isNotEmpty() }?.data
        } else {
            AndroidSynergyHub.requestRemoteVfsReadBlocking(peerId, entry.posixPath, 0L, 65_536)
                ?.takeIf { it.ok && it.data.isNotEmpty() }?.data
        }
        if (head == null) return@runCatching null
        CovalSafThumbnailHelper.extractEmbeddedJpegFromExif(head)?.takeIf { it.isNotEmpty() }?.let { return@runCatching it }
        out.write(head)
        offset += head.size
    }
    while (offset < limit) {
        val want = minOf(512 * 1024, (limit - offset).toInt())
        if (useCvdt) {
            val res = CvdtDataClientPool.readBlocking(peerId, entry.posixPath, offset, want, entry.sizeBytes, entry.modifiedMs, priority = 50)
            if (!res.ok || res.data.isEmpty()) break
            out.write(res.data)
            offset += res.data.size
            if (res.eof) break
        } else {
            val chunk = AndroidSynergyHub.requestRemoteVfsReadBlocking(peerId, entry.posixPath, offset, want) ?: break
            if (!chunk.ok || chunk.data.isEmpty()) break
            out.write(chunk.data)
            offset += chunk.data.size
            if (chunk.eof) break
        }
    }
    out.toByteArray()
}.getOrNull()

@Composable
internal fun rememberAsyncClipboardBitmap(bytes: ByteArray?, targetWidth: Int): ImageBitmap? {
    var bmp by remember(bytes, targetWidth) { mutableStateOf<ImageBitmap?>(null) }
    LaunchedEffect(bytes, targetWidth) {
        bmp = if (bytes != null && bytes.isNotEmpty()) {
            withContext(Dispatchers.IO) { decodeSampledBitmap(bytes, targetWidth)?.asImageBitmap() }
        } else null
    }
    return bmp
}

internal fun decodeSampledBitmap(bytes: ByteArray, targetWidth: Int): Bitmap? = runCatching {
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
    var sample = 1
    if (bounds.outWidth > targetWidth) {
        while ((bounds.outWidth / (sample * 2)) >= targetWidth) sample *= 2
    }
    val opts = BitmapFactory.Options().apply { inSampleSize = sample }
    BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
}.getOrNull()

private fun formatHubTime(ms: Long): String =
    SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault()).format(Date(ms))

private fun formatHubBytes(bytes: Long): String = when {
    bytes >= 1024L * 1024 * 1024 -> String.format("%.1f GB", bytes / (1024.0 * 1024 * 1024))
    bytes >= 1024L * 1024 -> String.format("%.1f MB", bytes / (1024.0 * 1024))
    bytes >= 1024L -> "${bytes / 1024} KB"
    else -> "$bytes B"
}
