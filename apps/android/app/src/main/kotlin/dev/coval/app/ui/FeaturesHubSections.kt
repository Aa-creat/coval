package dev.coval.app.ui

import android.content.Context
import android.graphics.BitmapFactory
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.DeviceClipboardState
import dev.coval.app.service.RemoteVfsEntry
import dev.coval.app.vfs.CovalSafThumbnailHelper
import dev.coval.app.vfs.CvdtDataClientPool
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

@Composable
internal fun ClipboardHubSection(
    context: Context,
    items: List<DeviceClipboardState>,
    isExpandedScreen: Boolean,
    onSyncLocal: () -> Unit,
    onFeedback: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Icon(Icons.Rounded.ContentPaste, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Text("剪贴板", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                FilledTonalButton(onClick = onSyncLocal, shape = RoundedCornerShape(20.dp)) { Text("同步本机") }
            }
            if (items.isEmpty()) {
                Text("暂无剪贴板内容，在任意设备复制文本或图片即可显示。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                StaggeredMasonryGrid(
                    items = items,
                    columns = if (isExpandedScreen) 4 else 2,
                    estimateWeight = { rec -> if (rec.imageBytes != null) 160 else (55 + rec.preview.length).coerceAtMost(190) }
                ) { rec ->
                    ClipboardItemCard(
                        rec = rec,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { copyClipboardStateToSystem(context, scope, rec, onFeedback) }
                    )
                }
            }
        }
    }
}


@Composable
private fun ClipboardItemCard(rec: DeviceClipboardState, modifier: Modifier, onClick: () -> Unit) {
    val bmp = rememberAsyncClipboardBitmap(rec.imageBytes, targetWidth = 480)
    Surface(
        modifier = modifier.clickable(onClick = onClick),
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (bmp != null) {
                val ratio = if (bmp.height > 0) (bmp.width.toFloat() / bmp.height.toFloat()).coerceIn(0.45f, 2.5f) else 1.5f
                val imgMod = if (ratio < 1f) {
                    Modifier.height(150.dp).aspectRatio(ratio).clip(RoundedCornerShape(12.dp))
                } else {
                    Modifier.fillMaxWidth().heightIn(max = 150.dp).aspectRatio(ratio).clip(RoundedCornerShape(12.dp))
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
                    Image(
                        bitmap = bmp,
                        contentDescription = "剪贴板图片",
                        contentScale = ContentScale.Fit,
                        modifier = imgMod
                    )
                }
            } else {
                Text(rec.preview, style = MaterialTheme.typography.bodyMedium, maxLines = 5, overflow = TextOverflow.Ellipsis)
            }
            Text(
                text = "${rec.deviceName} · ${rec.timeText}",
                style = MaterialTheme.typography.labelSmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
internal fun GalleryHubSection(
    peerId: String?,
    peerName: String?,
    photos: List<RemoteVfsEntry>,
    loading: Boolean,
    onOpenFile: (RemoteVfsEntry) -> Unit,
    onViewAllPhotos: () -> Unit
) {
    Surface(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(28.dp), color = MaterialTheme.colorScheme.surfaceContainerLow) {
        Column(modifier = Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Icon(Icons.Rounded.PhotoLibrary, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Text("相册", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                if (peerName != null) {
                    FilledTonalButton(onClick = onViewAllPhotos, shape = RoundedCornerShape(20.dp)) { Text("查看所有照片", maxLines = 1, softWrap = false) }
                }
            }
            when {
                peerName == null || peerId == null -> Text("连接设备后自动展示远程相册最新照片。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                loading -> Text("正在加载远程相册...", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                photos.isEmpty() -> Text("未检测到远端相册照片，可点击右上角「查看所有照片」浏览。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                else -> {
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        photos.take(12).forEach { entry ->
                            RemotePhotoThumbCard(peerId = peerId, entry = entry, onClick = { onOpenFile(entry) })
                        }
                    }
                }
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
    var thumb by remember(peerId, entry.posixPath) { mutableStateOf<ImageBitmap?>(null) }
    LaunchedEffect(peerId, entry.posixPath) {
        thumb = withContext(Dispatchers.IO) {
            thumbDecodeSemaphore.acquire()
            try {
                val bytes = readRemoteImageForThumb(peerId, entry)
                if (bytes != null && bytes.isNotEmpty()) decodeSampledBitmap(bytes, 360)?.asImageBitmap() else null
            } finally {
                thumbDecodeSemaphore.release()
            }
        }
    }
    val ext = entry.name.substringAfterLast('.', "").uppercase().ifBlank { "IMG" }
    val img = thumb
    val previewHeight = if (fillWidth) 148.dp else 148.dp
    val imgWidth = if (img != null && img.height > 0) {
        (previewHeight * (img.width.toFloat() / img.height.toFloat())).coerceIn(84.dp, 240.dp)
    } else 124.dp
    val cardInnerWidth = maxOf(imgWidth, 126.dp)
    Surface(
        modifier = (if (fillWidth) modifier.fillMaxWidth() else modifier)
            .combinedClickable(onClick = onClick, onLongClick = onLongClick),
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

@Composable
internal fun RecentHubSection(
    peerName: String?,
    recentFiles: List<RemoteVfsEntry>,
    loading: Boolean,
    onOpenFile: (RemoteVfsEntry) -> Unit
) {
    Surface(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(28.dp), color = MaterialTheme.colorScheme.surfaceContainerLow) {
        Column(modifier = Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Icon(Icons.Rounded.History, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Text("最近", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                if (peerName != null) Text(peerName, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            when {
                peerName == null -> Text("连接设备后自动展示近期修改的文件。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                loading -> Text("正在扫描最近文件...", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                recentFiles.isEmpty() -> Text("暂无最近文件。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                else -> {
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        recentFiles.take(12).forEach { entry ->
                            val ext = entry.name.substringAfterLast('.', "").uppercase().ifBlank { "FILE" }
                            Surface(
                                modifier = Modifier.width(200.dp).heightIn(min = 104.dp).clickable { onOpenFile(entry) },
                                shape = RoundedCornerShape(16.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerHigh
                            ) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Icon(Icons.Rounded.Description, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(22.dp))
                                        Text(entry.name, style = MaterialTheme.typography.bodySmall, maxLines = 3, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                                    }
                                    Text("${formatHubBytes(entry.sizeBytes)} · $ext", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, softWrap = false)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
internal fun FilesHubSection(
    peerName: String?,
    folders: List<RemoteVfsEntry>,
    isExpandedScreen: Boolean,
    onOpenRoot: () -> Unit,
    onOpenFolder: (RemoteVfsEntry) -> Unit
) {
    Surface(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(28.dp), color = MaterialTheme.colorScheme.surfaceContainerLow) {
        Column(modifier = Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Icon(Icons.Rounded.Folder, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Text("文件", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                if (peerName != null) FilledTonalButton(onClick = onOpenRoot, shape = RoundedCornerShape(20.dp)) { Text("打开全部") }
            }
            if (peerName == null) {
                Text("连接设备后即可直接浏览和打开其根目录文件。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else if (folders.isEmpty()) {
                Text("点击「打开全部」在系统文件管理器中浏览「$peerName」。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                val cols = if (isExpandedScreen) 4 else 3
                folders.take(12).chunked(cols).forEach { rowDirs ->
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        rowDirs.forEach { d ->
                            Surface(
                                modifier = Modifier.weight(1f).clickable { onOpenFolder(d) },
                                shape = RoundedCornerShape(16.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerHigh
                            ) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Icon(Icons.Rounded.Folder, contentDescription = null, tint = MaterialTheme.colorScheme.tertiary, modifier = Modifier.size(30.dp))
                                    Text(d.name, style = MaterialTheme.typography.labelMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            }
                        }
                        repeat(cols - rowDirs.size) { Spacer(modifier = Modifier.weight(1f)) }
                    }
                }
            }
        }
    }
}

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
        if (head != null) {
            CovalSafThumbnailHelper.extractEmbeddedJpegFromExif(head)?.takeIf { it.isNotEmpty() }?.let { return@runCatching it }
            out.write(head)
            offset += head.size
        }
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

internal fun decodeSampledBitmap(bytes: ByteArray, targetWidth: Int): android.graphics.Bitmap? = runCatching {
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
