package dev.coval.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.DeviceClipboardState
import dev.coval.app.service.RemoteVfsEntry
import dev.coval.app.vfs.CvdtDataClientPool
import java.io.ByteArrayOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Semaphore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private val thumbDecodeSemaphore = Semaphore(2)

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ClipboardHubSection(
    context: Context,
    items: List<DeviceClipboardState>,
    isExpandedScreen: Boolean,
    onSyncLocal: () -> Unit,
    onFeedback: (String) -> Unit
) {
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
            } else if (isExpandedScreen) {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    items.forEach { rec ->
                        ClipboardItemCard(
                            rec = rec,
                            modifier = Modifier.widthIn(min = 112.dp, max = 260.dp),
                            onClick = { handleClipboardCardClick(context, rec, onFeedback) }
                        )
                    }
                }
            } else {
                Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    items.chunked(2).forEach { rowItems ->
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            rowItems.forEach { rec ->
                                ClipboardItemCard(
                                    rec = rec,
                                    modifier = Modifier.weight(1f),
                                    onClick = { handleClipboardCardClick(context, rec, onFeedback) }
                                )
                            }
                            if (rowItems.size == 1) Spacer(modifier = Modifier.weight(1f))
                        }
                    }
                }
            }
        }
    }
}

private fun handleClipboardCardClick(context: Context, rec: DeviceClipboardState, onFeedback: (String) -> Unit) {
    if (rec.imageBytes == null) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        cm?.setPrimaryClip(ClipData.newPlainText("Coval", rec.fullText))
        onFeedback("已复制「${rec.deviceName}」的剪贴板内容")
    } else {
        onFeedback("已选中「${rec.deviceName}」的图片剪贴板")
    }
}

@Composable
private fun ClipboardItemCard(rec: DeviceClipboardState, modifier: Modifier, onClick: () -> Unit) {
    val bmp = remember(rec.deviceKey) {
        rec.imageBytes?.let { runCatching { BitmapFactory.decodeByteArray(it, 0, it.size)?.asImageBitmap() }.getOrNull() }
    }
    Surface(
        modifier = modifier.clickable(onClick = onClick),
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (bmp != null) {
                Image(
                    bitmap = bmp,
                    contentDescription = "剪贴板图片",
                    contentScale = ContentScale.Crop,
                    modifier = Modifier.fillMaxWidth().height(92.dp).clip(RoundedCornerShape(12.dp))
                )
            } else {
                Text(rec.preview, style = MaterialTheme.typography.bodyMedium, maxLines = 4, overflow = TextOverflow.Ellipsis)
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

@Composable
internal fun AllPhotosGalleryPage(
    peerId: String,
    peerName: String,
    photos: List<RemoteVfsEntry>,
    isExpandedScreen: Boolean,
    onBack: () -> Unit,
    onOpenFile: (RemoteVfsEntry) -> Unit
) {
    Column(
        modifier = Modifier.fillMaxSize().padding(horizontal = if (isExpandedScreen) 28.dp else 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            FilledTonalButton(onClick = onBack, shape = RoundedCornerShape(20.dp)) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "返回", modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(4.dp))
                Text("返回")
            }
            Column(modifier = Modifier.weight(1f)) {
                Text("相册 · $peerName", style = MaterialTheme.typography.titleLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text("按时间新 → 旧共 ${photos.size} 张", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (photos.isEmpty()) {
            Text("暂无照片", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        } else {
            LazyVerticalGrid(
                columns = GridCells.Adaptive(minSize = if (isExpandedScreen) 180.dp else 156.dp),
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(bottom = 84.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                items(photos, key = { it.posixPath }) { entry ->
                    RemotePhotoThumbCard(peerId = peerId, entry = entry, onClick = { onOpenFile(entry) }, fillWidth = true)
                }
            }
        }
    }
}

@Composable
private fun RemotePhotoThumbCard(
    peerId: String,
    entry: RemoteVfsEntry,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    fillWidth: Boolean = false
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
    val previewHeight = if (fillWidth) 148.dp else 128.dp
    val imgWidth = if (img != null && img.height > 0) {
        (previewHeight * (img.width.toFloat() / img.height.toFloat())).coerceIn(58.dp, 224.dp)
    } else 112.dp
    Surface(
        modifier = (if (fillWidth) modifier else modifier.widthIn(min = 118.dp, max = 244.dp)).clickable(onClick = onClick),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        Column(
            modifier = Modifier.padding(10.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(6.dp)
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
                Column(modifier = Modifier.height(previewHeight).width(100.dp), verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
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
                                    Icon(Icons.Rounded.Folder, contentDescription = null, tint = Color(0xFFF4B42A), modifier = Modifier.size(30.dp))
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
    val out = ByteArrayOutputStream(minOf(limit, 512 * 1024))
    var offset = 0L
    val useCvdt = CvdtDataClientPool.hasEndpoint(peerId)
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

private fun decodeSampledBitmap(bytes: ByteArray, targetWidth: Int): android.graphics.Bitmap? = runCatching {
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
    SimpleDateFormat("yy-MM-dd HH:mm", Locale.getDefault()).format(Date(ms))

private fun formatHubBytes(bytes: Long): String = when {
    bytes >= 1024L * 1024 * 1024 -> String.format("%.1f GB", bytes / (1024.0 * 1024 * 1024))
    bytes >= 1024L * 1024 -> String.format("%.1f MB", bytes / (1024.0 * 1024))
    bytes >= 1024L -> "${bytes / 1024} KB"
    else -> "$bytes B"
}
