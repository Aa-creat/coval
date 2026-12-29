package dev.coval.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.BitmapFactory
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.OpenInFull
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import dev.coval.app.security.TrustedPeer
import dev.coval.app.service.AndroidClipboardImageHelper
import dev.coval.app.service.DeviceClipboardState
import dev.coval.app.service.RemoteVfsEntry
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun ClipboardStripCard(
    context: Context,
    items: List<DeviceClipboardState>,
    isExpandedScreen: Boolean,
    onSyncLocal: () -> Unit,
    onExpandOverlay: () -> Unit,
    onFeedback: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(26.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Rounded.ContentPaste, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Text("剪贴板", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                FilledTonalButton(onClick = onSyncLocal, shape = RoundedCornerShape(18.dp)) { Text("同步本机") }
                FilledTonalButton(onClick = onExpandOverlay, shape = RoundedCornerShape(18.dp)) {
                    Icon(Icons.Rounded.OpenInFull, contentDescription = "展开", modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("展开")
                }
            }
            if (items.isEmpty()) {
                Text("暂无剪贴板内容，复制文本或截图即可自动同步。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    val cardWidth = if (isExpandedScreen) 232.dp else 168.dp
                    val cardHeight = if (isExpandedScreen) 128.dp else 102.dp
                    items.take(12).forEach { item ->
                        ClipboardStripTile(
                            context = context,
                            item = item,
                            width = cardWidth,
                            height = cardHeight,
                            scope = scope,
                            onFeedback = onFeedback
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ClipboardStripTile(
    context: Context,
    item: DeviceClipboardState,
    width: androidx.compose.ui.unit.Dp,
    height: androidx.compose.ui.unit.Dp,
    scope: CoroutineScope,
    onFeedback: (String) -> Unit
) {
    val bmp = remember(item.imageBytes) {
        item.imageBytes?.let { bytes -> runCatching { BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap() }.getOrNull() }
    }
    Surface(
        modifier = Modifier
            .width(width)
            .height(height)
            .clickable { copyClipboardStateToSystem(context, scope, item, onFeedback) },
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        if (bmp != null) {
            Image(
                bitmap = bmp,
                contentDescription = item.deviceName,
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize().clip(RoundedCornerShape(18.dp))
            )
        } else {
            Column(
                modifier = Modifier.fillMaxSize().padding(12.dp),
                verticalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = item.preview.ifBlank { "（空内容）" },
                    style = MaterialTheme.typography.bodySmall,
                    maxLines = 4,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${item.deviceName} · ${item.timeText}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
internal fun ClipboardExpandedOverlayDialog(
    context: Context,
    items: List<DeviceClipboardState>,
    isExpandedScreen: Boolean,
    onDismiss: () -> Unit,
    onFeedback: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth(if (isExpandedScreen) 0.88f else 0.96f)
                .widthIn(max = 1080.dp)
                .heightIn(max = 720.dp),
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            tonalElevation = 6.dp
        ) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.ContentPaste, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(8.dp))
                    Text("剪贴板（${items.size} 条）", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                    IconButton(onClick = onDismiss) { Icon(Icons.Rounded.Close, contentDescription = "关闭") }
                }
                BoxWithConstraints(modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
                    // Phone: 3 columns; Tablet / large screen: adaptive wide columns with large image previews
                    val cols = if (!isExpandedScreen) 3 else (maxWidth.value / 240f).toInt().coerceIn(3, 5)
                    StaggeredMasonryGrid(
                        items = items,
                        columns = cols,
                        spacing = 10.dp,
                        estimateWeight = { c -> if (c.imageBytes != null) 160 else (70 + c.preview.length.coerceAtMost(140)) }
                    ) { item ->
                        ClipboardOverlayTile(context, scope, item, isExpandedScreen, onFeedback)
                    }
                }
            }
        }
    }
}

@Composable
private fun ClipboardOverlayTile(
    context: Context,
    scope: CoroutineScope,
    item: DeviceClipboardState,
    isExpandedScreen: Boolean,
    onFeedback: (String) -> Unit
) {
    val bmp = remember(item.imageBytes) {
        item.imageBytes?.let { bytes -> runCatching { BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap() }.getOrNull() }
    }
    Surface(
        modifier = Modifier.fillMaxWidth().clickable { copyClipboardStateToSystem(context, scope, item, onFeedback) },
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            if (bmp != null) {
                val ratio = (bmp.width.toFloat() / bmp.height.coerceAtLeast(1).toFloat()).coerceIn(0.6f, 2.2f)
                Image(
                    bitmap = bmp,
                    contentDescription = item.deviceName,
                    contentScale = ContentScale.Fit,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = if (isExpandedScreen) 210.dp else 130.dp)
                        .aspectRatio(ratio)
                        .clip(RoundedCornerShape(10.dp))
                )
            } else {
                Text(
                    text = item.preview.ifBlank { "（空内容）" },
                    style = MaterialTheme.typography.bodySmall,
                    maxLines = if (isExpandedScreen) 6 else 4,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Text(
                text = "${item.deviceName} · ${item.timeText}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
internal fun RecentFilesOverlayDialog(
    context: Context,
    peerId: String?,
    peerName: String?,
    recentFiles: List<RemoteVfsEntry>,
    onDismiss: () -> Unit,
    onOpenFile: (RemoteVfsEntry) -> Unit
) {
    val timeFmt = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()) }
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        // Must capture LocalView INSIDE Dialog so startDragAndDrop targets the Dialog's own window!
        val dialogView = LocalView.current
        Surface(
            modifier = Modifier.fillMaxWidth(0.92f).widthIn(max = 720.dp).heightIn(max = 660.dp),
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            tonalElevation = 6.dp
        ) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.History, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(8.dp))
                    Text("最近文件 · ${peerName ?: "未连接"}", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    IconButton(onClick = onDismiss) { Icon(Icons.Rounded.Close, contentDescription = "关闭") }
                }
                Text("点击打开，按住可拖动文件到其他应用", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (recentFiles.isEmpty()) {
                    Text("暂无最近文件", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    BoxWithConstraints(modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
                        val cols = (maxWidth.value / 168f).toInt().coerceAtLeast(2)
                        val rows = recentFiles.chunked(cols)
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            rows.forEach { rowEntries ->
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    rowEntries.forEach { entry ->
                                        val ext = entry.name.substringAfterLast('.', "").uppercase().ifBlank { "FILE" }
                                        val time = if (entry.modifiedMs > 0) timeFmt.format(Date(entry.modifiedMs)) else ""
                                        Surface(
                                            modifier = Modifier
                                                .weight(1f)
                                                .height(132.dp)
                                                .combinedClickable(
                                                    onClick = { onOpenFile(entry) },
                                                    onLongClick = { startCovalFileDragOut(dialogView, context, peerId, entry) }
                                                ),
                                            shape = RoundedCornerShape(18.dp),
                                            color = MaterialTheme.colorScheme.surfaceContainerHigh
                                        ) {
                                            Column(
                                                modifier = Modifier.fillMaxSize().padding(12.dp),
                                                verticalArrangement = Arrangement.SpaceBetween
                                            ) {
                                                Icon(Icons.Rounded.Description, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(24.dp))
                                                Text(entry.name, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                                Column {
                                                    Text(ext, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary, maxLines = 1)
                                                    if (time.isNotEmpty()) Text(time, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                                                }
                                            }
                                        }
                                    }
                                    repeat(cols - rowEntries.size) { Spacer(Modifier.weight(1f)) }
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
internal fun FilesOverlayDialog(
    peerName: String?,
    folders: List<RemoteVfsEntry>,
    onDismiss: () -> Unit,
    onOpenRoot: () -> Unit,
    onOpenFolder: (RemoteVfsEntry) -> Unit
) {
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(
            modifier = Modifier.fillMaxWidth(0.92f).widthIn(max = 880.dp).heightIn(max = 660.dp),
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            tonalElevation = 6.dp
        ) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Folder, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Text("文件 · ${peerName ?: "未连接"}", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    FilledTonalButton(onClick = onOpenRoot, shape = RoundedCornerShape(18.dp)) { Text("系统文件") }
                    IconButton(onClick = onDismiss) { Icon(Icons.Rounded.Close, contentDescription = "关闭") }
                }
                if (folders.isEmpty()) {
                    Text("暂无可浏览的目录", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    BoxWithConstraints(modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
                        val cols = (maxWidth.value / 172f).toInt().coerceAtLeast(2)
                        val rows = folders.chunked(cols)
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            rows.forEach { rowDirs ->
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    rowDirs.forEach { folder ->
                                        Surface(
                                            modifier = Modifier.weight(1f).clickable { onOpenFolder(folder) },
                                            shape = RoundedCornerShape(18.dp),
                                            color = MaterialTheme.colorScheme.surfaceContainerHigh
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(14.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                                            ) {
                                                Icon(Icons.Rounded.Folder, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                                Text(folder.name, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                            }
                                        }
                                    }
                                    repeat(cols - rowDirs.size) { Spacer(Modifier.weight(1f)) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

internal fun copyClipboardStateToSystem(
    context: Context,
    scope: CoroutineScope,
    item: DeviceClipboardState,
    onFeedback: (String) -> Unit
) {
    val imgBytes = item.imageBytes
    if (imgBytes != null && imgBytes.isNotEmpty()) {
        val appContext = context.applicationContext
        scope.launch(Dispatchers.IO) {
            val mime = AndroidClipboardImageHelper.detectImageMimeType(imgBytes)
            val hash = AndroidClipboardImageHelper.contentHashPrefix(imgBytes)
            val clip = AndroidClipboardImageHelper.prepareRemoteImageClipData(
                context = appContext,
                bytes = imgBytes,
                mimeType = mime,
                hash = hash,
                clipSeq = 0L
            )
            withContext(Dispatchers.Main) {
                val ok = clip != null && runCatching {
                    val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    cm != null && run { cm.setPrimaryClip(clip); true }
                }.getOrDefault(false)
                onFeedback(if (ok) "已复制图片到剪贴板" else "复制图片失败")
            }
        }
        return
    }
    if (item.fullText.isNotBlank()) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val ok = cm != null && runCatching {
            cm.setPrimaryClip(ClipData.newPlainText("Coval", item.fullText))
        }.isSuccess
        onFeedback(if (ok) "已复制文本到剪贴板" else "复制文本失败")
    }
}
