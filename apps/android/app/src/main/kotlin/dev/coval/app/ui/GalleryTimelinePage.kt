package dev.coval.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.coval.app.service.RemoteVfsEntry
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

private data class TimelineDayGroup(
    val dateKey: String,
    val label: String,
    val photos: List<RemoteVfsEntry>
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun AllPhotosGalleryPage(
    peerId: String,
    peerName: String,
    photos: List<RemoteVfsEntry>,
    isExpandedScreen: Boolean,
    onBack: () -> Unit,
    onOpenFile: (RemoteVfsEntry) -> Unit
) {
    BackHandler { onBack() }
    val context = LocalContext.current
    val view = LocalView.current
    val groups = remember(photos) { groupPhotosByDay(photos) }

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
                Text("时间轴 · 共 ${photos.size} 张", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (photos.isEmpty()) {
            Text("暂无照片", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(bottom = 84.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                items(groups, key = { it.dateKey }) { group ->
                    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(top = 6.dp, bottom = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(9.dp)
                                    .clip(CircleShape)
                                    .background(MaterialTheme.colorScheme.primary)
                            )
                            Text(group.label, style = MaterialTheme.typography.titleMedium)
                            Text(
                                text = "${group.photos.size} 张",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (isExpandedScreen) {
                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                group.photos.forEach { entry ->
                                    RemotePhotoThumbCard(
                                        peerId = peerId,
                                        entry = entry,
                                        onClick = { onOpenFile(entry) },
                                        fillWidth = false,
                                        onLongClick = { startCovalFileDragOut(view, context, peerId, entry) }
                                    )
                                }
                            }
                        } else {
                            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                group.photos.chunked(2).forEach { rowPhotos ->
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                                    ) {
                                        rowPhotos.forEach { entry ->
                                            RemotePhotoThumbCard(
                                                peerId = peerId,
                                                entry = entry,
                                                onClick = { onOpenFile(entry) },
                                                modifier = Modifier.weight(1f),
                                                fillWidth = true,
                                                onLongClick = { startCovalFileDragOut(view, context, peerId, entry) }
                                            )
                                        }
                                        if (rowPhotos.size == 1) Spacer(modifier = Modifier.weight(1f))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun groupPhotosByDay(photos: List<RemoteVfsEntry>): List<TimelineDayGroup> {
    val keyFmt = SimpleDateFormat("yyyy-MM-dd", Locale.getDefault())
    val labelFmt = SimpleDateFormat("yyyy年MM月dd日", Locale.getDefault())
    val todayKey = keyFmt.format(Date())
    val yesterdayKey = keyFmt.format(Calendar.getInstance().apply { add(Calendar.DAY_OF_YEAR, -1) }.time)
    val grouped = LinkedHashMap<String, MutableList<RemoteVfsEntry>>()
    for (p in photos) {
        val k = if (p.modifiedMs > 0L) keyFmt.format(Date(p.modifiedMs)) else "unknown"
        grouped.getOrPut(k) { ArrayList() }.add(p)
    }
    return grouped.entries.map { (k, list) ->
        val label = when (k) {
            "unknown" -> "未知日期"
            todayKey -> "今天 · ${labelFmt.format(Date(list.first().modifiedMs))}"
            yesterdayKey -> "昨天 · ${labelFmt.format(Date(list.first().modifiedMs))}"
            else -> labelFmt.format(Date(list.first().modifiedMs))
        }
        TimelineDayGroup(k, label, list)
    }
}
