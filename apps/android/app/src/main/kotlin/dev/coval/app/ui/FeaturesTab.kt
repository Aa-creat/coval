package dev.coval.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Send
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.service.AndroidSynergyHub

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FeaturesTab(isExpandedScreen: Boolean = false) {
    val context = LocalContext.current
    LaunchedEffect(Unit) { AndroidSynergyHub.init(context) }

    val clipHistory by AndroidSynergyHub.clipHistory.collectAsState()
    val vfsState by AndroidSynergyHub.vfsState.collectAsState()
    val connectedIds by AndroidSynergyHub.onlinePeerIds.collectAsState()
    val trustedPeers = remember(connectedIds) { AndroidTrustStore.loadAll(context) }
    val onlinePeers = remember(trustedPeers, connectedIds) {
        trustedPeers.filter { connectedIds.contains(it.deviceId) }
    }

    var manualClipInput by remember { mutableStateOf("") }
    var feedbackBanner by remember { mutableStateOf<String?>(null) }

    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .then(if (isExpandedScreen) Modifier.widthIn(max = 1040.dp) else Modifier)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = if (isExpandedScreen) 28.dp else 16.dp, vertical = if (isExpandedScreen) 16.dp else 8.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            feedbackBanner?.let { msg ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.secondaryContainer
                ) {
                    Text(
                        text = msg,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)
                    )
                }
            }

            // Card 1: Real-time Multi-device Clipboard
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(28.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(Icons.Rounded.ContentPaste, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Text(text = "多端实时剪贴板", style = MaterialTheme.typography.titleLarge)
                    }
                    Text(
                        text = "收到电脑或其他设备复制的内容会自动写入本机剪贴板；敏感密码内容会自动拦截。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = { feedbackBanner = AndroidSynergyHub.sendCurrentSystemClipboard(context) },
                            shape = RoundedCornerShape(20.dp)
                        ) {
                            Icon(Icons.Rounded.Send, contentDescription = null)
                            Spacer(Modifier.padding(horizontal = 4.dp))
                            Text("发送本机剪贴板")
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = manualClipInput,
                            onValueChange = { manualClipInput = it },
                            placeholder = { Text("或输入文本立即发送到已连设备") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        FilledTonalButton(
                            onClick = {
                                feedbackBanner = AndroidSynergyHub.broadcastClipboardText(manualClipInput)
                                manualClipInput = ""
                            },
                            shape = RoundedCornerShape(16.dp)
                        ) {
                            Text("推送")
                        }
                    }

                    if (clipHistory.isEmpty()) {
                        Text(
                            text = "暂无同步记录",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        clipHistory.take(5).forEach { rec ->
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                        cm?.setPrimaryClip(ClipData.newPlainText("Coval", rec.fullText))
                                        feedbackBanner = "已重新复制到本机剪贴板"
                                    },
                                shape = RoundedCornerShape(16.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerHigh
                            ) {
                                Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
                                    Text(
                                        text = "${rec.sourceName} · ${rec.timeText}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    Text(
                                        text = rec.preview,
                                        style = MaterialTheme.typography.bodyMedium
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Card 2: Cross-Device VFS Browser
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(28.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(Icons.Rounded.Folder, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Text(text = "设备文件浏览", style = MaterialTheme.typography.titleLarge)
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        onlinePeers.forEach { peer ->
                            val selected = vfsState.peerId == peer.deviceId
                            if (selected) {
                                Button(
                                    onClick = { AndroidSynergyHub.browseRemoteVfs(peer.deviceId, peer.deviceName, "/") },
                                    shape = RoundedCornerShape(20.dp)
                                ) {
                                    Icon(Icons.Rounded.Computer, contentDescription = null)
                                    Spacer(Modifier.padding(horizontal = 3.dp))
                                    Text(peer.deviceName)
                                }
                            } else {
                                FilledTonalButton(
                                    onClick = { AndroidSynergyHub.browseRemoteVfs(peer.deviceId, peer.deviceName, "/") },
                                    shape = RoundedCornerShape(20.dp)
                                ) {
                                    Text(peer.deviceName)
                                }
                            }
                        }
                        OutlinedButton(
                            onClick = { AndroidSynergyHub.browseLocalSharedFolder("/") },
                            shape = RoundedCornerShape(20.dp)
                        ) {
                            Text("本机目录")
                        }
                    }

                    Text(
                        text = vfsState.statusText,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    if (vfsState.peerId != null && vfsState.currentPath != "/") {
                        OutlinedButton(
                            onClick = {
                                val parent = AndroidSynergyHub.normalizeSafePosixPath("${vfsState.currentPath}/..")
                                if (vfsState.peerId == "__local__") {
                                    AndroidSynergyHub.browseLocalSharedFolder(parent)
                                } else {
                                    AndroidSynergyHub.browseRemoteVfs(vfsState.peerId!!, vfsState.peerName ?: "设备", parent)
                                }
                            },
                            shape = RoundedCornerShape(16.dp)
                        ) {
                            Icon(Icons.Rounded.ArrowUpward, contentDescription = null)
                            Spacer(Modifier.padding(horizontal = 4.dp))
                            Text("返回上级")
                        }
                    }

                    vfsState.entries.take(24).forEach { entry ->
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(enabled = entry.isDirectory) {
                                    val pid = vfsState.peerId ?: return@clickable
                                    if (pid == "__local__") {
                                        AndroidSynergyHub.browseLocalSharedFolder(entry.posixPath)
                                    } else {
                                        AndroidSynergyHub.browseRemoteVfs(pid, vfsState.peerName ?: "设备", entry.posixPath)
                                    }
                                },
                            shape = RoundedCornerShape(14.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHigh
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Icon(
                                    imageVector = if (entry.isDirectory) Icons.Rounded.Folder else Icons.Rounded.Description,
                                    contentDescription = null,
                                    tint = if (entry.isDirectory) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(text = entry.name, style = MaterialTheme.typography.titleSmall)
                                    if (!entry.isDirectory) {
                                        Text(
                                            text = formatFileSize(entry.sizeBytes),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}

private fun formatFileSize(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> String.format("%.1f KB", bytes / 1024.0)
    else -> String.format("%.1f MB", bytes / (1024.0 * 1024.0))
}
