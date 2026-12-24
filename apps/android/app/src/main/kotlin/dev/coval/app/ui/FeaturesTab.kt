package dev.coval.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.provider.DocumentsContract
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
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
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

    val deviceClipboards by AndroidSynergyHub.deviceClipboards.collectAsState()
    val connectedIds by AndroidSynergyHub.onlinePeerIds.collectAsState()
    val trustedPeers = remember(connectedIds) { AndroidTrustStore.loadAll(context) }
    val onlinePeers = remember(trustedPeers, connectedIds) {
        trustedPeers.filter { connectedIds.contains(it.deviceId) }
    }
    var feedbackBanner by remember { mutableStateOf<String?>(null) }

    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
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

            // Card 1: System Files App Native Root Mount (SAF DocumentsProvider)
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
                        Text(text = "系统文件管理挂载", style = MaterialTheme.typography.titleLarge)
                    }
                    Text(
                        text = "已在线设备的完整根目录已原生挂载至系统「文件」应用，可直接在系统文件管理器中浏览、打开、复制、剪切与粘贴。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    if (onlinePeers.isEmpty()) {
                        Text(
                            text = "当前暂无在线设备，连上电脑或其他设备后将自动挂载其根目录。",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            onlinePeers.forEach { peer ->
                                Button(
                                    onClick = {
                                        val ok = openSystemFilesForPeer(context, peer.deviceId)
                                        if (!ok) {
                                            feedbackBanner = "请打开系统「文件」应用并在侧边栏选择「${peer.deviceName}」"
                                        }
                                    },
                                    shape = RoundedCornerShape(20.dp)
                                ) {
                                    Icon(Icons.Rounded.Computer, contentDescription = null)
                                    Spacer(Modifier.padding(horizontal = 4.dp))
                                    Text("在系统文件中打开「${peer.deviceName}」")
                                }
                            }
                        }
                    }
                }
            }

            // Card 2: Automatic Multi-device Clipboard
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
                        Text(text = "所有设备当前剪贴板", style = MaterialTheme.typography.titleLarge)
                    }
                    Text(
                        text = "电脑复制可在后台自动写入本机；本机受 Android 10+ 系统限制需在前台/切回 Coval 时自动同步（Phase 4 启用输入法/特权层后支持全后台双向同步）。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    FilledTonalButton(
                        onClick = { feedbackBanner = AndroidSynergyHub.sendCurrentSystemClipboard(context) },
                        shape = RoundedCornerShape(20.dp)
                    ) {
                        Text("立即同步本机剪贴板")
                    }

                    if (deviceClipboards.isEmpty()) {
                        Text(
                            text = "暂无设备剪贴板内容",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        deviceClipboards.forEach { rec ->
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                        cm?.setPrimaryClip(ClipData.newPlainText("Coval", rec.fullText))
                                        feedbackBanner = "已复制「${rec.deviceName}」的剪贴板内容"
                                    },
                                shape = RoundedCornerShape(16.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerHigh
                            ) {
                                Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
                                    Text(
                                        text = "${rec.deviceName} · ${rec.timeText}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    Text(text = rec.preview, style = MaterialTheme.typography.bodyMedium)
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

private fun openSystemFilesForPeer(context: Context, peerId: String): Boolean {
    val rootUri = DocumentsContract.buildRootUri(AndroidSynergyHub.DOCUMENTS_AUTHORITY, peerId)
    val intent = Intent(Intent.ACTION_VIEW).apply {
        setDataAndType(rootUri, DocumentsContract.Root.MIME_TYPE_ITEM)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
    }
    return runCatching { context.startActivity(intent); true }.getOrElse {
        val fallback = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
            putExtra(DocumentsContract.EXTRA_INITIAL_URI, rootUri)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching { context.startActivity(fallback); true }.getOrDefault(false)
    }
}
