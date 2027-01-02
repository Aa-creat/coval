package dev.coval.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.coval.app.network.DiscoveredPeer
import dev.coval.app.network.LivePeerRegistry
import dev.coval.app.security.TrustedPeer

@Composable
fun AddDeviceDialog(
    trustedPeers: List<TrustedPeer>,
    discoveredPeers: List<DiscoveredPeer>,
    manualHostInput: String,
    onManualHostChange: (String) -> Unit,
    onSelectNearbyPeer: (DiscoveredPeer) -> Unit,
    onConnectManualHost: (String, Int) -> Unit,
    onDismiss: () -> Unit,
    sameAccountSection: @Composable () -> Unit = {}
) {
    DisposableEffect(Unit) {
        LivePeerRegistry.setStrangerDiscoveryActive(true)
        onDispose { LivePeerRegistry.setStrangerDiscoveryActive(false) }
    }
    val trustedIdSet = trustedPeers.map { it.deviceId }.toSet()
    val nearbyStrangers = discoveredPeers.filterNot { trustedIdSet.contains(it.deviceId) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("添加设备") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLowest,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = if (nearbyStrangers.isEmpty()) "正在搜索同一 Wi-Fi 下的附近设备..." else "发现以下可配对设备：",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        nearbyStrangers.forEach { peer ->
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { onSelectNearbyPeer(peer) }
                            ) {
                                Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)) {
                                    Text(
                                        text = peer.deviceName,
                                        style = MaterialTheme.typography.titleSmall,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = if (peer.platform == "windows") "Windows 电脑 · 点击配对" else "Android 设备 · 点击配对",
                                        style = MaterialTheme.typography.bodySmall,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }
                }
                OutlinedTextField(
                    value = manualHostInput,
                    onValueChange = onManualHostChange,
                    label = { Text("或手动输入局域网地址") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                sameAccountSection()
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val raw = manualHostInput.trim()
                    if (raw.isNotEmpty()) {
                        val parts = raw.split(":")
                        val host = parts[0].trim()
                        val port = parts.getOrNull(1)?.toIntOrNull() ?: 47820
                        onConnectManualHost(host, port)
                    }
                }
            ) {
                Text("连接")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("关闭")
            }
        }
    )
}

@Composable
fun SasConfirmDialog(
    peerName: String,
    sasCode: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    val formatted = if (sasCode.length == 6) "${sasCode.substring(0, 3)} ${sasCode.substring(3)}" else sasCode
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("确认配对") },
        text = {
            Text("请确认「$peerName」上显示的 6 位安全码一致：\n\n$formatted")
        },
        confirmButton = {
            TextButton(onClick = onConfirm) {
                Text("确认配对")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("取消")
            }
        }
    )
}
