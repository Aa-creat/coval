package dev.coval.app.ui

import android.os.Build
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material3.Button
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import dev.coval.app.security.TrustedPeer

@Composable
fun DevicesTab(
    trustedPeers: List<TrustedPeer>,
    connectedIds: Set<String>,
    onConnectTrustedPeer: (TrustedPeer) -> Unit,
    onRemoveTrustedPeer: (TrustedPeer) -> Unit,
    onOpenAddDevice: () -> Unit,
    isExpandedScreen: Boolean = false
) {
    if (isExpandedScreen) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 28.dp, vertical = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(24.dp),
            verticalAlignment = Alignment.Top
        ) {
            Column(
                modifier = Modifier.weight(1.6f),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                if (trustedPeers.isNotEmpty()) {
                    Text(
                        text = "已配对设备",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(start = 4.dp)
                    )
                    trustedPeers.chunked(2).forEach { rowPeers ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(16.dp)
                        ) {
                            rowPeers.forEach { peer ->
                                Box(modifier = Modifier.weight(1f)) {
                                    PairedDeviceHeroCard(
                                        peer = peer,
                                        isConnected = connectedIds.contains(peer.deviceId),
                                        onConnect = { onConnectTrustedPeer(peer) },
                                        onRemove = { onRemoveTrustedPeer(peer) }
                                    )
                                }
                            }
                            if (rowPeers.size == 1) {
                                Spacer(modifier = Modifier.weight(1f))
                            }
                        }
                    }
                } else {
                    EmptyDevicesCard(onOpenAddDevice = onOpenAddDevice)
                }
            }
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Text(
                    text = "本机状态",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 4.dp)
                )
                LocalHostStatusCard(
                    connectedCount = connectedIds.size,
                    trustedCount = trustedPeers.size,
                    onOpenAddDevice = onOpenAddDevice
                )
            }
        }
        return
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        if (trustedPeers.isNotEmpty()) {
            Text(
                text = "已配对设备",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 4.dp)
            )
            trustedPeers.forEach { peer ->
                val isConnected = connectedIds.contains(peer.deviceId)
                PairedDeviceHeroCard(
                    peer = peer,
                    isConnected = isConnected,
                    onConnect = { onConnectTrustedPeer(peer) },
                    onRemove = { onRemoveTrustedPeer(peer) }
                )
            }
        } else {
            EmptyDevicesCard(onOpenAddDevice = onOpenAddDevice)
        }

        Spacer(modifier = Modifier.height(72.dp))
    }
}

@Composable
private fun LocalHostStatusCard(
    connectedCount: Int,
    trustedCount: Int,
    onOpenAddDevice: () -> Unit
) {
    ElevatedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        colors = CardDefaults.elevatedCardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(22.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(52.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(MaterialTheme.colorScheme.secondaryContainer),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Devices,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier.size(28.dp)
                    )
                }
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = dev.coval.app.security.AndroidDeviceInfo.getDeviceName(),
                        style = MaterialTheme.typography.titleLarge
                    )
                    Text(
                        text = if (connectedCount > 0) "● 已连接 $connectedCount 台设备" else "已就绪 · 已配对 $trustedCount 台",
                        style = MaterialTheme.typography.labelMedium,
                        color = if (connectedCount > 0) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            Text(
                text = "保持同一 Wi-Fi 即可自动发现并安全直连你的电脑或其他 Android 设备。",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Button(
                onClick = onOpenAddDevice,
                shape = RoundedCornerShape(20.dp)
            ) {
                Text("添加设备")
            }
        }
    }
}

@Composable
private fun EmptyDevicesCard(onOpenAddDevice: () -> Unit) {
    ElevatedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        colors = CardDefaults.elevatedCardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(22.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(52.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primaryContainer),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Rounded.Add,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onPrimaryContainer
                )
            }
            Text(text = "暂未配对设备", style = MaterialTheme.typography.titleLarge)
            Text(
                text = "点击「添加设备」搜索同一 Wi-Fi 下的电脑或 Android 设备并完成配对。",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Button(onClick = onOpenAddDevice, shape = RoundedCornerShape(20.dp)) {
                Text("添加设备")
            }
        }
    }
}

@Composable
private fun PairedDeviceHeroCard(
    peer: TrustedPeer,
    isConnected: Boolean,
    onConnect: () -> Unit,
    onRemove: () -> Unit
) {
    val cardContainerColor by animateColorAsState(
        targetValue = if (isConnected) {
            MaterialTheme.colorScheme.primaryContainer
        } else {
            MaterialTheme.colorScheme.surfaceContainerLow
        },
        animationSpec = spring(dampingRatio = 0.8f, stiffness = 360f),
        label = "card_bg"
    )
    ElevatedCard(
        modifier = Modifier
            .fillMaxWidth()
            .animateContentSize(animationSpec = spring(dampingRatio = 0.75f, stiffness = 380f)),
        shape = RoundedCornerShape(28.dp),
        colors = CardDefaults.elevatedCardColors(
            containerColor = cardContainerColor
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(width = 72.dp, height = 56.dp)
                        .clip(RoundedCornerShape(18.dp))
                        .background(
                            if (isConnected) {
                                MaterialTheme.colorScheme.surface.copy(alpha = 0.72f)
                            } else {
                                MaterialTheme.colorScheme.secondaryContainer
                            }
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = if (peer.platform == "windows") Icons.Rounded.Computer else Icons.Rounded.Devices,
                        contentDescription = null,
                        modifier = Modifier.size(32.dp),
                        tint = if (isConnected) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.onSecondaryContainer
                        }
                    )
                }
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = peer.deviceName,
                        style = MaterialTheme.typography.titleLarge,
                        color = if (isConnected) {
                            MaterialTheme.colorScheme.onPrimaryContainer
                        } else {
                            MaterialTheme.colorScheme.onSurface
                        }
                    )
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = if (isConnected) {
                            MaterialTheme.colorScheme.surface.copy(alpha = 0.55f)
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerHigh
                        }
                    ) {
                        Text(
                            text = if (isConnected) "● 已连接 · Wi-Fi" else "● 已配对",
                            style = MaterialTheme.typography.labelMedium,
                            color = if (isConnected) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                        )
                    }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(onClick = onRemove) {
                    Text("取消配对")
                }
                if (isConnected) {
                    FilledTonalButton(
                        onClick = onConnect,
                        shape = RoundedCornerShape(20.dp)
                    ) {
                        Text("已连接")
                    }
                } else {
                    Button(
                        onClick = onConnect,
                        shape = RoundedCornerShape(20.dp)
                    ) {
                        Text("连接")
                    }
                }
            }
        }
    }
}
