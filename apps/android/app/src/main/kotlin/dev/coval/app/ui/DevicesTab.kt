package dev.coval.app.ui

import android.os.Build
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.ui.res.painterResource
import dev.coval.app.R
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.coval.app.security.TrustedPeer
import dev.coval.app.ui.theme.CovalMotion
import dev.coval.app.ui.theme.CovalShapeTokens
import dev.coval.app.ui.theme.CovalWindowWidthClass

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DevicesTab(
    trustedPeers: List<TrustedPeer>,
    connectedIds: Set<String>,
    peerLinkKinds: Map<String, String> = emptyMap(),
    onConnectTrustedPeer: (TrustedPeer) -> Unit,
    onDisconnectTrustedPeer: (TrustedPeer) -> Unit,
    onRemoveTrustedPeer: (TrustedPeer) -> Unit,
    onOpenAddDevice: () -> Unit,
    widthClass: CovalWindowWidthClass = CovalWindowWidthClass.COMPACT,
    isExpandedScreen: Boolean = widthClass.usesNavigationRail
) {
    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useTwoPane = widthClass.usesTwoPaneDevices && maxWidth >= 600.dp
        val peerColumns = if (widthClass.devicesPeerColumns > 1 && maxWidth >= 1100.dp) widthClass.devicesPeerColumns else 1

        if (useTwoPane) {
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 24.dp, vertical = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(20.dp),
                verticalAlignment = Alignment.Top
            ) {
                Column(
                    modifier = Modifier.weight(if (peerColumns == 2) 1.6f else 1.35f),
                    verticalArrangement = Arrangement.spacedBy(16.dp)
                ) {
                    if (trustedPeers.isNotEmpty()) {
                        Text(
                            text = "已配对设备",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(start = 4.dp)
                        )
                        if (peerColumns == 2) {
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
                                                linkKind = peerLinkKinds[peer.deviceId] ?: "Wi-Fi",
                                                onConnect = { onConnectTrustedPeer(peer) },
                                                onDisconnect = { onDisconnectTrustedPeer(peer) },
                                                onRemove = { onRemoveTrustedPeer(peer) }
                                            )
                                        }
                                    }
                                    if (rowPeers.size == 1) Spacer(modifier = Modifier.weight(1f))
                                }
                            }
                        } else {
                            trustedPeers.forEach { peer ->
                                PairedDeviceHeroCard(
                                    peer = peer,
                                    isConnected = connectedIds.contains(peer.deviceId),
                                    linkKind = peerLinkKinds[peer.deviceId] ?: "Wi-Fi",
                                    onConnect = { onConnectTrustedPeer(peer) },
                                    onDisconnect = { onDisconnectTrustedPeer(peer) },
                                    onRemove = { onRemoveTrustedPeer(peer) }
                                )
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
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.padding(start = 4.dp)
                    )
                    LocalHostStatusCard(
                        connectedCount = connectedIds.size,
                        trustedCount = trustedPeers.size,
                        onOpenAddDevice = onOpenAddDevice
                    )
                }
            }
            return@BoxWithConstraints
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
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(start = 4.dp)
                )
                trustedPeers.forEach { peer ->
                    PairedDeviceHeroCard(
                        peer = peer,
                        isConnected = connectedIds.contains(peer.deviceId),
                        linkKind = peerLinkKinds[peer.deviceId] ?: "Wi-Fi",
                        onConnect = { onConnectTrustedPeer(peer) },
                        onDisconnect = { onDisconnectTrustedPeer(peer) },
                        onRemove = { onRemoveTrustedPeer(peer) }
                    )
                }
            } else {
                EmptyDevicesCard(onOpenAddDevice = onOpenAddDevice)
            }

            if (isExpandedScreen) {
                LocalHostStatusCard(
                    connectedCount = connectedIds.size,
                    trustedCount = trustedPeers.size,
                    onOpenAddDevice = onOpenAddDevice
                )
            }

            Spacer(modifier = Modifier.height(72.dp))
        }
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
        shape = MaterialTheme.shapes.extraLarge,
        colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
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
                        .clip(MaterialTheme.shapes.large)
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
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = dev.coval.app.security.AndroidDeviceInfo.getDeviceName(),
                        style = MaterialTheme.typography.titleLarge,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = if (connectedCount > 0) "● 已连接 $connectedCount 台设备" else "已就绪 · 已配对 $trustedCount 台",
                        style = MaterialTheme.typography.labelMedium,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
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
                shape = CovalShapeTokens.LargeIncreased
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
        shape = MaterialTheme.shapes.extraLarge,
        colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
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
            Button(onClick = onOpenAddDevice, shape = CovalShapeTokens.LargeIncreased) {
                Text("添加设备")
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PairedDeviceHeroCard(
    peer: TrustedPeer,
    isConnected: Boolean,
    linkKind: String = "Wi-Fi",
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onRemove: () -> Unit
) {
    val cardContainerColor by animateColorAsState(
        targetValue = if (isConnected) {
            MaterialTheme.colorScheme.primaryContainer
        } else {
            MaterialTheme.colorScheme.surfaceContainerLow
        },
        animationSpec = CovalMotion.defaultEffectsSpec(),
        label = "card_bg"
    )
    ElevatedCard(
        modifier = Modifier
            .fillMaxWidth()
            .animateContentSize(animationSpec = CovalMotion.defaultSpatialSpec()),
        shape = MaterialTheme.shapes.extraLarge,
        colors = CardDefaults.elevatedCardColors(
            containerColor = cardContainerColor
        )
    ) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxWidth()
                .padding(18.dp)
        ) {
            val compactCard = maxWidth < 250.dp
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                val iconBox: @Composable () -> Unit = {
                    Box(
                        modifier = Modifier
                            .size(width = if (compactCard) 56.dp else 72.dp, height = if (compactCard) 48.dp else 56.dp)
                            .clip(MaterialTheme.shapes.large)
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
                            painter = painterResource(
                                when (peer.platform.lowercase()) {
                                    "windows" -> R.drawable.ic_root_computer
                                    "laptop" -> R.drawable.ic_root_laptop
                                    "tablet" -> R.drawable.ic_root_tablet
                                    else -> R.drawable.ic_root_phone
                                }
                            ),
                            contentDescription = null,
                            modifier = Modifier.size(if (compactCard) 26.dp else 32.dp),
                            tint = if (isConnected) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.onSecondaryContainer
                            }
                        )
                    }
                }
                val infoBlock: @Composable (Modifier) -> Unit = { mod ->
                    Column(
                        modifier = mod,
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = peer.deviceName,
                            style = MaterialTheme.typography.titleLarge,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            color = if (isConnected) {
                                MaterialTheme.colorScheme.onPrimaryContainer
                            } else {
                                MaterialTheme.colorScheme.onSurface
                            }
                        )
                        Surface(
                            shape = MaterialTheme.shapes.medium,
                            color = if (isConnected) {
                                MaterialTheme.colorScheme.surface.copy(alpha = 0.55f)
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerHigh
                            }
                        ) {
                            Text(
                                text = if (isConnected) "● 已连接 · $linkKind" else "● 已配对",
                                style = MaterialTheme.typography.labelMedium,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis,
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
                if (compactCard) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        iconBox()
                        infoBlock(Modifier.fillMaxWidth())
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        iconBox()
                        infoBlock(Modifier.weight(1f))
                    }
                }
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    TextButton(onClick = onRemove) {
                        Text("取消配对", maxLines = 1, softWrap = false)
                    }
                    if (isConnected) {
                        FilledTonalButton(onClick = onDisconnect, shape = CovalShapeTokens.LargeIncreased) {
                            Text("断开连接", maxLines = 1, softWrap = false)
                        }
                    } else {
                        Button(onClick = onConnect, shape = CovalShapeTokens.LargeIncreased) {
                            Text("连接", maxLines = 1, softWrap = false)
                        }
                    }
                }
            }
        }
    }
}
