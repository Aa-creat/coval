package dev.coval.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Email
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Send
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.coval.app.comms.CallAlertItem
import dev.coval.app.comms.ContactItem
import dev.coval.app.comms.SmsInboxItem
import dev.coval.app.doctor.DoctorReport
import dev.coval.app.model.CapabilityManifest
import dev.coval.app.service.DiscoveredDesktopPeer
import dev.coval.app.service.PendingPairingRequest
import dev.coval.app.sync.DetectedOtp
import dev.coval.app.sync.ShareHubEntry

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CovalAppScreen(
    serviceRunning: Boolean,
    discoveredPeers: List<DiscoveredDesktopPeer>,
    localIps: List<String> = emptyList(),
    localPort: Int = 47890,
    bluetoothConnected: Boolean = false,
    connectedPeerName: String? = null,
    pendingPairing: PendingPairingRequest? = null,
    connectionError: String? = null,
    onScanQrCode: () -> Unit = {},
    onConnectPeer: (String, Int) -> Unit = { _, _ -> },
    onApprovePairing: (String) -> Unit = {},
    onRejectPairing: (String) -> Unit = {},
    onPickAndSendFile: () -> Unit = {},
    shareHubItems: List<ShareHubEntry>,
    doctorReport: DoctorReport,
    manifest: CapabilityManifest,
    screenshotAutoSync: Boolean,
    autoSyncedScreenshots: Int,
    latestOtp: DetectedOtp?,
    smsItems: List<SmsInboxItem>,
    contacts: List<ContactItem>,
    activeCall: CallAlertItem?,
    onToggleService: () -> Unit,
    onToggleScreenshotAutoSync: (Boolean) -> Unit,
    onStageQuickText: (String) -> Unit,
    onPushClipboardNow: () -> Unit,
    onCopyOtp: (String) -> Unit,
    onRequestOptInCommsPermissions: () -> Unit,
    onSearchContacts: (String) -> Unit,
    onSendSms: (String, String) -> Unit,
    onSimulateCallAlert: () -> Unit,
    onDismissCallAlert: (String) -> Unit,
    onOpenDoctorAction: (String) -> Unit,
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    var showManualConnectSheet by remember { mutableStateOf(false) }

    BackHandler(enabled = selectedTab != 0) {
        selectedTab = 0
    }

    val isTabletLayout = LocalConfiguration.current.screenWidthDp >= 600

    val navItems = listOf(
        Triple("互联", Icons.Rounded.Home, "nav_connection"),
        Triple("中转站", Icons.Rounded.Share, "nav_share_hub"),
        Triple("通讯", Icons.Rounded.Email, "nav_comms"),
        Triple("体检", Icons.Rounded.CheckCircle, "nav_doctor"),
    )

    Scaffold(
        contentWindowInsets = WindowInsets.safeDrawing,
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            if (!isTabletLayout) {
                NavigationBar(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                ) {
                    navItems.forEachIndexed { idx, (label, icon, tag) ->
                        NavigationBarItem(
                            selected = selectedTab == idx,
                            onClick = { selectedTab = idx },
                            modifier = Modifier.testTag(tag),
                            icon = { Icon(imageVector = icon, contentDescription = label) },
                            label = { Text(label, maxLines = 1) },
                        )
                    }
                }
            }
        },
    ) { innerPadding ->
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            if (isTabletLayout) {
                NavigationRail(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxHeight(),
                ) {
                    Spacer(Modifier.height(12.dp))
                    navItems.forEachIndexed { idx, (label, icon, tag) ->
                        NavigationRailItem(
                            selected = selectedTab == idx,
                            onClick = { selectedTab = idx },
                            modifier = Modifier.testTag(tag),
                            icon = { Icon(imageVector = icon, contentDescription = label) },
                            label = { Text(label) },
                        )
                    }
                }
            }

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                // Expressive Top Header
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Coval",
                            style = MaterialTheme.typography.headlineMedium,
                            color = MaterialTheme.colorScheme.onBackground,
                        )
                        Text(
                            text = "${manifest.tier.name} · X25519MLKEM768 + ML-DSA-65",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    AssistChip(
                        onClick = onToggleService,
                        leadingIcon = {
                            Icon(
                                imageVector = if (serviceRunning) Icons.Rounded.CheckCircle else Icons.Rounded.Warning,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                        },
                        label = { Text(if (serviceRunning) "服务运行中" else "服务已停止") },
                    )
                }

                if (latestOtp != null) {
                    Surface(
                        shape = MaterialTheme.shapes.large,
                        color = MaterialTheme.colorScheme.primaryContainer,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "验证码 ${latestOtp.code}",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                )
                                Text(
                                    text = "来自 ${latestOtp.sourceApp}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                )
                            }
                            Button(
                                onClick = { onCopyOtp(latestOtp.code) },
                                shape = CircleShape,
                            ) {
                                Text("复制")
                            }
                        }
                    }
                }

                AnimatedContent(
                    targetState = selectedTab,
                    transitionSpec = { fadeIn() togetherWith fadeOut() },
                    modifier = Modifier.weight(1f),
                    label = "tab_content",
                ) { currentTab ->
                    when (currentTab) {
                        0 -> ConnectionTab(
                            isTabletLayout = isTabletLayout,
                            serviceRunning = serviceRunning,
                            discoveredPeers = discoveredPeers,
                            localIps = localIps,
                            localPort = localPort,
                            bluetoothConnected = bluetoothConnected,
                            connectedPeerName = connectedPeerName,
                            connectionError = connectionError,
                            onToggleService = onToggleService,
                            onScanQrCode = onScanQrCode,
                            onConnectPeer = onConnectPeer,
                            onPickAndSendFile = onPickAndSendFile,
                            onPushClipboardNow = onPushClipboardNow,
                            onOpenManualConnect = { showManualConnectSheet = true },
                        )
                        1 -> ShareHubTab(
                            items = hubOrFallback(shareHubItems),
                            screenshotAutoSync = screenshotAutoSync,
                            autoSyncedScreenshots = autoSyncedScreenshots,
                            onToggleScreenshotAutoSync = onToggleScreenshotAutoSync,
                            onStageQuickText = onStageQuickText,
                            onPushClipboardNow = onPushClipboardNow,
                            onPickAndSendFile = onPickAndSendFile,
                        )
                        2 -> CommsTab(
                            smsItems = smsItems,
                            contacts = contacts,
                            activeCall = activeCall,
                            onRequestPermissions = onRequestOptInCommsPermissions,
                            onCopyOtp = onCopyOtp,
                            onSearchContacts = onSearchContacts,
                            onSendSms = onSendSms,
                            onSimulateCallAlert = onSimulateCallAlert,
                            onDismissCallAlert = onDismissCallAlert,
                        )
                        else -> DoctorAndCapabilitiesTab(
                            report = doctorReport,
                            manifest = manifest,
                            onOpenAction = onOpenDoctorAction,
                        )
                    }
                }
            }
        }
    }

    // Modal SAS Pairing Confirmation BottomSheet (MD3E)
    if (pendingPairing != null) {
        ModalBottomSheet(
            onDismissRequest = { onRejectPairing(pendingPairing.fingerprint) },
            shape = MaterialTheme.shapes.extraLarge,
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 24.dp, vertical = 16.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Icon(
                    imageVector = Icons.Rounded.Lock,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(36.dp),
                )
                Text(
                    text = "核对后量子配对验证码",
                    style = MaterialTheme.typography.headlineSmall,
                )
                Text(
                    text = "${pendingPairing.deviceName} (${pendingPairing.osName}) 请求建立加密协同连接",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Surface(
                    shape = MaterialTheme.shapes.extraLarge,
                    color = MaterialTheme.colorScheme.primaryContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Box(
                        modifier = Modifier.padding(vertical = 20.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = pendingPairing.sasCode,
                            style = MaterialTheme.typography.displaySmall.copy(
                                fontFamily = FontFamily.Monospace,
                                letterSpacing = 8.sp,
                            ),
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    OutlinedButton(
                        onClick = { onRejectPairing(pendingPairing.fingerprint) },
                        shape = CircleShape,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("拒绝")
                    }
                    Button(
                        onClick = { onApprovePairing(pendingPairing.fingerprint) },
                        shape = CircleShape,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("确认配对")
                    }
                }
                Spacer(Modifier.height(12.dp))
            }
        }
    }

    // Secondary Manual IP Connect Sheet (keeps Home uncluttered)
    if (showManualConnectSheet) {
        var manualHost by remember { mutableStateOf("") }
        var manualPort by remember { mutableStateOf("47890") }
        ModalBottomSheet(
            onDismissRequest = { showManualConnectSheet = false },
            shape = MaterialTheme.shapes.extraLarge,
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 24.dp, vertical = 16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("手动直连桌面端", style = MaterialTheme.typography.titleLarge)
                Text(
                    text = "请确保电脑与本设备处于同一手机热点或家庭 Wi-Fi 下。",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = manualHost,
                    onValueChange = { manualHost = it },
                    label = { Text("电脑局域网 IP") },
                    placeholder = { Text("例如 192.168.43.100") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = manualPort,
                    onValueChange = { manualPort = it },
                    label = { Text("QUIC 端口") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    TextButton(
                        onClick = { showManualConnectSheet = false },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("取消")
                    }
                    Button(
                        onClick = {
                            val p = manualPort.toIntOrNull() ?: 47890
                            if (manualHost.isNotBlank()) {
                                onConnectPeer(manualHost.trim(), p)
                                showManualConnectSheet = false
                            }
                        },
                        shape = CircleShape,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("立即连接")
                    }
                }
                Spacer(Modifier.height(12.dp))
            }
        }
    }
}

private fun hubOrFallback(items: List<ShareHubEntry>): List<ShareHubEntry> = items

@Composable
private fun ConnectionTab(
    isTabletLayout: Boolean,
    serviceRunning: Boolean,
    discoveredPeers: List<DiscoveredDesktopPeer>,
    localIps: List<String>,
    localPort: Int,
    bluetoothConnected: Boolean,
    connectedPeerName: String?,
    connectionError: String?,
    onToggleService: () -> Unit,
    onScanQrCode: () -> Unit,
    onConnectPeer: (String, Int) -> Unit,
    onPickAndSendFile: () -> Unit,
    onPushClipboardNow: () -> Unit,
    onOpenManualConnect: () -> Unit,
) {
    val heroCard: @Composable () -> Unit = {
        Surface(
            shape = MaterialTheme.shapes.extraLarge,
            color = if (connectedPeerName != null) {
                MaterialTheme.colorScheme.secondaryContainer
            } else {
                MaterialTheme.colorScheme.surfaceContainerHigh
            },
            modifier = Modifier
                .fillMaxWidth()
                .animateContentSize(
                    animationSpec = spring(
                        dampingRatio = Spring.DampingRatioLowBouncy,
                        stiffness = Spring.StiffnessMediumLow,
                    ),
                ),
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (connectedPeerName != null) {
                                "已连接 · $connectedPeerName"
                            } else if (serviceRunning) {
                                "等待桌面端配对"
                            } else {
                                "协同服务未开启"
                            },
                            style = MaterialTheme.typography.headlineSmall,
                            color = if (connectedPeerName != null) {
                                MaterialTheme.colorScheme.onSecondaryContainer
                            } else {
                                MaterialTheme.colorScheme.onSurface
                            },
                        )
                        Spacer(Modifier.height(4.dp))
                        val ipLabel = localIps.firstOrNull() ?: "获取中..."
                        Text(
                            text = "本机 $ipLabel:$localPort · ${if (bluetoothConnected) "蓝牙备用已就绪" else "Wi-Fi / 热点直连"}",
                            style = MaterialTheme.typography.bodyMedium,
                            color = if (connectedPeerName != null) {
                                MaterialTheme.colorScheme.onSecondaryContainer.copy(alpha = 0.85f)
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                        )
                    }
                }

                if (connectionError != null) {
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.errorContainer,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = connectionError,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(12.dp),
                        )
                    }
                }

                // Expressive Pill CTAs
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Button(
                        onClick = onScanQrCode,
                        shape = CircleShape,
                        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 14.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("扫码配对")
                    }
                    FilledTonalButton(
                        onClick = onPickAndSendFile,
                        shape = CircleShape,
                        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Rounded.Send, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("传文件")
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = onPushClipboardNow,
                        shape = CircleShape,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("发送剪贴板")
                    }
                    TextButton(
                        onClick = onOpenManualConnect,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("手动 IP 直连")
                    }
                }

                if (!serviceRunning) {
                    Button(
                        onClick = onToggleService,
                        shape = CircleShape,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.tertiary,
                            contentColor = MaterialTheme.colorScheme.onTertiary,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("立即启动后台协同服务")
                    }
                }
            }
        }
    }

    val peersSection: @Composable () -> Unit = {
        Surface(
            shape = MaterialTheme.shapes.large,
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "附近桌面端 (${discoveredPeers.size})",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    FilledTonalIconButton(onClick = onOpenManualConnect) {
                        Icon(Icons.Rounded.Add, contentDescription = "手动添加设备")
                    }
                }
                if (discoveredPeers.isEmpty()) {
                    Text(
                        text = "正在通过 mDNS (_coval._udp) 与蓝牙搜索同热点/Wi-Fi 下的 Windows 电脑… 若电脑端未显示，可直接点击上方「扫码配对」。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    discoveredPeers.forEach { peer ->
                        Card(
                            shape = MaterialTheme.shapes.medium,
                            colors = CardDefaults.cardColors(
                                containerColor = MaterialTheme.colorScheme.surfaceContainerLowest,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(14.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(peer.serviceName, style = MaterialTheme.typography.titleMedium)
                                    Text(
                                        text = "${peer.host ?: "待解析"}:${peer.port} · ${peer.source}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                Button(
                                    onClick = {
                                        val h = peer.host
                                        if (!h.isNullOrBlank()) {
                                            onConnectPeer(h, peer.port)
                                        }
                                    },
                                    enabled = !peer.host.isNullOrBlank(),
                                    shape = CircleShape,
                                ) {
                                    Text("连接")
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (isTabletLayout) {
        Row(
            modifier = Modifier.fillMaxSize(),
            horizontalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Box(modifier = Modifier.weight(1f)) { heroCard() }
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                item { peersSection() }
            }
        }
    } else {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item { heroCard() }
            item { peersSection() }
        }
    }
}

@Composable
private fun ShareHubTab(
    items: List<ShareHubEntry>,
    screenshotAutoSync: Boolean,
    autoSyncedScreenshots: Int,
    onToggleScreenshotAutoSync: (Boolean) -> Unit,
    onStageQuickText: (String) -> Unit,
    onPushClipboardNow: () -> Unit,
    onPickAndSendFile: () -> Unit,
) {
    var quickNote by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Surface(
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("截图自动推入中转站", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "已自动捕获 $autoSyncedScreenshots 张截图",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = screenshotAutoSync,
                        onCheckedChange = onToggleScreenshotAutoSync,
                    )
                }
            }
        }
        item {
            Surface(
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text("快速暂存与同步", style = MaterialTheme.typography.titleMedium)
                    OutlinedTextField(
                        value = quickNote,
                        onValueChange = { quickNote = it },
                        label = { Text("输入文本或链接") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = {
                                if (quickNote.isNotBlank()) {
                                    onStageQuickText(quickNote)
                                    quickNote = ""
                                }
                            },
                            shape = CircleShape,
                        ) {
                            Text("暂存文本")
                        }
                        FilledTonalButton(onClick = onPushClipboardNow, shape = CircleShape) {
                            Text("推剪贴板")
                        }
                        OutlinedButton(onClick = onPickAndSendFile, shape = CircleShape) {
                            Text("选文件")
                        }
                    }
                }
            }
        }
        if (items.isEmpty()) {
            item {
                Surface(
                    shape = MaterialTheme.shapes.large,
                    color = MaterialTheme.colorScheme.surfaceContainerLowest,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "中转站暂无内容。可在任意 App 点击“分享 → Coval 中转站”或直接截图。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(20.dp),
                    )
                }
            }
        } else {
            items(items, key = { it.id }) { entry ->
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text(entry.name, style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = entry.textContent ?: entry.uriString ?: "${entry.mimeType} · ${entry.sizeBytes} B",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun CommsTab(
    smsItems: List<SmsInboxItem>,
    contacts: List<ContactItem>,
    activeCall: CallAlertItem?,
    onRequestPermissions: () -> Unit,
    onCopyOtp: (String) -> Unit,
    onSearchContacts: (String) -> Unit,
    onSendSms: (String, String) -> Unit,
    onSimulateCallAlert: () -> Unit,
    onDismissCallAlert: (String) -> Unit,
) {
    var search by remember { mutableStateOf("") }
    var targetNumber by remember { mutableStateOf("") }
    var smsBody by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (activeCall != null) {
            item {
                Surface(
                    shape = MaterialTheme.shapes.large,
                    color = MaterialTheme.colorScheme.tertiaryContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "来电提醒 · ${activeCall.contactName}",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onTertiaryContainer,
                            )
                            Text(
                                text = activeCall.phoneNumber,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onTertiaryContainer,
                            )
                        }
                        FilledTonalIconButton(onClick = { onDismissCallAlert(activeCall.callId) }) {
                            Icon(Icons.Rounded.Close, contentDescription = "关闭提醒")
                        }
                    }
                }
            }
        }

        item {
            Surface(
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text("通讯权限（按需授权）", style = MaterialTheme.typography.titleMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(onClick = onRequestPermissions, shape = CircleShape) {
                            Text("授权短信与联系人")
                        }
                        OutlinedButton(onClick = onSimulateCallAlert, shape = CircleShape) {
                            Text("测试来电弹窗")
                        }
                    }
                }
            }
        }

        item {
            Surface(
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text("发送短信与联系人检索", style = MaterialTheme.typography.titleMedium)
                    OutlinedTextField(
                        value = search,
                        onValueChange = {
                            search = it
                            onSearchContacts(it)
                        },
                        label = { Text("搜索联系人姓名或号码") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = targetNumber,
                        onValueChange = { targetNumber = it },
                        label = { Text("收件号码") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = smsBody,
                        onValueChange = { smsBody = it },
                        label = { Text("短信内容") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = {
                            if (targetNumber.isNotBlank() && smsBody.isNotBlank()) {
                                onSendSms(targetNumber, smsBody)
                                smsBody = ""
                            }
                        },
                        shape = CircleShape,
                    ) {
                        Text("发送短信")
                    }
                }
            }
        }

        if (contacts.isNotEmpty()) {
            items(contacts, key = { it.id }) { c ->
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.surfaceContainerLowest,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column {
                            Text(c.displayName, style = MaterialTheme.typography.titleMedium)
                            Text(c.phoneNumber, style = MaterialTheme.typography.bodySmall)
                        }
                        TextButton(onClick = { targetNumber = c.phoneNumber }) {
                            Text("填入")
                        }
                    }
                }
            }
        }

        items(smsItems, key = { it.id }) { sms ->
            Surface(
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(sms.address, style = MaterialTheme.typography.titleMedium)
                        if (sms.otpCode != null) {
                            TextButton(onClick = { onCopyOtp(sms.otpCode) }) {
                                Text("复制 ${sms.otpCode}")
                            }
                        }
                    }
                    Text(
                        text = sms.body,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun DoctorAndCapabilitiesTab(
    report: DoctorReport,
    manifest: CapabilityManifest,
    onOpenAction: (String) -> Unit,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Surface(
                shape = MaterialTheme.shapes.extraLarge,
                color = MaterialTheme.colorScheme.primaryContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(18.dp)) {
                    Text(
                        text = "权限与 ROM 体检 (${report.romKind.displayName})",
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "已就绪 ${report.items.count { it.granted }} / ${report.items.size} 项无特权能力",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                }
            }
        }

        items(report.items, key = { it.id }) { item ->
            Surface(
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(item.title, style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = item.description,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Spacer(Modifier.width(12.dp))
                    if (item.granted) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = "已授权",
                            tint = MaterialTheme.colorScheme.secondary,
                        )
                    } else {
                        FilledTonalButton(
                            onClick = { onOpenAction(item.id) },
                            shape = CircleShape,
                        ) {
                            Text("去开启")
                        }
                    }
                }
            }
        }

        item {
            Surface(
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("实时能力矩阵 (${manifest.tier.name})", style = MaterialTheme.typography.titleMedium)
                    val rows = listOf(
                        "跨端盘符 VFS" to if (manifest.vfs) "已就绪" else "需存储权限",
                        "通知同步与内联回复" to if (manifest.notifications) "已就绪" else "需通知读取",
                        "屏幕镜像模式" to manifest.screenMode.name,
                        "输入注入模式" to manifest.inputMode.name,
                        "摄像头与麦克风" to if (manifest.webcam) "已就绪" else "未授权",
                    )
                    rows.forEach { (k, v) ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(k, style = MaterialTheme.typography.bodyMedium)
                            Text(
                                v,
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                    }
                }
            }
        }
    }
}
