package dev.coval.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Email
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.coval.app.comms.CallAlertItem
import dev.coval.app.comms.ContactItem
import dev.coval.app.comms.SmsInboxItem
import dev.coval.app.doctor.DoctorReport
import dev.coval.app.model.CapabilityManifest
import dev.coval.app.service.DiscoveredDesktopPeer
import dev.coval.app.service.PendingPairingRequest
import dev.coval.app.sync.DetectedOtp
import dev.coval.app.sync.ShareHubEntry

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
    BackHandler(enabled = selectedTab != 0) {
        selectedTab = 0
    }

    val navItems = listOf(
        Triple("连接", Icons.Rounded.Home, "nav_connection"),
        Triple("中转站", Icons.Rounded.Share, "nav_share_hub"),
        Triple("通讯", Icons.Rounded.Email, "nav_comms"),
        Triple("体检", Icons.Rounded.CheckCircle, "nav_doctor"),
        Triple("能力", Icons.Rounded.Settings, "nav_capabilities"),
    )

    Scaffold(
        contentWindowInsets = WindowInsets.safeDrawing,
        bottomBar = {
            NavigationBar {
                navItems.forEachIndexed { idx, (label, icon, tag) ->
                    NavigationBarItem(
                        selected = selectedTab == idx,
                        onClick = { selectedTab = idx },
                        modifier = Modifier.testTag(tag),
                        icon = { Icon(imageVector = icon, contentDescription = label) },
                        label = { Text(label) },
                    )
                }
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = "Coval · 无特权优先协同",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
            )
            AssistChip(
                onClick = {},
                label = {
                    Text("${manifest.tier.name} · X25519MLKEM768 + ML-DSA-65")
                },
            )

            if (latestOtp != null) {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer,
                    ),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "检测到验证码 ${latestOtp.code}",
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                            )
                            Text(
                                text = latestOtp.sourceLabel,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                            )
                        }
                        Button(
                            onClick = { onCopyOtp(latestOtp.code) },
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("copy_latest_otp_button"),
                        ) {
                            Text("复制推 PC")
                        }
                    }
                }
            }

            when (selectedTab) {
                0 -> ConnectionTab(
                    serviceRunning = serviceRunning,
                    peers = discoveredPeers,
                    localIps = localIps,
                    localPort = localPort,
                    bluetoothConnected = bluetoothConnected,
                    connectedPeerName = connectedPeerName,
                    pendingPairing = pendingPairing,
                    connectionError = connectionError,
                    screenshotAutoSync = screenshotAutoSync,
                    autoSyncedScreenshots = autoSyncedScreenshots,
                    onToggleService = onToggleService,
                    onToggleScreenshotAutoSync = onToggleScreenshotAutoSync,
                    onPushClipboardNow = onPushClipboardNow,
                    onScanQrCode = onScanQrCode,
                    onConnectPeer = onConnectPeer,
                    onApprovePairing = onApprovePairing,
                    onRejectPairing = onRejectPairing,
                    onPickAndSendFile = onPickAndSendFile,
                )
                1 -> ShareHubTab(
                    items = shareHubItems,
                    onStageQuickText = onStageQuickText,
                )
                2 -> CommsTab(
                    doctorReport = doctorReport,
                    smsItems = smsItems,
                    contacts = contacts,
                    activeCall = activeCall,
                    onCopyOtp = onCopyOtp,
                    onRequestOptInCommsPermissions = onRequestOptInCommsPermissions,
                    onSearchContacts = onSearchContacts,
                    onSendSms = onSendSms,
                    onSimulateCallAlert = onSimulateCallAlert,
                    onDismissCallAlert = onDismissCallAlert,
                )
                3 -> DoctorTab(
                    report = doctorReport,
                    onOpenDoctorAction = onOpenDoctorAction,
                )
                4 -> CapabilitiesTab(manifest = manifest)
            }
        }
    }
}

@Composable
private fun ConnectionTab(
    serviceRunning: Boolean,
    peers: List<DiscoveredDesktopPeer>,
    localIps: List<String>,
    localPort: Int,
    bluetoothConnected: Boolean,
    connectedPeerName: String?,
    pendingPairing: PendingPairingRequest?,
    connectionError: String?,
    screenshotAutoSync: Boolean,
    autoSyncedScreenshots: Int,
    onToggleService: () -> Unit,
    onToggleScreenshotAutoSync: (Boolean) -> Unit,
    onPushClipboardNow: () -> Unit,
    onScanQrCode: () -> Unit,
    onConnectPeer: (String, Int) -> Unit,
    onApprovePairing: (String) -> Unit,
    onRejectPairing: (String) -> Unit,
    onPickAndSendFile: () -> Unit,
) {
    var manualHost by remember { mutableStateOf("") }
    var manualPort by remember { mutableStateOf("47890") }

    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text("后台服务状态", fontWeight = FontWeight.SemiBold)
                    Text(
                        if (serviceRunning) {
                            "已开启 (connectedDevice 前台常驻，零 ADB 依赖，重启后自动恢复权限)"
                        } else {
                            "未运行（点击下方启动局域网发现与协同）"
                        },
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = onToggleService,
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("toggle_service_button"),
                        ) {
                            Text(if (serviceRunning) "停止服务" else "启动 Tier 1 服务")
                        }
                        OutlinedButton(
                            onClick = onPushClipboardNow,
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("push_clipboard_button"),
                        ) {
                            Text("推送剪贴板")
                        }
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("MediaStore 截图自动推送", fontWeight = FontWeight.SemiBold)
                        Text(
                            "手机截屏后零点击自动加入 Share Hub（已同步 $autoSyncedScreenshots 张）",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Switch(
                        checked = screenshotAutoSync,
                        onCheckedChange = onToggleScreenshotAutoSync,
                        modifier = Modifier.testTag("screenshot_autosync_switch"),
                    )
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(onClick = onScanQrCode, modifier = Modifier.weight(1f)) {
                    Text("扫码配对电脑")
                }
                OutlinedButton(onClick = onPickAndSendFile, modifier = Modifier.weight(1f)) {
                    Text("发文件到电脑")
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    val transportLabel = when {
                        connectedPeerName != null -> "PQ QUIC 已连接：$connectedPeerName"
                        bluetoothConnected -> "蓝牙备用通道在线"
                        else -> "未连接电脑"
                    }
                    Text(transportLabel, fontWeight = FontWeight.SemiBold)
                    Text(
                        "本机 IP: ${if (localIps.isEmpty()) "未获取" else localIps.joinToString(", ")} · 端口 $localPort",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (!connectionError.isNullOrBlank()) {
                        Text(connectionError, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }

        if (pendingPairing != null) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("请求配对：${pendingPairing.deviceName}", fontWeight = FontWeight.Bold)
                        Text("6 位 SAS 安全校验码：${pendingPairing.sasCode}", style = MaterialTheme.typography.titleMedium)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = { onApprovePairing(pendingPairing.fingerprint) }) {
                                Text("确认信任")
                            }
                            OutlinedButton(onClick = { onRejectPairing(pendingPairing.fingerprint) }) {
                                Text("拒绝")
                            }
                        }
                    }
                }
            }
        }

        item {
            Text("局域网 / 蓝牙发现的 Windows 电脑 (${peers.size})", fontWeight = FontWeight.SemiBold)
        }
        if (peers.isEmpty()) {
            item {
                Text(
                    "正在监听 _coval._udp.local. 与蓝牙 RFCOMM… 若使用手机热点，可直接扫码或下方手动输入电脑 IP。",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        } else {
            items(peers) { peer ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("${peer.serviceName} (${peer.source})", fontWeight = FontWeight.Medium)
                            Text("${peer.host ?: "解析中"}:${peer.port}", style = MaterialTheme.typography.bodySmall)
                        }
                        if (!peer.host.isNullOrBlank()) {
                            Button(onClick = { onConnectPeer(peer.host, peer.port) }) {
                                Text("连接")
                            }
                        }
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("手动 IP:端口 直连（热点兜底）", fontWeight = FontWeight.SemiBold)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(
                            value = manualHost,
                            onValueChange = { manualHost = it },
                            label = { Text("电脑 IP") },
                            modifier = Modifier.weight(1f),
                            singleLine = true,
                        )
                        OutlinedTextField(
                            value = manualPort,
                            onValueChange = { manualPort = it },
                            label = { Text("端口") },
                            modifier = Modifier.weight(0.5f),
                            singleLine = true,
                        )
                    }
                    Button(
                        onClick = {
                            val h = manualHost.trim()
                            val p = manualPort.trim().toIntOrNull() ?: 47890
                            if (h.isNotEmpty()) onConnectPeer(h, p)
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("直连电脑")
                    }
                }
            }
        }
    }
}

@Composable
private fun ShareHubTab(
    items: List<ShareHubEntry>,
    onStageQuickText: (String) -> Unit,
) {
    var draft by remember { mutableStateOf("") }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        OutlinedTextField(
            value = draft,
            onValueChange = { draft = it },
            modifier = Modifier
                .fillMaxWidth()
                .testTag("share_hub_input"),
            label = { Text("放入 Share Hub 文本 / 链接") },
        )
        Button(
            onClick = {
                if (draft.isNotBlank()) {
                    onStageQuickText(draft)
                    draft = ""
                }
            },
            modifier = Modifier
                .heightIn(min = 48.dp)
                .testTag("stage_share_hub_button"),
        ) {
            Text("暂存到中转站")
        }

        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(items) { item ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text("${item.kind.name} · ${item.name}", fontWeight = FontWeight.SemiBold)
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(item.textContent ?: item.uriString.orEmpty())
                    }
                }
            }
        }
    }
}

@Composable
private fun CommsTab(
    doctorReport: DoctorReport,
    smsItems: List<SmsInboxItem>,
    contacts: List<ContactItem>,
    activeCall: CallAlertItem?,
    onCopyOtp: (String) -> Unit,
    onRequestOptInCommsPermissions: () -> Unit,
    onSearchContacts: (String) -> Unit,
    onSendSms: (String, String) -> Unit,
    onSimulateCallAlert: () -> Unit,
    onDismissCallAlert: (String) -> Unit,
) {
    var contactQuery by remember { mutableStateOf("") }
    var smsAddress by remember { mutableStateOf("") }
    var smsBody by remember { mutableStateOf("") }
    val snap = doctorReport.snapshot
    val anyOptInGranted = snap.smsAccess || snap.contactsAccess || snap.phoneStateAccess

    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (activeCall != null) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.secondaryContainer,
                    ),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                "来电提醒已同步桌面：${activeCall.contactName}",
                                fontWeight = FontWeight.Bold,
                            )
                            Text(activeCall.phoneNumber, style = MaterialTheme.typography.bodySmall)
                        }
                        OutlinedButton(
                            onClick = { onDismissCallAlert(activeCall.callId) },
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("dismiss_call_alert_button"),
                        ) {
                            Text("结束提醒")
                        }
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("短信、联系人与来电提醒 (Opt-in)", fontWeight = FontWeight.SemiBold)
                    Text(
                        if (anyOptInGranted) {
                            "已按需开启通讯协同权限（短信:${snap.smsAccess} · 联系人:${snap.contactsAccess} · 来电:${snap.phoneStateAccess}）"
                        } else {
                            "默认不申请短信/联系人权限；不授权仍可通过通知流自动提取验证码。按需点击下方开启完整电脑端短信与来电同步。"
                        },
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = onRequestOptInCommsPermissions,
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("opt_in_comms_button"),
                        ) {
                            Text(if (anyOptInGranted) "更新权限" else "按需开启通讯同步")
                        }
                        OutlinedButton(
                            onClick = onSimulateCallAlert,
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("simulate_call_button"),
                        ) {
                            Text("测试来电推送")
                        }
                    }
                }
            }
        }

        if (snap.contactsAccess) {
            item {
                OutlinedTextField(
                    value = contactQuery,
                    onValueChange = {
                        contactQuery = it
                        onSearchContacts(it)
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("contact_search_input"),
                    label = { Text("检索本机联系人") },
                )
            }
            items(contacts.take(5)) { contact ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(contact.displayName, fontWeight = FontWeight.Medium)
                            Text(contact.phoneNumber, style = MaterialTheme.typography.bodySmall)
                        }
                        OutlinedButton(
                            onClick = { smsAddress = contact.phoneNumber },
                            modifier = Modifier.heightIn(min = 48.dp),
                        ) {
                            Text("填入收件人")
                        }
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("快速发送短信", fontWeight = FontWeight.SemiBold)
                    OutlinedTextField(
                        value = smsAddress,
                        onValueChange = { smsAddress = it },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("sms_address_input"),
                        label = { Text("收件人号码") },
                    )
                    OutlinedTextField(
                        value = smsBody,
                        onValueChange = { smsBody = it },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("sms_body_input"),
                        label = { Text("短信内容") },
                    )
                    Button(
                        onClick = {
                            if (smsAddress.isNotBlank() && smsBody.isNotBlank()) {
                                onSendSms(smsAddress, smsBody)
                                smsBody = ""
                            }
                        },
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("send_sms_button"),
                    ) {
                        Text("通过本机发送")
                    }
                }
            }
        }

        items(smsItems.take(8)) { sms ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(sms.address, fontWeight = FontWeight.SemiBold)
                        Text(
                            if (sms.incoming) "收到" else "已发",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Text(sms.body, style = MaterialTheme.typography.bodySmall)
                    if (sms.otpCode != null) {
                        OutlinedButton(
                            onClick = { onCopyOtp(sms.otpCode) },
                            modifier = Modifier.heightIn(min = 48.dp),
                        ) {
                            Text("一键复制验证码 ${sms.otpCode}")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DoctorTab(
    report: DoctorReport,
    onOpenDoctorAction: (String) -> Unit,
) {
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text("识别系统：${report.romKind.displayName}", fontWeight = FontWeight.SemiBold)
                    report.oemGuidance.forEach { tip ->
                        Text("• $tip", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        items(report.items) { check ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        "${if (check.granted) "[已就绪]" else "[待授权]"} ${check.title}",
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(check.description, style = MaterialTheme.typography.bodySmall)
                    if (!check.granted) {
                        Text(check.actionHint, color = MaterialTheme.colorScheme.primary)
                        OutlinedButton(
                            onClick = { onOpenDoctorAction(check.id) },
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("doctor_action_${check.id}"),
                        ) {
                            Text("前往设置")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CapabilitiesTab(manifest: CapabilityManifest) {
    val rows = listOf(
        "运行层级" to manifest.tier.name,
        "Share Hub 中转站" to if (manifest.shareHub) "可用 (Tier 1)" else "关闭",
        "文件访问 / VFS" to if (manifest.vfs) "已授权 (Phase 2)" else "请授予所有文件访问权",
        "通知同步与验证码提取" to if (manifest.notifications) "已授权 (重启保留)" else "请开启通知使用权",
        "短信与来电提醒" to if (manifest.smsCalls) "已开启 (Opt-in)" else "未开启（可选）",
        "后台剪贴板读取" to if (manifest.clipboardBgRead) "静默 (Tier 2)" else "磁贴/悬浮条/输入法触发 (Tier 1)",
        "屏幕模式" to manifest.screenMode.name,
        "输入注入模式" to manifest.inputMode.name,
        "摄像头" to if (manifest.webcam) "可用 (CameraX)" else "关闭",
        "桌面微件" to manifest.widgetsMode.name,
        "热点控制" to manifest.tetheringMode.name,
    )
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items(rows) { (k, v) ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(k, fontWeight = FontWeight.Medium)
                    Text(v)
                }
            }
        }
    }
}
