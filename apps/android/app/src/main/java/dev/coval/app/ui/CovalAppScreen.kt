package dev.coval.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.coval.app.doctor.DoctorReport
import dev.coval.app.model.CapabilityManifest
import dev.coval.app.service.DiscoveredDesktopPeer
import dev.coval.app.sync.ShareHubEntry

@Composable
fun CovalAppScreen(
    serviceRunning: Boolean,
    discoveredPeers: List<DiscoveredDesktopPeer>,
    shareHubItems: List<ShareHubEntry>,
    doctorReport: DoctorReport,
    manifest: CapabilityManifest,
    onToggleService: () -> Unit,
    onStageQuickText: (String) -> Unit,
    onPushClipboardNow: () -> Unit,
    onOpenDoctorAction: (String) -> Unit,
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    val tabs = listOf("连接", "中转站", "权限体检", "能力分层")

    Scaffold(
        bottomBar = {
            NavigationBar {
                tabs.forEachIndexed { idx, label ->
                    NavigationBarItem(
                        selected = selectedTab == idx,
                        onClick = { selectedTab = idx },
                        icon = { Text("${idx + 1}") },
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
                .padding(16.dp),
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
                    Text(
                        "${manifest.tier.name} · X25519MLKEM768 + ML-DSA-65",
                    )
                },
            )

            when (selectedTab) {
                0 -> ConnectionTab(
                    serviceRunning = serviceRunning,
                    peers = discoveredPeers,
                    onToggleService = onToggleService,
                    onPushClipboardNow = onPushClipboardNow,
                )
                1 -> ShareHubTab(
                    items = shareHubItems,
                    onStageQuickText = onStageQuickText,
                )
                2 -> DoctorTab(
                    report = doctorReport,
                    onOpenDoctorAction = onOpenDoctorAction,
                )
                3 -> CapabilitiesTab(manifest = manifest)
            }
        }
    }
}

@Composable
private fun ConnectionTab(
    serviceRunning: Boolean,
    peers: List<DiscoveredDesktopPeer>,
    onToggleService: () -> Unit,
    onPushClipboardNow: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("后台服务状态", fontWeight = FontWeight.SemiBold)
                Text(
                    if (serviceRunning) {
                        "已开启 (connectedDevice 前台常驻，零 ADB 依赖，重启后自动恢复权限)"
                    } else {
                        "未运行（点击下方启动局域网发现与协同）"
                    },
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = onToggleService) {
                        Text(if (serviceRunning) "停止服务" else "启动 Tier 1 服务")
                    }
                    OutlinedButton(onClick = onPushClipboardNow) {
                        Text("推送剪贴板到电脑")
                    }
                }
            }
        }

        Text("局域网发现的 Windows 电脑 (${peers.size})", fontWeight = FontWeight.SemiBold)
        if (peers.isEmpty()) {
            Text("正在监听 _coval._udp.local. … 请确保电脑端 Coval 在同一 Wi-Fi 下运行。")
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(peers) { peer ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Text(peer.serviceName, fontWeight = FontWeight.Medium)
                            Text("${peer.host ?: "解析中"}:${peer.port}")
                        }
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
            modifier = Modifier.fillMaxWidth(),
            label = { Text("放入 Share Hub 文本 / 链接") },
        )
        Button(
            onClick = {
                if (draft.isNotBlank()) {
                    onStageQuickText(draft)
                    draft = ""
                }
            },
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
private fun DoctorTab(
    report: DoctorReport,
    onOpenDoctorAction: (String) -> Unit,
) {
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("识别系统：${report.romKind.displayName}", fontWeight = FontWeight.SemiBold)
                    report.oemGuidance.forEach { tip ->
                        Text("• $tip", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        items(report.items) { check ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        "${if (check.granted) "[已就绪]" else "[待授权]"} ${check.title}",
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(check.description, style = MaterialTheme.typography.bodySmall)
                    if (!check.granted) {
                        Text(check.actionHint, color = MaterialTheme.colorScheme.primary)
                        OutlinedButton(onClick = { onOpenDoctorAction(check.id) }) {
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
        "文件访问 / VFS" to if (manifest.vfs) "已授权" else "请授予所有文件访问权",
        "通知同步与回复" to if (manifest.notifications) "已授权 (重启保留)" else "请开启通知使用权",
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
