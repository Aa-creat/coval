package dev.coval.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import dev.coval.app.network.DiscoveredPeer
import dev.coval.app.network.LivePeerRegistry
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.security.TrustedPeer
import dev.coval.app.service.LinkForegroundService
import dev.coval.app.service.UsbHandshakeRunner
import dev.coval.app.ui.DevicesTab
import dev.coval.app.ui.ExpressiveBottomBar
import dev.coval.app.ui.ExpressiveNavRail
import dev.coval.app.ui.FeaturesTab
import dev.coval.app.ui.SettingsTab
import dev.coval.app.ui.theme.CovalTheme
import dev.coval.app.ui.theme.CovalThemeStore
import dev.coval.core.session.BlackBoxLogger
import kotlinx.coroutines.launch
import java.io.File

class MainActivity : ComponentActivity() {
    override fun onResume() {
        super.onResume()
        LivePeerRegistry.setAppForegroundActive(true)
        LinkForegroundService.startSafely(this)
    }

    override fun onPause() {
        LivePeerRegistry.setAppForegroundActive(false)
        super.onPause()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val logger = BlackBoxLogger(File(filesDir, "blackbox"))

        setContent {
            val uiPrefs = remember { getSharedPreferences("coval_ui_state", MODE_PRIVATE) }
            var themePref by remember { mutableStateOf(CovalThemeStore.load(this@MainActivity)) }
            var selectedTab by remember { mutableIntStateOf(uiPrefs.getInt("selected_tab", 0).coerceIn(0, 2)) }
            var hasNotificationPermission by remember { mutableStateOf(checkNotificationPermission()) }
            var isBatteryOptIgnored by remember { mutableStateOf(checkBatteryOptimizationIgnored()) }
            var trustedPeers by remember { mutableStateOf(AndroidTrustStore.loadAll(this@MainActivity)) }
            var discoveredPeers by remember { mutableStateOf(LivePeerRegistry.snapshot()) }
            var connectedIds by remember { mutableStateOf(LivePeerRegistry.connectedSnapshot()) }
            var pendingSas by remember { mutableStateOf(LivePeerRegistry.pendingSas) }
            var diagnosticSummary by remember { mutableStateOf<String?>(null) }
            var showManualPairDialog by remember { mutableStateOf(false) }
            var manualHostInput by remember { mutableStateOf("") }

            val snackbarHostState = remember { SnackbarHostState() }
            val scope = rememberCoroutineScope()
            val tabTitles = listOf("设备", "功能", "设置")

            val notificationLauncher = rememberLauncherForActivityResult(
                contract = ActivityResultContracts.RequestPermission()
            ) { granted ->
                hasNotificationPermission = granted || checkNotificationPermission()
            }

            val bluetoothLauncher = rememberLauncherForActivityResult(
                contract = ActivityResultContracts.RequestMultiplePermissions()
            ) {
                LinkForegroundService.startSafely(this@MainActivity)
            }

            LaunchedEffect(Unit) {
                if (!hasNotificationPermission && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && !checkBluetoothPermissions()) {
                    bluetoothLauncher.launch(
                        arrayOf(
                            Manifest.permission.BLUETOOTH_ADVERTISE,
                            Manifest.permission.BLUETOOTH_CONNECT
                        )
                    )
                }
                LinkForegroundService.startSafely(this@MainActivity)
                discoveredPeers = LivePeerRegistry.snapshot()
                connectedIds = LivePeerRegistry.connectedSnapshot()
            }

            DisposableEffect(Unit) {
                val listener: (List<DiscoveredPeer>) -> Unit = { list ->
                    runOnUiThread {
                        discoveredPeers = list
                        connectedIds = LivePeerRegistry.connectedSnapshot()
                        pendingSas = LivePeerRegistry.pendingSas
                    }
                }
                LivePeerRegistry.addListener(listener)
                onDispose { LivePeerRegistry.removeListener(listener) }
            }

            val isExpandedScreen = LocalConfiguration.current.screenWidthDp >= 600
            val selectTab: (Int) -> Unit = { index ->
                selectedTab = index
                uiPrefs.edit().putInt("selected_tab", index).apply()
                if (index == 0) {
                    trustedPeers = AndroidTrustStore.loadAll(this@MainActivity)
                    discoveredPeers = LivePeerRegistry.snapshot()
                    connectedIds = LivePeerRegistry.connectedSnapshot()
                }
            }
            val openAddDevice: () -> Unit = {
                if (manualHostInput.isBlank()) manualHostInput = discoveredPeers.firstOrNull()?.hostAddress ?: ""
                showManualPairDialog = true
            }

            CovalTheme(preference = themePref) {
                Row(modifier = Modifier.fillMaxSize()) {
                    if (isExpandedScreen) {
                        ExpressiveNavRail(
                            selectedTab = selectedTab,
                            onSelectTab = selectTab,
                            onOpenAddDevice = openAddDevice
                        )
                    }
                    Scaffold(
                        modifier = Modifier.weight(1f),
                        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
                        topBar = {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .statusBarsPadding()
                                    .padding(horizontal = if (isExpandedScreen) 28.dp else 20.dp, vertical = 14.dp)
                            ) {
                                Text(
                                    text = tabTitles[selectedTab],
                                    style = MaterialTheme.typography.headlineMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                            }
                        },
                        bottomBar = {
                            if (!isExpandedScreen) {
                                ExpressiveBottomBar(selectedTab = selectedTab, onSelectTab = selectTab)
                            }
                        },
                        floatingActionButton = {
                            if (!isExpandedScreen && selectedTab == 0) {
                                FloatingActionButton(
                                    onClick = openAddDevice,
                                    shape = RoundedCornerShape(20.dp),
                                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer
                                ) {
                                    Icon(Icons.Rounded.Add, contentDescription = "添加设备", modifier = Modifier.size(28.dp))
                                }
                            }
                        }
                    ) { innerPadding ->
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding)
                    ) {
                        AnimatedContent(
                            targetState = selectedTab,
                            transitionSpec = {
                                fadeIn(animationSpec = tween(220)) togetherWith fadeOut(animationSpec = tween(160))
                            },
                            label = "tab_switch"
                        ) { tab ->
                        when (tab) {
                            0 -> DevicesTab(
                                trustedPeers = trustedPeers,
                                connectedIds = connectedIds,
                                onConnectTrustedPeer = { peer ->
                                    val live = discoveredPeers.firstOrNull { it.deviceId == peer.deviceId }
                                    val host = live?.hostAddress ?: peer.lastHostAddress
                                    val port = live?.controlPort ?: peer.controlPort
                                    if (host.isNotBlank()) {
                                        UsbHandshakeRunner.dialLanAsync(
                                            host = host,
                                            port = port,
                                            blackBox = logger,
                                            isAlreadyTrusted = true,
                                            expectedPeerId = peer.deviceId,
                                            userInitiated = true
                                        )
                                        scope.launch { snackbarHostState.showSnackbar("正在连接「${peer.deviceName}」") }
                                    } else {
                                        scope.launch { snackbarHostState.showSnackbar("未在当前网络找到「${peer.deviceName}」") }
                                    }
                                },
                                onRemoveTrustedPeer = { peer ->
                                    UsbHandshakeRunner.disconnectPeer(peer.deviceId)
                                    AndroidTrustStore.remove(this@MainActivity, peer.deviceId)
                                    trustedPeers = AndroidTrustStore.loadAll(this@MainActivity)
                                    connectedIds = LivePeerRegistry.connectedSnapshot()
                                    scope.launch { snackbarHostState.showSnackbar("已取消与「${peer.deviceName}」的配对") }
                                },
                                onOpenAddDevice = openAddDevice,
                                isExpandedScreen = isExpandedScreen
                            )
                            1 -> FeaturesTab(isExpandedScreen = isExpandedScreen)
                            else -> SettingsTab(
                                themePreference = themePref,
                                hasNotificationPermission = hasNotificationPermission,
                                isBatteryOptimizationIgnored = isBatteryOptIgnored,
                                diagnosticSummary = diagnosticSummary,
                                onToggleDynamicColor = { enabled ->
                                    val updated = themePref.copy(useDynamicColor = enabled)
                                    themePref = updated
                                    CovalThemeStore.save(this@MainActivity, updated)
                                },
                                onSelectSeedColor = { seedId ->
                                    val updated = themePref.copy(useDynamicColor = false, seedId = seedId)
                                    themePref = updated
                                    CovalThemeStore.save(this@MainActivity, updated)
                                },
                                onRequestNotificationPermission = {
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                        notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                    }
                                },
                                onRequestBatteryOptimizationExemption = {
                                    requestIgnoreBatteryOptimization()
                                    isBatteryOptIgnored = checkBatteryOptimizationIgnored()
                                },
                                onOpenAppBackgroundSettings = {
                                    openAppBackgroundSettings()
                                },
                                onExportDiagnosticSnapshot = {
                                    logger.log(SystemClock.elapsedRealtime(), "info", "system", "user_diagnostic_snapshot")
                                    val lines = logger.exportCombinedJsonl().lines().count { it.isNotBlank() }
                                    diagnosticSummary = "已生成诊断记录（$lines 条）"
                                    scope.launch { snackbarHostState.showSnackbar("已生成诊断记录") }
                                },
                                isExpandedScreen = isExpandedScreen
                            )
                        }
                        }
                    }

                    if (showManualPairDialog) {
                        DisposableEffect(Unit) {
                            LivePeerRegistry.setStrangerDiscoveryActive(true)
                            onDispose { LivePeerRegistry.setStrangerDiscoveryActive(false) }
                        }
                        val trustedIdSet = trustedPeers.map { it.deviceId }.toSet()
                        val nearbyStrangers = discoveredPeers.filterNot { trustedIdSet.contains(it.deviceId) }
                        AlertDialog(
                            onDismissRequest = { showManualPairDialog = false },
                            title = { Text("添加设备") },
                            text = {
                                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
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
                                                    modifier = Modifier.fillMaxWidth().clickable {
                                                        showManualPairDialog = false
                                                        UsbHandshakeRunner.dialLanAsync(peer.hostAddress, peer.controlPort, logger, isAlreadyTrusted = false, expectedPeerId = peer.deviceId, userInitiated = true)
                                                        scope.launch { snackbarHostState.showSnackbar("正在与「${peer.deviceName}」配对") }
                                                    }
                                                ) {
                                                    Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)) {
                                                        Text(peer.deviceName, style = MaterialTheme.typography.titleSmall)
                                                        Text(if (peer.platform == "windows") "Windows 电脑 · 点击配对" else "Android 设备 · 点击配对", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    OutlinedTextField(
                                        value = manualHostInput,
                                        onValueChange = { manualHostInput = it },
                                        label = { Text("或手动输入局域网地址") },
                                        singleLine = true,
                                        modifier = Modifier.fillMaxWidth()
                                    )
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
                                            showManualPairDialog = false
                                            val trustedMatch = trustedPeers.any { it.lastHostAddress == host }
                                            UsbHandshakeRunner.dialLanAsync(host, port, logger, isAlreadyTrusted = trustedMatch, userInitiated = true)
                                            scope.launch { snackbarHostState.showSnackbar(if (trustedMatch) "正在连接 $host" else "正在发起配对") }
                                        }
                                    }
                                ) {
                                    Text("连接")
                                }
                            },
                            dismissButton = {
                                TextButton(onClick = { showManualPairDialog = false }) {
                                    Text("关闭")
                                }
                            }
                        )
                    }

                    pendingSas?.let { prompt ->
                        val sas = prompt.sasCode
                        val formatted = if (sas.length == 6) "${sas.substring(0, 3)} ${sas.substring(3)}" else sas
                        AlertDialog(
                            onDismissRequest = { LivePeerRegistry.clearSasPrompt() },
                            title = { Text("确认配对") },
                            text = {
                                Text("请确认「${prompt.peerName}」上显示的 6 位安全码一致：\n\n$formatted")
                            },
                            confirmButton = {
                                TextButton(onClick = {
                                    AndroidTrustStore.saveOrUpdate(
                                        this@MainActivity,
                                        TrustedPeer(
                                            deviceId = prompt.peerDeviceId,
                                            deviceName = prompt.peerName,
                                            platform = prompt.platform,
                                            lastHostAddress = prompt.hostAddress,
                                            controlPort = prompt.controlPort
                                        )
                                    )
                                    LivePeerRegistry.markConnected(prompt.peerDeviceId, "已连接「${prompt.peerName}」")
                                    trustedPeers = AndroidTrustStore.loadAll(this@MainActivity)
                                    connectedIds = LivePeerRegistry.connectedSnapshot()
                                    scope.launch { snackbarHostState.showSnackbar("已配对并连接「${prompt.peerName}」") }
                                }) {
                                    Text("确认配对")
                                }
                            },
                            dismissButton = {
                                TextButton(onClick = { LivePeerRegistry.clearSasPrompt() }) {
                                    Text("取消")
                                }
                            }
                        )
                    }
                }
                }
            }
        }
    }

    private fun checkNotificationPermission(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    private fun checkBluetoothPermissions(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.S ||
            (ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_ADVERTISE) == PackageManager.PERMISSION_GRANTED &&
                ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED)

    private fun checkBatteryOptimizationIgnored(): Boolean =
        getSystemService(PowerManager::class.java)?.isIgnoringBatteryOptimizations(packageName) == true

    private fun requestIgnoreBatteryOptimization() {
        val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName"))
        runCatching { startActivity(intent) }.onFailure {
            runCatching { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
        }
    }

    private fun openAppBackgroundSettings() {
        runCatching { startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))) }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) dev.coval.app.service.AndroidSynergyHub.autoSyncSystemClipboard(this)
    }
}
