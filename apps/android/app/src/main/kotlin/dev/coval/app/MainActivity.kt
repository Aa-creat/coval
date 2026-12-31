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
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.text.style.TextOverflow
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
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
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
import dev.coval.app.ui.AddDeviceDialog
import dev.coval.app.ui.DevicesTab
import dev.coval.app.ui.ExpressiveBottomBar
import dev.coval.app.ui.ExpressiveNavRail
import dev.coval.app.ui.FeaturesTab
import dev.coval.app.ui.SasConfirmDialog
import dev.coval.app.ui.SettingsTab
import dev.coval.app.ui.theme.CovalMotion
import dev.coval.app.ui.theme.CovalShapeTokens
import dev.coval.app.ui.theme.CovalTheme
import dev.coval.app.ui.theme.CovalThemeStore
import dev.coval.app.ui.theme.rememberWindowWidthClass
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
        AndroidTrustStore.init(applicationContext)
        dev.coval.app.network.WifiLanSocketBinder.install(this)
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
            var peerLinkKinds by remember { mutableStateOf(LivePeerRegistry.linkKindSnapshot()) }
            var pendingSas by remember { mutableStateOf(LivePeerRegistry.pendingSas) }
            var diagnosticSummary by rememberSaveable { mutableStateOf<String?>(null) }
            var showManualPairDialog by rememberSaveable { mutableStateOf(false) }
            var manualHostInput by rememberSaveable { mutableStateOf("") }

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

            val incomingCastReqPeerId by dev.coval.app.media.AndroidMediaSessionHub.pendingCastRequestPeerId.collectAsState()
            var pendingCastTargetPeerId by remember { mutableStateOf<String?>(null) }
            val pullCastProjectionLauncher = rememberLauncherForActivityResult(
                contract = ActivityResultContracts.StartActivityForResult()
            ) { res ->
                val targetId = pendingCastTargetPeerId ?: return@rememberLauncherForActivityResult
                pendingCastTargetPeerId = null
                if (res.resultCode != RESULT_OK || res.data == null) return@rememberLauncherForActivityResult
                val (rw, rh) = dev.coval.app.media.AndroidScreenCastEngine.getRealDisplaySize(this@MainActivity)
                val mime = dev.coval.app.media.AndroidScreenCastEngine.pickDefaultHardwareMime()
                val recBps = (dev.coval.app.media.AndroidScreenCastEngine.recommendedBitrateMbps(rw, rh, 0, mime) * 1_000_000f).toInt()
                val sid = "cast-${System.nanoTime()}"
                val svcIntent = Intent(this@MainActivity, dev.coval.app.service.MediaCastForegroundService::class.java).apply {
                    putExtra(dev.coval.app.service.MediaCastForegroundService.EXTRA_HAS_PROJECTION, true)
                    putExtra(dev.coval.app.service.MediaCastForegroundService.EXTRA_RESULT_CODE, res.resultCode)
                    putExtra(dev.coval.app.service.MediaCastForegroundService.EXTRA_RESULT_DATA, res.data)
                    putExtra(dev.coval.app.service.MediaCastForegroundService.EXTRA_PEER_ID, targetId)
                    putExtra(dev.coval.app.service.MediaCastForegroundService.EXTRA_SESSION_ID, sid)
                    putExtra(dev.coval.app.service.MediaCastForegroundService.EXTRA_CODEC_MIME, mime)
                    putExtra(dev.coval.app.service.MediaCastForegroundService.EXTRA_BITRATE_BPS, recBps)
                    putExtra(dev.coval.app.service.MediaCastForegroundService.EXTRA_MAX_EDGE, 0)
                }
                ContextCompat.startForegroundService(this@MainActivity, svcIntent)
            }
            LaunchedEffect(incomingCastReqPeerId) {
                val reqPeer = incomingCastReqPeerId ?: return@LaunchedEffect
                dev.coval.app.media.AndroidMediaSessionHub.consumePendingCastRequest()
                val mgr = getSystemService(android.media.projection.MediaProjectionManager::class.java) ?: return@LaunchedEffect
                pendingCastTargetPeerId = reqPeer
                pullCastProjectionLauncher.launch(mgr.createScreenCaptureIntent())
            }
            dev.coval.app.ui.RemoteVcamRequestEffect()

            LaunchedEffect(Unit) {
                if (!hasNotificationPermission && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && !checkBluetoothPermissions()) {
                    val req = buildList {
                        add(Manifest.permission.BLUETOOTH_ADVERTISE)
                        add(Manifest.permission.BLUETOOTH_CONNECT)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) add(Manifest.permission.NEARBY_WIFI_DEVICES)
                        if (Build.VERSION.SDK_INT >= 37) add("android.permission.ACCESS_LOCAL_NETWORK")
                    }.toTypedArray()
                    bluetoothLauncher.launch(req)
                }
                LinkForegroundService.startSafely(this@MainActivity)
                discoveredPeers = LivePeerRegistry.snapshot()
                connectedIds = LivePeerRegistry.connectedSnapshot()
                peerLinkKinds = LivePeerRegistry.linkKindSnapshot()
            }

            DisposableEffect(Unit) {
                val listener: (List<DiscoveredPeer>) -> Unit = { list ->
                    runOnUiThread {
                        val nextConn = LivePeerRegistry.connectedSnapshot()
                        val nextKinds = LivePeerRegistry.linkKindSnapshot()
                        val nextSas = LivePeerRegistry.pendingSas
                        if (discoveredPeers != list) discoveredPeers = list
                        if (connectedIds != nextConn) {
                            connectedIds = nextConn
                            trustedPeers = AndroidTrustStore.loadAll(this@MainActivity)
                        }
                        if (peerLinkKinds != nextKinds) peerLinkKinds = nextKinds
                        if (pendingSas != nextSas) pendingSas = nextSas
                    }
                }
                LivePeerRegistry.addListener(listener)
                onDispose { LivePeerRegistry.removeListener(listener) }
            }

            val widthClass = rememberWindowWidthClass()
            val isExpandedScreen = widthClass.usesNavigationRail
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
                            onOpenAddDevice = openAddDevice,
                            expanded = widthClass.usesExpandedNavigationRail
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
                                    .padding(horizontal = widthClass.horizontalMarginDp, vertical = 14.dp)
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
                                    shape = CovalShapeTokens.LargeIncreased,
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
                                fadeIn(animationSpec = CovalMotion.defaultEffectsSpec()) togetherWith fadeOut(animationSpec = CovalMotion.fastEffectsSpec())
                            },
                            label = "tab_switch"
                        ) { tab ->
                        when (tab) {
                            0 -> DevicesTab(
                                trustedPeers = trustedPeers,
                                connectedIds = connectedIds,
                                peerLinkKinds = peerLinkKinds,
                                onConnectTrustedPeer = { peer ->
                                    UsbHandshakeRunner.clearUserDisconnected(peer.deviceId)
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
                                    }
                                    dev.coval.app.network.WanAutoDialCoordinator.tryStartWanOfferAsync(this@MainActivity, peer.deviceId)
                                    scope.launch { snackbarHostState.showSnackbar("正在连接「${peer.deviceName}」") }
                                },
                                onDisconnectTrustedPeer = { peer ->
                                    UsbHandshakeRunner.disconnectPeer(peer.deviceId)
                                    connectedIds = LivePeerRegistry.connectedSnapshot()
                                    scope.launch { snackbarHostState.showSnackbar("已断开与「${peer.deviceName}」的连接") }
                                },
                                onRemoveTrustedPeer = { peer ->
                                    UsbHandshakeRunner.unpairPeer(peer.deviceId)
                                    AndroidTrustStore.revoke(this@MainActivity, peer.deviceId)
                                    trustedPeers = AndroidTrustStore.loadAll(this@MainActivity)
                                    connectedIds = LivePeerRegistry.connectedSnapshot()
                                    scope.launch { snackbarHostState.showSnackbar("已取消与「${peer.deviceName}」的配对") }
                                },
                                onOpenAddDevice = openAddDevice,
                                widthClass = widthClass,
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
                                    scope.launch {
                                        val exportRes = runCatching {
                                            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                                                logger.log(SystemClock.elapsedRealtime(), "info", "system", "user_diagnostic_snapshot")
                                                val jsonl = logger.exportCombinedJsonl()
                                                dev.coval.app.util.DiagnosticExportHelper.writeSnapshotFile(cacheDir, jsonl)
                                            }
                                        }
                                        exportRes.onSuccess { res ->
                                            diagnosticSummary = "已导出诊断记录（${res.lineCount} 条）"
                                            val shared = runCatching {
                                                startActivity(
                                                    dev.coval.app.util.DiagnosticExportHelper.buildShareChooserIntent(
                                                        this@MainActivity,
                                                        res.file
                                                    )
                                                )
                                            }.isSuccess
                                            snackbarHostState.showSnackbar(
                                                if (shared) "已生成诊断记录，可选择应用保存或分享" else "已生成诊断记录（${res.lineCount} 条）"
                                            )
                                        }.onFailure {
                                            snackbarHostState.showSnackbar("导出诊断记录失败")
                                        }
                                    }
                                },
                                isExpandedScreen = isExpandedScreen
                            )
                        }
                        }
                    }

                    if (showManualPairDialog) {
                        AddDeviceDialog(
                            trustedPeers = trustedPeers,
                            discoveredPeers = discoveredPeers,
                            manualHostInput = manualHostInput,
                            onManualHostChange = { manualHostInput = it },
                            onSelectNearbyPeer = { peer ->
                                showManualPairDialog = false
                                UsbHandshakeRunner.dialLanAsync(peer.hostAddress, peer.controlPort, logger, isAlreadyTrusted = false, expectedPeerId = peer.deviceId, userInitiated = true)
                                scope.launch { snackbarHostState.showSnackbar("正在与「${peer.deviceName}」配对") }
                            },
                            onConnectManualHost = { host, port ->
                                showManualPairDialog = false
                                val trustedMatch = trustedPeers.firstOrNull { it.lastHostAddress == host }
                                UsbHandshakeRunner.dialLanAsync(host, port, logger, isAlreadyTrusted = trustedMatch != null, expectedPeerId = trustedMatch?.deviceId, userInitiated = true)
                                scope.launch { snackbarHostState.showSnackbar(if (trustedMatch != null) "正在连接 $host" else "正在发起配对") }
                            },
                            onDismiss = { showManualPairDialog = false }
                        )
                    }

                    pendingSas?.let { prompt ->
                        SasConfirmDialog(
                            peerName = prompt.peerName,
                            sasCode = prompt.sasCode,
                            onConfirm = {
                                val finalized = dev.coval.app.service.AndroidSasCoordinator.confirmLocal(
                                    this@MainActivity, prompt.peerDeviceId, prompt.sasCode
                                )
                                trustedPeers = AndroidTrustStore.loadAll(this@MainActivity)
                                connectedIds = LivePeerRegistry.connectedSnapshot()
                                val msg = if (finalized) "已配对并连接「${prompt.peerName}」" else "已确认，等待对方确认「${prompt.peerName}」"
                                scope.launch { snackbarHostState.showSnackbar(msg) }
                            },
                            onDismiss = {
                                dev.coval.app.service.AndroidSasCoordinator.rejectLocal(prompt.peerDeviceId, "user_rejected")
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

    private fun checkBluetoothPermissions(): Boolean {
        val btOk = Build.VERSION.SDK_INT < Build.VERSION_CODES.S ||
            (ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_ADVERTISE) == PackageManager.PERMISSION_GRANTED &&
                ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED)
        val p2pOk = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(this, Manifest.permission.NEARBY_WIFI_DEVICES) == PackageManager.PERMISSION_GRANTED
        val lanOk = Build.VERSION.SDK_INT < 37 ||
            ContextCompat.checkSelfPermission(this, "android.permission.ACCESS_LOCAL_NETWORK") == PackageManager.PERMISSION_GRANTED
        return btOk && p2pOk && lanOk
    }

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
