package dev.coval.app.ui

import android.Manifest
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.coval.app.doctor.DoctorReport
import dev.coval.app.doctor.PermissionDoctor
import dev.coval.app.model.CapabilityEvaluator
import dev.coval.app.service.ClipboardQuickTileService
import dev.coval.app.service.CovalForegroundService
import dev.coval.app.sync.ClipboardSyncCoordinator
import dev.coval.app.sync.ShareHubRepository

class MainActivity : ComponentActivity() {
    private val clipboardCoordinator = ClipboardSyncCoordinator()
    private var doctorState by mutableStateOf<DoctorReport?>(null)

    private val requestNotifLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) {
        refreshDoctor()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        refreshDoctor()
        handleTileExtra(intent)

        setContent {
            MaterialTheme {
                val running by CovalForegroundService.running.collectAsState()
                val peers by CovalForegroundService.discoveredPeers.collectAsState()
                val hubItems by ShareHubRepository.shared.items.collectAsState()
                val report = doctorState ?: PermissionDoctor.inspect(this)
                val manifest = CapabilityEvaluator.evaluate(
                    perms = report.snapshot,
                    tier2AgentConnected = false,
                    deviceName = "${Build.MANUFACTURER} ${Build.MODEL}",
                    osName = "Android ${Build.VERSION.RELEASE}",
                )

                CovalAppScreen(
                    serviceRunning = running,
                    discoveredPeers = peers,
                    shareHubItems = hubItems,
                    doctorReport = report,
                    manifest = manifest,
                    onToggleService = {
                        if (running) {
                            CovalForegroundService.stop(this)
                        } else {
                            CovalForegroundService.start(this)
                        }
                    },
                    onStageQuickText = { text ->
                        ShareHubRepository.shared.stageText(text, "手机快速暂存")
                    },
                    onPushClipboardNow = {
                        pushCurrentClipboard()
                    },
                    onOpenDoctorAction = { checkId ->
                        openSystemPermissionScreen(checkId)
                    },
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshDoctor()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleTileExtra(intent)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus && intent?.getBooleanExtra(ClipboardQuickTileService.EXTRA_PUSH_CLIPBOARD_FROM_TILE, false) == true) {
            intent.removeExtra(ClipboardQuickTileService.EXTRA_PUSH_CLIPBOARD_FROM_TILE)
            pushCurrentClipboard()
        }
    }

    private fun handleTileExtra(intent: Intent?) {
        if (intent?.getBooleanExtra(ClipboardQuickTileService.EXTRA_PUSH_CLIPBOARD_FROM_TILE, false) == true) {
            window.decorView.post { pushCurrentClipboard() }
        }
    }

    private fun pushCurrentClipboard() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        val text = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
        if (text.isNotBlank()) {
            clipboardCoordinator.recordLocalPush(text)
            ShareHubRepository.shared.stageText(text, "剪贴板快照")
            Toast.makeText(this, "已采集剪贴板准备同步到 Windows", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(this, "当前系统剪贴板为空", Toast.LENGTH_SHORT).show()
        }
    }

    private fun refreshDoctor() {
        doctorState = PermissionDoctor.inspect(this)
    }

    private fun openSystemPermissionScreen(checkId: String) {
        val intent = when (checkId) {
            "all_files" -> Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:$packageName"),
            )
            "notif_listener" -> Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
            "post_notif" -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    requestNotifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
                return
            }
            "battery" -> Intent(
                Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                Uri.parse("package:$packageName"),
            )
            "overlay" -> Intent(
                Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                Uri.parse("package:$packageName"),
            )
            else -> Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:$packageName"),
            )
        }
        runCatching { startActivity(intent) }
    }
}
