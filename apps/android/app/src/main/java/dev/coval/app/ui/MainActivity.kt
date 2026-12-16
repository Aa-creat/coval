package dev.coval.app.ui

import android.Manifest
import android.content.ClipData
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
import androidx.activity.enableEdgeToEdge
import android.util.Base64
import androidx.activity.result.contract.ActivityResultContracts
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import org.json.JSONObject
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.coval.app.comms.CallAlertTracker
import dev.coval.app.comms.ContactItem
import dev.coval.app.comms.SmsContactManager
import dev.coval.app.comms.SmsInboxItem
import dev.coval.app.doctor.DoctorReport
import dev.coval.app.doctor.PermissionDoctor
import dev.coval.app.model.CapabilityEvaluator
import dev.coval.app.service.ClipboardQuickTileService
import dev.coval.app.service.CovalForegroundService
import dev.coval.app.service.CovalNotificationListenerService
import dev.coval.app.sync.ClipboardSyncCoordinator
import dev.coval.app.sync.ShareHubRepository

class MainActivity : ComponentActivity() {
    private val clipboardCoordinator = ClipboardSyncCoordinator()
    private var doctorState by mutableStateOf<DoctorReport?>(null)
    private var smsItemsState by mutableStateOf<List<SmsInboxItem>>(emptyList())
    private var contactItemsState by mutableStateOf<List<ContactItem>>(emptyList())

    private val requestNotifLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) {
        refreshDoctor()
    }

    private val requestCommsPermissionsLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        refreshDoctor()
        refreshOptInComms()
    }

    private val qrScanLauncher = registerForActivityResult(ScanContract()) { result ->
        val contents = result.contents ?: return@registerForActivityResult
        if (contents.startsWith("coval://pair/")) {
            val b64 = contents.removePrefix("coval://pair/")
            runCatching {
                val jsonStr = String(Base64.decode(b64, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING), Charsets.UTF_8)
                val obj = JSONObject(jsonStr)
                val port = obj.optInt("port", 47890)
                val fp = obj.optString("fp")
                val candidates = mutableListOf<String>()
                val ipsArr = obj.optJSONArray("ips")
                if (ipsArr != null) {
                    for (i in 0 until ipsArr.length()) {
                        val ip = ipsArr.optString(i).trim()
                        if (ip.isNotEmpty() && ip != "0.0.0.0" && !candidates.contains(ip)) {
                            candidates.add(ip)
                        }
                    }
                }
                val host = obj.optString("host").trim()
                if (host.isNotEmpty() && host != "0.0.0.0" && !candidates.contains(host)) {
                    candidates.add(host)
                }
                if (candidates.isNotEmpty()) {
                    if (!CovalForegroundService.running.value) {
                        CovalForegroundService.start(this)
                    }
                    CovalForegroundService.connectPeerCandidates(candidates, port, fp)
                }
            }
        }
    }

    private val filePickerLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            CovalForegroundService.sendFileUri(this, uri)
            Toast.makeText(this, "正在通过 PQ QUIC 发送文件…", Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        refreshDoctor()
        refreshOptInComms()
        handleTileExtra(intent)

        setContent {
            CovalTheme {
                val running by CovalForegroundService.running.collectAsState()
                val peers by CovalForegroundService.discoveredPeers.collectAsState()
                val localIps by CovalForegroundService.localIps.collectAsState()
                val localPort by CovalForegroundService.localPort.collectAsState()
                val bluetoothConnected by CovalForegroundService.bluetoothConnected.collectAsState()
                val connectedPeerName by CovalForegroundService.connectedPeerName.collectAsState()
                val pendingPairing by CovalForegroundService.pendingPairing.collectAsState()
                val lastError by CovalForegroundService.lastError.collectAsState()
                val screenshotAutoSync by CovalForegroundService.screenshotAutoSyncEnabled.collectAsState()
                val autoSyncedScreenshots by CovalForegroundService.autoSyncedScreenshots.collectAsState()
                val hubItems by ShareHubRepository.shared.items.collectAsState()
                val latestOtp by CovalNotificationListenerService.latestOtp.collectAsState()
                val activeCall by CallAlertTracker.activeCall.collectAsState()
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
                    localIps = localIps,
                    localPort = localPort,
                    bluetoothConnected = bluetoothConnected,
                    connectedPeerName = connectedPeerName,
                    pendingPairing = pendingPairing,
                    connectionError = lastError,
                    onScanQrCode = {
                        val opts = ScanOptions().apply {
                            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                            setCaptureActivity(PortraitCaptureActivity::class.java)
                            setOrientationLocked(true)
                            setPrompt("请将电脑端 Coval 二维码置于框内")
                            setBeepEnabled(false)
                        }
                        qrScanLauncher.launch(opts)
                    },
                    onConnectPeer = { host, port ->
                        CovalForegroundService.connectPeer(host, port)
                    },
                    onApprovePairing = { fp ->
                        CovalForegroundService.approvePairing(fp)
                    },
                    onRejectPairing = { fp ->
                        CovalForegroundService.rejectPairing(fp)
                    },
                    onPickAndSendFile = {
                        filePickerLauncher.launch(arrayOf("*/*"))
                    },
                    shareHubItems = hubItems,
                    doctorReport = report,
                    manifest = manifest,
                    screenshotAutoSync = screenshotAutoSync,
                    autoSyncedScreenshots = autoSyncedScreenshots,
                    latestOtp = latestOtp,
                    smsItems = smsItemsState,
                    contacts = contactItemsState,
                    activeCall = activeCall,
                    onToggleService = {
                        if (running) {
                            CovalForegroundService.stop(this)
                        } else {
                            CovalForegroundService.start(this)
                        }
                    },
                    onToggleScreenshotAutoSync = { enabled ->
                        CovalForegroundService.setScreenshotAutoSync(this, enabled)
                    },
                    onStageQuickText = { text ->
                        ShareHubRepository.shared.stageText(text, "手机快速暂存")
                    },
                    onPushClipboardNow = {
                        pushCurrentClipboard()
                    },
                    onCopyOtp = { code ->
                        copyOtpToClipboard(code)
                    },
                    onRequestOptInCommsPermissions = {
                        requestOptInCommsPermissions()
                    },
                    onSearchContacts = { query ->
                        contactItemsState = SmsContactManager.searchContacts(this, query)
                    },
                    onSendSms = { address, body ->
                        val ok = SmsContactManager.sendSms(this, address, body)
                        Toast.makeText(
                            this,
                            if (ok) "短信已交由系统发送" else "请先开启短信发送权限或检查号码",
                            Toast.LENGTH_SHORT,
                        ).show()
                        if (ok) refreshOptInComms()
                    },
                    onSimulateCallAlert = {
                        CallAlertTracker.onIncomingCall("+8613800138000", "林然")
                    },
                    onDismissCallAlert = { callId ->
                        CallAlertTracker.dismiss(callId)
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
        refreshOptInComms()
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
            CovalForegroundService.sendClipboard(text)
            Toast.makeText(this, "已发送剪贴板到 Windows", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(this, "当前系统剪贴板为空", Toast.LENGTH_SHORT).show()
        }
    }

    private fun copyOtpToClipboard(code: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        cm?.setPrimaryClip(ClipData.newPlainText("Coval OTP", code))
        clipboardCoordinator.recordLocalPush(code)
        ShareHubRepository.shared.stageText(code, "验证码 $code")
        Toast.makeText(this, "验证码 $code 已复制并同步中转站", Toast.LENGTH_SHORT).show()
    }

    private fun requestOptInCommsPermissions() {
        requestCommsPermissionsLauncher.launch(
            arrayOf(
                Manifest.permission.READ_SMS,
                Manifest.permission.SEND_SMS,
                Manifest.permission.READ_CONTACTS,
                Manifest.permission.READ_PHONE_STATE,
            ),
        )
    }

    private fun refreshDoctor() {
        doctorState = PermissionDoctor.inspect(this)
    }

    private fun refreshOptInComms() {
        smsItemsState = SmsContactManager.loadRecentSms(this)
        contactItemsState = SmsContactManager.searchContacts(this, "")
    }

    private fun openSystemPermissionScreen(checkId: String) {
        when (checkId) {
            "sms_opt_in", "contacts_opt_in", "call_alert_opt_in" -> {
                requestOptInCommsPermissions()
                return
            }
            "post_notif" -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    requestNotifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
                return
            }
        }
        val intent = when (checkId) {
            "all_files" -> Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:$packageName"),
            )
            "notif_listener" -> Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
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
