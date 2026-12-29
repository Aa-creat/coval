package dev.coval.app.ui

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner

data class PermissionStatusItem(
    val title: String,
    val description: String,
    val granted: Boolean,
    val actionLabel: String,
    val onAction: () -> Unit
)

fun countGrantedPermissions(context: Context): Pair<Int, Int> {
    val items = listOf(
        isAllFilesAccessGranted(),
        isNotificationPermissionGranted(context),
        isBluetoothPermissionsGranted(context),
        isCameraPermissionGranted(context),
        isRecordAudioPermissionGranted(context),
        isAccessibilityServiceEnabled(context),
        isBatteryOptimizationIgnored(context),
        isNotificationListenerEnabled(context)
    )
    return items.count { it } to items.size
}

@Composable
fun PermissionsSubPage(
    onBack: () -> Unit,
    onRequestNotificationPermission: () -> Unit,
    onRequestBatteryOptimizationExemption: () -> Unit,
    onOpenAppBackgroundSettings: () -> Unit,
    isExpandedScreen: Boolean = false
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var refreshTick by remember { mutableIntStateOf(0) }
    val runtimePermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { refreshTick++ }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) refreshTick++
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val items = remember(refreshTick) {
        listOf(
            PermissionStatusItem(
                title = "所有文件访问权限",
                description = "用于将本机完整根目录挂载到电脑资源管理器，支持直接复制、剪切与粘贴",
                granted = isAllFilesAccessGranted(),
                actionLabel = "前往授权",
                onAction = { openAllFilesAccessSettings(context) }
            ),
            PermissionStatusItem(
                title = "通知权限",
                description = "用于显示常驻连接状态，避免后台服务被系统异常回收",
                granted = isNotificationPermissionGranted(context),
                actionLabel = "前往开启",
                onAction = {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        onRequestNotificationPermission()
                    } else {
                        openAppNotificationSettings(context)
                    }
                }
            ),
            PermissionStatusItem(
                title = "附近设备与局域网权限",
                description = "用于局域网设备互联、近场蓝牙唤醒与熄屏防冻结保活",
                granted = isBluetoothPermissionsGranted(context),
                actionLabel = "前往设置",
                onAction = { onOpenAppBackgroundSettings() }
            ),
            PermissionStatusItem(
                title = "相机权限（手机虚拟摄像头）",
                description = "用于将本机前置/后置摄像头作为电脑的实时虚拟摄像头",
                granted = isCameraPermissionGranted(context),
                actionLabel = "前往授权",
                onAction = {
                    if (isCameraPermissionGranted(context)) onOpenAppBackgroundSettings()
                    else runtimePermLauncher.launch(Manifest.permission.CAMERA)
                }
            ),
            PermissionStatusItem(
                title = "麦克风权限（投屏伴音与虚拟麦克风）",
                description = "用于投屏同步本机系统声音，以及向电脑传输实时语音",
                granted = isRecordAudioPermissionGranted(context),
                actionLabel = "前往授权",
                onAction = {
                    if (isRecordAudioPermissionGranted(context)) onOpenAppBackgroundSettings()
                    else runtimePermLauncher.launch(Manifest.permission.RECORD_AUDIO)
                }
            ),
            PermissionStatusItem(
                title = "无障碍服务（跨屏反控）",
                description = "用于允许电脑或已配对设备通过鼠标/触控反向操作本机屏幕",
                granted = isAccessibilityServiceEnabled(context),
                actionLabel = "前往开启",
                onAction = { openAccessibilitySettings(context) }
            ),
            PermissionStatusItem(
                title = "忽略电池优化",
                description = "减少息屏休眠导致的连接中断，保持稳定在线",
                granted = isBatteryOptimizationIgnored(context),
                actionLabel = "前往放行",
                onAction = { onRequestBatteryOptimizationExemption() }
            ),
            PermissionStatusItem(
                title = "通知使用权（通知互通）",
                description = "用于在电脑端查看并回复本机收到的通知消息",
                granted = isNotificationListenerEnabled(context),
                actionLabel = "前往开启",
                onAction = { openNotificationListenerSettings(context) }
            )
        )
    }

    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .then(if (isExpandedScreen) Modifier.widthIn(max = 960.dp) else Modifier)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = if (isExpandedScreen) 28.dp else 16.dp, vertical = if (isExpandedScreen) 16.dp else 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "返回设置")
                }
                Text(text = "权限管理", style = MaterialTheme.typography.titleLarge)
            }

            items.forEach { item ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = item.title,
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = if (item.granted) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer
                            ) {
                                Text(
                                    text = if (item.granted) "已获得" else "未获得",
                                    style = MaterialTheme.typography.labelMedium,
                                    maxLines = 1,
                                    softWrap = false,
                                    color = if (item.granted) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                )
                            }
                        }
                        Text(
                            text = item.description,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (item.granted) {
                            OutlinedButton(onClick = item.onAction, shape = RoundedCornerShape(18.dp)) {
                                Text("查看设置")
                            }
                        } else {
                            Button(onClick = item.onAction, shape = RoundedCornerShape(18.dp)) {
                                Text(item.actionLabel)
                            }
                        }
                    }
                }
            }

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLowest
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(text = "后台运行与自启动建议", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "如需在熄屏后保持更稳定的后台保活，可在系统应用详情 → 耗电管理中开启「允许完全后台行为」。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedButton(onClick = onOpenAppBackgroundSettings) {
                        Text("打开应用详情")
                    }
                }
            }
        }
    }
}

private fun isAllFilesAccessGranted(): Boolean =
    Build.VERSION.SDK_INT < Build.VERSION_CODES.R || Environment.isExternalStorageManager()

private fun isNotificationPermissionGranted(context: Context): Boolean =
    Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

private fun isBluetoothPermissionsGranted(context: Context): Boolean {
    val btOk = Build.VERSION.SDK_INT < Build.VERSION_CODES.S ||
        (ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_ADVERTISE) == PackageManager.PERMISSION_GRANTED &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED)
    val p2pOk = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
        ContextCompat.checkSelfPermission(context, Manifest.permission.NEARBY_WIFI_DEVICES) == PackageManager.PERMISSION_GRANTED
    val lanOk = Build.VERSION.SDK_INT < 37 ||
        ContextCompat.checkSelfPermission(context, "android.permission.ACCESS_LOCAL_NETWORK") == PackageManager.PERMISSION_GRANTED
    return btOk && p2pOk && lanOk
}

private fun isCameraPermissionGranted(context: Context): Boolean =
    ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

private fun isRecordAudioPermissionGranted(context: Context): Boolean =
    ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED

private fun isAccessibilityServiceEnabled(context: Context): Boolean {
    if (dev.coval.app.service.CovalAccessibilityService.isRunning()) return true
    val flat = Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).orEmpty()
    if (flat.isBlank()) return false
    val expected = android.content.ComponentName(context, dev.coval.app.service.CovalAccessibilityService::class.java)
    val full = expected.flattenToString()
    val short = expected.flattenToShortString()
    return flat.split(':').any { it.equals(full, ignoreCase = true) || it.equals(short, ignoreCase = true) }
}

private fun isBatteryOptimizationIgnored(context: Context): Boolean =
    context.getSystemService(PowerManager::class.java)?.isIgnoringBatteryOptimizations(context.packageName) == true

private fun isNotificationListenerEnabled(context: Context): Boolean {
    val flat = Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners").orEmpty()
    return flat.contains(context.packageName)
}

private fun openAllFilesAccessSettings(context: Context) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        val intent = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:${context.packageName}"))
        runCatching { context.startActivity(intent) }.onFailure {
            runCatching { context.startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)) }
        }
    }
}

private fun openAppNotificationSettings(context: Context) {
    val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
    runCatching { context.startActivity(intent) }
}

private fun openNotificationListenerSettings(context: Context) {
    runCatching { context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) }
}

private fun openAccessibilitySettings(context: Context) {
    runCatching { context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
}
