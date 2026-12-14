package dev.coval.app.doctor

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.provider.Settings
import androidx.core.content.ContextCompat
import dev.coval.app.model.PermissionSnapshot
import dev.coval.app.service.CovalNotificationListenerService

enum class OemRomKind(val displayName: String) {
    HYPEROS("小米 / 红米 (HyperOS / MIUI)"),
    COLOROS("OPPO / 一加 / 真我 (ColorOS)"),
    ORIGINOS("vivo / iQOO (OriginOS)"),
    ONEUI("三星 (OneUI)"),
    AOSP("类原生 Android / Pixel / 其他品牌"),
}

enum class CheckSeverity {
    OK,
    RECOMMENDED,
    ACTION_REQUIRED,
}

data class DoctorCheckItem(
    val id: String,
    val title: String,
    val description: String,
    val granted: Boolean,
    val severity: CheckSeverity,
    val actionHint: String,
)

data class DoctorReport(
    val romKind: OemRomKind,
    val snapshot: PermissionSnapshot,
    val items: List<DoctorCheckItem>,
    val oemGuidance: List<String>,
    val needsRestrictedSettingsGuide: Boolean,
) {
    val tier1CoreReady: Boolean
        get() = snapshot.notificationListener && snapshot.allFilesAccess
}

object PermissionDoctor {
    fun detectOemRom(manufacturer: String, brand: String, display: String): OemRomKind {
        val combined = "$manufacturer $brand $display".lowercase()
        return when {
            combined.contains("xiaomi") || combined.contains("redmi") || combined.contains("poco") || combined.contains("hyperos") || combined.contains("miui") -> OemRomKind.HYPEROS
            combined.contains("oppo") || combined.contains("oneplus") || combined.contains("realme") -> OemRomKind.COLOROS
            combined.contains("vivo") || combined.contains("iqoo") -> OemRomKind.ORIGINOS
            combined.contains("samsung") -> OemRomKind.ONEUI
            else -> OemRomKind.AOSP
        }
    }

    fun inspect(context: Context): DoctorReport {
        val postNotif = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }

        val enabledListeners = Settings.Secure.getString(
            context.contentResolver,
            "enabled_notification_listeners",
        ).orEmpty()
        val expectedComponent = ComponentName(context, CovalNotificationListenerService::class.java).flattenToString()
        val notifListener = enabledListeners.contains(expectedComponent)

        val allFiles = Environment.isExternalStorageManager()
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val batteryUnrestricted = pm?.isIgnoringBatteryOptimizations(context.packageName) ?: false
        val overlay = Settings.canDrawOverlays(context)
        val smsAccess = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.READ_SMS,
        ) == PackageManager.PERMISSION_GRANTED
        val contactsAccess = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.READ_CONTACTS,
        ) == PackageManager.PERMISSION_GRANTED
        val phoneStateAccess = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.READ_PHONE_STATE,
        ) == PackageManager.PERMISSION_GRANTED

        val snapshot = PermissionSnapshot(
            postNotifications = postNotif,
            notificationListener = notifListener,
            allFilesAccess = allFiles,
            batteryUnrestricted = batteryUnrestricted,
            systemOverlay = overlay,
            smsAccess = smsAccess,
            contactsAccess = contactsAccess,
            phoneStateAccess = phoneStateAccess,
        )
        val rom = detectOemRom(Build.MANUFACTURER, Build.BRAND, Build.DISPLAY)
        val isSideloadSensitive = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
        return buildReport(snapshot, rom, isSideloadSensitive)
    }

    fun buildReport(
        snapshot: PermissionSnapshot,
        rom: OemRomKind,
        android13PlusSideload: Boolean,
    ): DoctorReport {
        val items = listOf(
            DoctorCheckItem(
                id = "all_files",
                title = "所有文件访问权 (Share Hub / 盘符挂载)",
                description = "用于在无 ADB 情况下读写手机文件与同步相册截图。",
                granted = snapshot.allFilesAccess,
                severity = if (snapshot.allFilesAccess) CheckSeverity.OK else CheckSeverity.ACTION_REQUIRED,
                actionHint = "前往系统设置授予“所有文件管理权限”",
            ),
            DoctorCheckItem(
                id = "notif_listener",
                title = "通知使用权 (同步通知与电脑回复)",
                description = "一次授予，重启后保持有效；支持验证码提取与直接回复。",
                granted = snapshot.notificationListener,
                severity = if (snapshot.notificationListener) CheckSeverity.OK else CheckSeverity.ACTION_REQUIRED,
                actionHint = if (android13PlusSideload && !snapshot.notificationListener) {
                    "若开关呈灰色：应用信息 → 右上角⋮ → 允许受限设置后再开启"
                } else {
                    "前往“通知使用权”勾选 Coval"
                },
            ),
            DoctorCheckItem(
                id = "post_notif",
                title = "常驻连接通知权限",
                description = "维持前台连接服务与文件传输进度提示。",
                granted = snapshot.postNotifications,
                severity = if (snapshot.postNotifications) CheckSeverity.OK else CheckSeverity.RECOMMENDED,
                actionHint = "允许 Coval 发送通知",
            ),
            DoctorCheckItem(
                id = "battery",
                title = "电池优化无限制 (防后台断连)",
                description = "防止息屏后系统强行杀掉局域网 QUIC 服务。",
                granted = snapshot.batteryUnrestricted,
                severity = if (snapshot.batteryUnrestricted) CheckSeverity.OK else CheckSeverity.RECOMMENDED,
                actionHint = "在电池设置中选择“无限制”",
            ),
            DoctorCheckItem(
                id = "overlay",
                title = "悬浮窗权限 (Share Hub 侧边条 & 跨屏光标)",
                description = "按需开启：用于任意界面拖入中转站或 Tier 1 跨屏键鼠指针。",
                granted = snapshot.systemOverlay,
                severity = if (snapshot.systemOverlay) CheckSeverity.OK else CheckSeverity.RECOMMENDED,
                actionHint = "在“显示在其他应用上层”中允许 Coval",
            ),
            DoctorCheckItem(
                id = "sms_opt_in",
                title = "短信读写权限 (可选 · Phase 2)",
                description = "显式按需授权：用于电脑收发完整短信历史；不开启也可通过通知流提取验证码。",
                granted = snapshot.smsAccess,
                severity = if (snapshot.smsAccess) CheckSeverity.OK else CheckSeverity.RECOMMENDED,
                actionHint = "在“通讯”页按需开启短信同步",
            ),
            DoctorCheckItem(
                id = "contacts_opt_in",
                title = "联系人读取权限 (可选 · Phase 2)",
                description = "显式按需授权：在电脑端显示短信与来电对应的联系人姓名并支持检索。",
                granted = snapshot.contactsAccess,
                severity = if (snapshot.contactsAccess) CheckSeverity.OK else CheckSeverity.RECOMMENDED,
                actionHint = "在“通讯”页按需开启联系人查询",
            ),
            DoctorCheckItem(
                id = "call_alert_opt_in",
                title = "通话状态权限 (可选 · 来电提醒)",
                description = "显式按需授权：手机响铃时在 Windows 桌面弹出低延迟来电横幅。",
                granted = snapshot.phoneStateAccess,
                severity = if (snapshot.phoneStateAccess) CheckSeverity.OK else CheckSeverity.RECOMMENDED,
                actionHint = "在“通讯”页按需开启来电提醒",
            ),
        )

        val oemGuidance = when (rom) {
            OemRomKind.HYPEROS -> listOf(
                "在系统设置 → 应用管理 → Coval 中开启“自启动”",
                "省电策略设为“无限制”，并在最近任务界面下拉锁定 Coval",
                "若日后需插 USB 使用 Tier 2，请在开发者选项开启“USB 调试（安全设置）”",
            )
            OemRomKind.COLOROS -> listOf(
                "在应用详情 → 耗电管理 中开启“允许完全后台行为”和“允许自启动”",
                "在多任务界面将 Coval 卡片上锁防止一键清理",
            )
            OemRomKind.ORIGINOS -> listOf(
                "在 i管家 / 应用管理 中开启“允许后台高耗电”和“自启动”",
                "确保悬浮窗权限已打开以使用 Share Hub 侧边快速拖放",
            )
            OemRomKind.ONEUI -> listOf(
                "在 设置 → 应用程序 → Coval → 电池 中设为“不受限制”",
                "避免将 Coval 加入“深度休眠应用程序”列表",
            )
            OemRomKind.AOSP -> listOf(
                "在应用电池设置中选择“不受限制 (Unrestricted)”即可稳定后台常驻",
                "Android 13+ 侧载安装若遇受限开关置灰，请在应用信息右上角点击“允许受限设置”",
            )
        }

        return DoctorReport(
            romKind = rom,
            snapshot = snapshot,
            items = items,
            oemGuidance = oemGuidance,
            needsRestrictedSettingsGuide = android13PlusSideload && !snapshot.notificationListener,
        )
    }
}
