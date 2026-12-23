package dev.coval.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import dev.coval.app.ui.theme.CovalThemeStore
import dev.coval.app.ui.theme.ThemePreference

@Composable
fun SettingsTab(
    themePreference: ThemePreference,
    hasNotificationPermission: Boolean,
    isBatteryOptimizationIgnored: Boolean,
    diagnosticSummary: String?,
    onToggleDynamicColor: (Boolean) -> Unit,
    onSelectSeedColor: (String) -> Unit,
    onRequestNotificationPermission: () -> Unit,
    onRequestBatteryOptimizationExemption: () -> Unit,
    onOpenAppBackgroundSettings: () -> Unit,
    onExportDiagnosticSnapshot: () -> Unit,
    isExpandedScreen: Boolean = false
) {
    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .then(if (isExpandedScreen) Modifier.widthIn(max = 960.dp) else Modifier)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = if (isExpandedScreen) 28.dp else 16.dp, vertical = if (isExpandedScreen) 16.dp else 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
        // Theme & Dynamic Color / Seed Color Card
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Palette,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Text(text = "主题与配色", style = MaterialTheme.typography.titleLarge)
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(text = "跟随系统自动取色", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "根据壁纸自动生成全应用配色",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = themePreference.useDynamicColor,
                        onCheckedChange = onToggleDynamicColor
                    )
                }

                Text(
                    text = "自选主题种子色",
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    text = if (themePreference.useDynamicColor) {
                        "点选任意颜色将自动切换为自定义种子色配色"
                    } else {
                        "已根据所选种子色实时生成全应用明暗配色"
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    CovalThemeStore.seedOptions.forEach { option ->
                        val selected = !themePreference.useDynamicColor && themePreference.seedId == option.id
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(44.dp)
                                    .clip(CircleShape)
                                    .background(option.seed)
                                    .then(
                                        if (selected) {
                                            Modifier.border(3.dp, MaterialTheme.colorScheme.onSurface, CircleShape)
                                        } else {
                                            Modifier
                                        }
                                    )
                                    .clickable { onSelectSeedColor(option.id) },
                                contentAlignment = Alignment.Center
                            ) {
                                if (selected) {
                                    Icon(
                                        imageVector = Icons.Rounded.Check,
                                        contentDescription = option.label,
                                        tint = Color.White,
                                        modifier = Modifier.size(22.dp)
                                    )
                                }
                            }
                            Text(
                                text = option.label,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }

        // Connection & Notification Permissions Card
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Notifications,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Text(text = "连接与通知", style = MaterialTheme.typography.titleLarge)
                }

                Text(
                    text = if (hasNotificationPermission) "通知权限：已授权，常驻连接状态正常显示" else "通知权限：未授权，建议开启以保持后台稳定",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                if (!hasNotificationPermission) {
                    Button(
                        onClick = onRequestNotificationPermission,
                        shape = RoundedCornerShape(20.dp)
                    ) {
                        Text("授予通知权限")
                    }
                }

                Text(
                    text = if (isBatteryOptimizationIgnored) {
                        "电池优化白名单：已加入。若息屏或切后台仍断连，请在下方系统设置 → 耗电管理中开启「允许完全后台行为」"
                    } else {
                        "后台保活：受系统省电限制，建议放行电池优化并在系统「耗电管理」中开启「允许完全后台行为」"
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                if (!isBatteryOptimizationIgnored) {
                    Button(
                        onClick = onRequestBatteryOptimizationExemption,
                        shape = RoundedCornerShape(20.dp)
                    ) {
                        Text("放行后台电池优化")
                    }
                }

                OutlinedButton(
                    onClick = onOpenAppBackgroundSettings,
                    shape = RoundedCornerShape(20.dp)
                ) {
                    Text("前往系统后台运行设置")
                }
            }
        }

        EdgeRelaySettingsCard()

        // Utility diagnostics (tucked cleanly inside Settings, never in main nav)
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainer
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(text = "隐私与诊断", style = MaterialTheme.typography.titleMedium)
                diagnosticSummary?.let {
                    Text(
                        text = it,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                OutlinedButton(
                    onClick = onExportDiagnosticSnapshot,
                    shape = RoundedCornerShape(20.dp)
                ) {
                    Text("生成脱敏诊断记录")
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))
        }
    }
}
