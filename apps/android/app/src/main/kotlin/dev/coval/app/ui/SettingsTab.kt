package dev.coval.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import dev.coval.app.ui.theme.CovalMd3ePalette
import dev.coval.app.ui.theme.CovalShapeTokens
import dev.coval.app.ui.theme.CovalThemeStore
import dev.coval.app.ui.theme.SeedColorPickerDialog
import dev.coval.app.ui.theme.ThemePreference

@OptIn(ExperimentalLayoutApi::class)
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
    val context = LocalContext.current
    var showPermissionsPage by remember { mutableStateOf(false) }
    var showCustomColorPicker by remember { mutableStateOf(false) }

    if (showCustomColorPicker) {
        SeedColorPickerDialog(
            initialSeed = CovalThemeStore.resolveSeedColor(themePreference.seedId),
            onDismiss = { showCustomColorPicker = false },
            onConfirm = { picked ->
                showCustomColorPicker = false
                onSelectSeedColor("custom:${CovalMd3ePalette.toHex(picked)}")
            }
        )
    }

    if (showPermissionsPage) {
        BackHandler { showPermissionsPage = false }
        PermissionsSubPage(
            onBack = { showPermissionsPage = false },
            onRequestNotificationPermission = onRequestNotificationPermission,
            onRequestBatteryOptimizationExemption = onRequestBatteryOptimizationExemption,
            onOpenAppBackgroundSettings = onOpenAppBackgroundSettings,
            isExpandedScreen = isExpandedScreen
        )
        return
    }

    val lifecycleOwner = LocalLifecycleOwner.current
    var permissionRefreshTick by remember { mutableIntStateOf(0) }
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) permissionRefreshTick++
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    val (grantedCount, totalCount) = remember(
        permissionRefreshTick,
        hasNotificationPermission,
        isBatteryOptimizationIgnored
    ) { countGrantedPermissions(context) }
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
            shape = MaterialTheme.shapes.extraLarge,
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
                    text = "自选主题色",
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    text = if (themePreference.useDynamicColor) {
                        "点选任意颜色将自动切换为自定义主题配色"
                    } else {
                        "已根据所选主题色实时生成全应用明暗配色"
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    CovalThemeStore.seedOptions.forEach { option ->
                        val isSelected = !themePreference.useDynamicColor && themePreference.seedId == option.id
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(48.dp)
                                    .clip(CircleShape)
                                    .semantics {
                                        role = Role.RadioButton
                                        selected = isSelected
                                        contentDescription = "选择主题色：${option.label}"
                                    }
                                    .clickable { onSelectSeedColor(option.id) },
                                contentAlignment = Alignment.Center
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(42.dp)
                                        .clip(CircleShape)
                                        .background(option.seed)
                                        .then(
                                            if (isSelected) {
                                                Modifier.border(3.dp, MaterialTheme.colorScheme.onSurface, CircleShape)
                                            } else {
                                                Modifier
                                            }
                                        ),
                                    contentAlignment = Alignment.Center
                                ) {
                                    if (isSelected) {
                                        Icon(
                                            imageVector = Icons.Rounded.Check,
                                            contentDescription = null,
                                            tint = CovalMd3ePalette.bestOnColor(option.seed),
                                            modifier = Modifier.size(22.dp)
                                        )
                                    }
                                }
                            }
                            Text(
                                text = option.label,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    val isCustomSelected = !themePreference.useDynamicColor && CovalThemeStore.isCustomSeed(themePreference.seedId)
                    val customSeedColor = CovalThemeStore.resolveSeedColor(themePreference.seedId)
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(48.dp)
                                .clip(CircleShape)
                                .semantics {
                                    role = Role.RadioButton
                                    selected = isCustomSelected
                                    contentDescription = if (isCustomSelected) {
                                        "自定义主题色：${CovalMd3ePalette.toHex(customSeedColor)}"
                                    } else {
                                        "自定义主题色"
                                    }
                                }
                                .clickable { showCustomColorPicker = true },
                            contentAlignment = Alignment.Center
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(42.dp)
                                    .clip(CircleShape)
                                    .background(if (isCustomSelected) customSeedColor else MaterialTheme.colorScheme.surfaceContainerHighest)
                                    .border(
                                        width = if (isCustomSelected) 3.dp else 1.5.dp,
                                        color = if (isCustomSelected) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.outline,
                                        shape = CircleShape
                                    ),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Palette,
                                    contentDescription = null,
                                    tint = if (isCustomSelected) CovalMd3ePalette.bestOnColor(customSeedColor) else MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(22.dp)
                                )
                            }
                        }
                        Text(
                            text = if (isCustomSelected) CovalMd3ePalette.toHex(customSeedColor) else "自选",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        // Permissions Submenu Entry Card
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { showPermissionsPage = true },
            shape = MaterialTheme.shapes.extraLarge,
            color = MaterialTheme.colorScheme.surfaceContainerLow
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Security,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        Text(
                            text = "权限管理",
                            style = MaterialTheme.typography.titleLarge,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "已获得 $grantedCount / $totalCount 项核心权限 · 点开查看并一键跳转授权",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                    contentDescription = "进入权限管理",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        GboardBridgeSettingsCard()

        EdgeRelaySettingsCard()

        // Utility diagnostics (tucked cleanly inside Settings, never in main nav)
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = MaterialTheme.shapes.extraLarge,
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
                    shape = CovalShapeTokens.LargeIncreased
                ) {
                    Text("生成脱敏诊断记录")
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))
        }
    }
}
