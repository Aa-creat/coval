package dev.coval.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.coval.app.ime.CovalGboardBridgeSecurity

/**
 * Settings card for Gboard Synergy Bridge pairing & status.
 * Uses plain, user-friendly Chinese copy with zero protocol jargon.
 */
@Composable
fun GboardBridgeSettingsCard() {
    val context = LocalContext.current
    val state by CovalGboardBridgeSecurity.uiState.collectAsState()

    LaunchedEffect(Unit) {
        CovalGboardBridgeSecurity.init(context)
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.Keyboard,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary
                )
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Text(
                        text = "输入法协同通道",
                        style = MaterialTheme.typography.titleLarge
                    )
                    Text(
                        text = state.statusMessage,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Text(
                text = "配对后可在投屏时直接用电脑输入法打字，并支持后台自动同步剪贴板。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            val pending = state.pendingRequest
            if (pending != null) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.secondaryContainer
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            text = "确认配对验证码：${pending.sas4Digits}",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                        Text(
                            text = "请核对输入法界面显示的 4 位数字一致后再批准。",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Button(
                                onClick = { CovalGboardBridgeSecurity.approvePendingPair(context) },
                                shape = RoundedCornerShape(20.dp)
                            ) {
                                Text("批准配对")
                            }
                            OutlinedButton(
                                onClick = { CovalGboardBridgeSecurity.rejectPendingPair() },
                                shape = RoundedCornerShape(20.dp)
                            ) {
                                Text("拒绝")
                            }
                        }
                    }
                }
            } else {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (!state.isPairingArmed) {
                        FilledTonalButton(
                            onClick = { CovalGboardBridgeSecurity.armPairingWindow() },
                            shape = RoundedCornerShape(20.dp)
                        ) {
                            Text(if (state.isPaired) "重新配对" else "开启 60 秒配对窗口")
                        }
                    } else {
                        OutlinedButton(
                            onClick = { CovalGboardBridgeSecurity.cancelPairingWindow() },
                            shape = RoundedCornerShape(20.dp)
                        ) {
                            Text("取消配对窗口")
                        }
                    }
                    if (state.isPaired) {
                        OutlinedButton(
                            onClick = { CovalGboardBridgeSecurity.unpair(context) },
                            shape = RoundedCornerShape(20.dp)
                        ) {
                            Text("解除配对")
                        }
                    }
                }
            }
        }
    }
}
