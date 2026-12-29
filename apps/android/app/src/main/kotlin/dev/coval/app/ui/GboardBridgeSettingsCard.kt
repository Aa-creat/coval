package dev.coval.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import dev.coval.app.ime.CovalGboardBridgeSecurity

/**
 * Settings card for Gboard Synergy Bridge pairing & status.
 * Provides a dedicated focusable numeric text field while pairing is active so users can summon
 * Gboard, tap the Coval Access Point, and verify the 4-digit SAS code in place.
 */
@Composable
fun GboardBridgeSettingsCard() {
    val context = LocalContext.current
    val state by CovalGboardBridgeSecurity.uiState.collectAsState()
    val keyboardController = LocalSoftwareKeyboardController.current
    val pairingFocusRequester = remember { FocusRequester() }
    var pairingInputText by remember { mutableStateOf("") }

    LaunchedEffect(Unit) {
        CovalGboardBridgeSecurity.init(context)
    }

    LaunchedEffect(state.isPairingArmed, state.pendingRequest) {
        if (state.pendingRequest == null) {
            pairingInputText = ""
        }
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
            if (state.isPairingArmed || pending != null) {
                LaunchedEffect(state.isPairingArmed, state.pairingExpiresAtMonoMs) {
                    if (state.isPairingArmed) {
                        val focused = runCatching {
                            pairingFocusRequester.requestFocus()
                            true
                        }.getOrDefault(false)
                        if (focused) {
                            keyboardController?.show()
                        }
                        val remainMs = state.pairingExpiresAtMonoMs - android.os.SystemClock.elapsedRealtime()
                        if (remainMs > 0L) kotlinx.coroutines.delay(remainMs)
                        CovalGboardBridgeSecurity.cancelPairingWindow()
                    }
                }

                OutlinedTextField(
                    value = pairingInputText,
                    onValueChange = { pairingInputText = it.take(16) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .focusRequester(pairingFocusRequester),
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    shape = RoundedCornerShape(16.dp),
                    label = { Text("拉起 Gboard 配对输入框") },
                    placeholder = { Text("点此拉起 Gboard，点击工具栏「Coval 协同」") },
                    supportingText = {
                        val matched = pending != null && pairingInputText.trim() == pending.sas4Digits
                        Text(
                            when {
                                matched -> "已匹配配对码 ${pending.sas4Digits}，核对一致可直接批准。"
                                pending != null -> "核对上方 4 位配对码后点击批准即可完成配对。"
                                else -> "点击工具栏「Coval 协同」后会自动发起握手并填入 4 位配对码。"
                            }
                        )
                    }
                )
            }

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
                            text = "请求应用：${pending.callerPkg} · 证书 ${pending.callerCertSha256.take(12)}",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                        Text(
                            text = "请核对 Gboard 显示或自动填入的 4 位数字及应用信息一致后再批准。",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Button(
                                onClick = {
                                    keyboardController?.hide()
                                    CovalGboardBridgeSecurity.approvePendingPair(context)
                                },
                                shape = RoundedCornerShape(20.dp)
                            ) {
                                Text("批准配对")
                            }
                            OutlinedButton(
                                onClick = {
                                    keyboardController?.hide()
                                    CovalGboardBridgeSecurity.rejectPendingPair()
                                },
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
                            onClick = {
                                keyboardController?.hide()
                                CovalGboardBridgeSecurity.cancelPairingWindow()
                            },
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