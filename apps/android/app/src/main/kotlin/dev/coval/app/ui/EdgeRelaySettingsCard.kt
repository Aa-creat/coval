package dev.coval.app.ui

import android.content.Context
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudQueue
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import dev.coval.app.security.AndroidEdgeCredentialStore
import dev.coval.core.transport.EdgeDoorbellClient
import dev.coval.core.transport.EdgeSecretEnvelope
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class EdgeRelayConfig(
    val baseUrl: String,
    val issueToken: String,
    val localStandbyListenerEnabled: Boolean = false
)

object EdgeRelayConfigStore {
    private const val PREF_NAME = "coval_edge_relay"
    private const val KEY_URL = "base_url"
    private const val KEY_TOKEN_LEGACY = "issue_token"
    private const val KEY_TOKEN_ENC = "issue_token_enc"
    private const val KEY_LOCAL_STANDBY = "local_standby_enabled"

    fun load(context: Context): EdgeRelayConfig {
        AndroidEdgeCredentialStore.ensureRegistered()
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val url = prefs.getString(KEY_URL, "").orEmpty()
        val localStandby = prefs.getBoolean(KEY_LOCAL_STANDBY, false)
        val enc = prefs.getString(KEY_TOKEN_ENC, "").orEmpty()
        val legacy = prefs.getString(KEY_TOKEN_LEGACY, "").orEmpty()
        var token = ""
        if (enc.startsWith(EdgeSecretEnvelope.TOKEN_PREFIX)) {
            token = runCatching { AndroidEdgeCredentialStore.decryptToken(enc) }.getOrDefault("")
        }
        if (legacy.isNotEmpty()) {
            if (token.isEmpty()) token = legacy
            // Auto-migrate legacy plaintext token to AndroidKeyStore AES-256-GCM and erase plaintext key.
            runCatching {
                val migrated = AndroidEdgeCredentialStore.encryptToken(token)
                prefs.edit().putString(KEY_TOKEN_ENC, migrated).remove(KEY_TOKEN_LEGACY).apply()
            }
        }
        return EdgeRelayConfig(
            baseUrl = url,
            issueToken = token,
            localStandbyListenerEnabled = localStandby
        )
    }

    fun save(context: Context, config: EdgeRelayConfig) {
        AndroidEdgeCredentialStore.ensureRegistered()
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val url = config.baseUrl.trim()
        val token = config.issueToken.trim()
        prefs.edit().apply {
            if (url.isEmpty() && token.isEmpty()) {
                remove(KEY_URL)
                remove(KEY_TOKEN_ENC)
                remove(KEY_TOKEN_LEGACY)
            } else {
                putString(KEY_URL, url)
                if (token.isEmpty()) {
                    remove(KEY_TOKEN_ENC)
                    remove(KEY_TOKEN_LEGACY)
                } else {
                    val encrypted = runCatching { AndroidEdgeCredentialStore.encryptToken(token) }.getOrDefault("")
                    if (encrypted.isNotEmpty()) {
                        putString(KEY_TOKEN_ENC, encrypted)
                        remove(KEY_TOKEN_LEGACY)
                    }
                }
            }
            putBoolean(KEY_LOCAL_STANDBY, config.localStandbyListenerEnabled)
        }.apply()
        dev.coval.app.network.WanAutoDialCoordinator.notifyStateChanged()
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EdgeRelaySettingsCard() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val initial = remember { EdgeRelayConfigStore.load(context) }
    var baseUrl by remember { mutableStateOf(initial.baseUrl) }
    // Security: never pre-fill decrypted token plaintext into the text field.
    var savedToken by remember { mutableStateOf(initial.issueToken) }
    var tokenInput by remember { mutableStateOf("") }
    var localStandbyEnabled by remember { mutableStateOf(initial.localStandbyListenerEnabled) }
    var showOverlay by remember { mutableStateOf(false) }
    var statusText by remember {
        mutableStateOf(
            if (initial.baseUrl.isBlank()) "未配置（纯局域网与近场蓝牙模式）"
            else "已配置自托管远程唤醒服务"
        )
    }

    Surface(
        modifier = Modifier.fillMaxWidth().clickable { showOverlay = true },
        shape = RoundedCornerShape(28.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(Icons.Rounded.CloudQueue, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text("远程唤醒服务", style = MaterialTheme.typography.titleMedium)
                Text(
                    text = statusText,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = "展开设置", tint = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }

    if (showOverlay) {
        Dialog(onDismissRequest = { showOverlay = false }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            Surface(
                modifier = Modifier.fillMaxWidth(0.92f).widthIn(max = 560.dp),
                shape = RoundedCornerShape(28.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                tonalElevation = 6.dp
            ) {
                Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.CloudQueue, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.width(8.dp))
                        Text("远程唤醒服务（可选自托管）", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                        IconButton(onClick = { showOverlay = false }) { Icon(Icons.Rounded.Close, contentDescription = "关闭") }
                    }
                    Text(
                        text = "默认留空即纯局域网与近场蓝牙运行。如需跨网唤醒，可填写个人自建 HTTPS 服务地址与访问令牌。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = baseUrl,
                        onValueChange = { baseUrl = it },
                        label = { Text("自托管服务地址（HTTPS）") },
                        placeholder = { Text("https://coval.example.com") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = tokenInput,
                        onValueChange = { tokenInput = it },
                        label = { Text("访问令牌") },
                        placeholder = {
                            Text(
                                if (savedToken.isNotEmpty()) "已保存（留空保持不变，输入新值以覆盖）"
                                else "仅在启用自定义唤醒服务时填写"
                            )
                        },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("离线局域网被动监听", style = MaterialTheme.typography.bodyMedium)
                            Text("默认关闭（优先门铃唤醒更省电）；无外网环境下可开启", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Switch(checked = localStandbyEnabled, onCheckedChange = {
                            localStandbyEnabled = it
                            val effectiveToken = tokenInput.ifEmpty { savedToken }
                            EdgeRelayConfigStore.save(context, EdgeRelayConfig(baseUrl, effectiveToken, it))
                            dev.coval.app.service.LinkForegroundService.refreshStandbyListenersNow(context)
                        })
                    }
                    Text(text = statusText, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = {
                            val effectiveToken = tokenInput.ifEmpty { savedToken }
                            savedToken = effectiveToken
                            tokenInput = ""
                            EdgeRelayConfigStore.save(context, EdgeRelayConfig(baseUrl, effectiveToken, localStandbyEnabled))
                            statusText = if (baseUrl.isBlank()) "已恢复纯局域网模式" else "配置已保存"
                        }) { Text("保存配置") }
                        OutlinedButton(onClick = {
                            baseUrl = ""; savedToken = ""; tokenInput = ""
                            EdgeRelayConfigStore.save(context, EdgeRelayConfig("", "", localStandbyEnabled))
                            statusText = "未配置（纯局域网与近场蓝牙模式）"
                        }) { Text("清空") }
                        OutlinedButton(onClick = {
                            val target = baseUrl.trim()
                            if (!target.startsWith("https://", ignoreCase = true)) {
                                statusText = "请先填写有效的 https:// 服务地址"
                                return@OutlinedButton
                            }
                            val effectiveToken = tokenInput.ifEmpty { savedToken }.trim()
                            statusText = "正在测试连接…"
                            scope.launch {
                                val (res, hasCert) = withContext(Dispatchers.IO) {
                                    val pfx = EdgeDoorbellClient.resolveClientCertFile(context.filesDir)
                                    val outcome = runCatching {
                                        EdgeDoorbellClient.checkHealthDetailed(target, effectiveToken, pfx)
                                    }.getOrElse { e ->
                                        dev.coval.core.transport.EdgeHealthOutcome(false, 0, e.message ?: e.javaClass.simpleName)
                                    }
                                    outcome to (pfx != null)
                                }
                                statusText = when {
                                    res.ok -> "连接测试成功，安全认证已通过"
                                    res.statusCode > 0 -> "服务拒绝访问（状态码 ${res.statusCode}），请检查访问令牌或设备凭证（凭证=${if (hasCert) "已就绪" else "未就绪"}）"
                                    else -> "连接失败：${res.errorMessage ?: "请检查网络或凭证"}"
                                }
                            }
                        }) { Text("测试连接") }
                    }
                }
            }
        }
    }
}
