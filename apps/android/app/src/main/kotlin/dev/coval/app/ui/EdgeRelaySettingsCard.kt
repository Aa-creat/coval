package dev.coval.app.ui

import android.content.Context
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.CloudQueue
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.coval.app.network.AndroidQuickPairRuntime
import dev.coval.app.security.AndroidEdgeCredentialStore
import dev.coval.core.transport.EdgeSecretEnvelope

data class EdgeRelayConfig(
    val baseUrl: String,
    val issueToken: String,
    val localStandbyListenerEnabled: Boolean = false,
    val accountEmail: String = "",
    val isDeviceEnrolled: Boolean = false,
)

object EdgeRelayConfigStore {
    private const val PREF_NAME = "coval_edge_relay"
    private const val KEY_URL = "base_url"
    private const val KEY_TOKEN_LEGACY = "issue_token"
    private const val KEY_TOKEN_ENC = "issue_token_enc"
    private const val KEY_LOCAL_STANDBY = "local_standby_enabled"
    private const val KEY_ACCOUNT_EMAIL = "account_email"
    private const val KEY_DEVICE_ENROLLED = "device_enrolled"

    fun load(context: Context): EdgeRelayConfig {
        AndroidEdgeCredentialStore.ensureRegistered()
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val url = prefs.getString(KEY_URL, "").orEmpty()
        val localStandby = prefs.getBoolean(KEY_LOCAL_STANDBY, false)
        val accountEmail = prefs.getString(KEY_ACCOUNT_EMAIL, "").orEmpty()
        val isDeviceEnrolled = prefs.getBoolean(KEY_DEVICE_ENROLLED, false)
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
            localStandbyListenerEnabled = localStandby,
            accountEmail = accountEmail,
            isDeviceEnrolled = isDeviceEnrolled,
        )
    }

    fun save(context: Context, config: EdgeRelayConfig) {
        AndroidEdgeCredentialStore.ensureRegistered()
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val url = config.baseUrl.trim()
        val token = config.issueToken.trim()
        val email = config.accountEmail.trim()
        val enrolled = config.isDeviceEnrolled && url.isNotEmpty()
        prefs.edit().apply {
            if (url.isEmpty() && token.isEmpty()) {
                remove(KEY_URL)
                remove(KEY_TOKEN_ENC)
                remove(KEY_TOKEN_LEGACY)
                remove(KEY_ACCOUNT_EMAIL)
                putBoolean(KEY_DEVICE_ENROLLED, false)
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
                if (email.isEmpty()) remove(KEY_ACCOUNT_EMAIL) else putString(KEY_ACCOUNT_EMAIL, email)
                putBoolean(KEY_DEVICE_ENROLLED, enrolled)
            }
            putBoolean(KEY_LOCAL_STANDBY, config.localStandbyListenerEnabled)
        }.apply()
        dev.coval.app.network.WanAutoDialCoordinator.notifyStateChanged()
        AndroidQuickPairRuntime.syncConfigIntoState(context)
    }
}

@Composable
fun EdgeRelaySettingsCard() {
    val context = LocalContext.current
    val initial = remember { EdgeRelayConfigStore.load(context) }
    val qpState by AndroidQuickPairRuntime.state.collectAsState()
    var baseUrl by remember { mutableStateOf(initial.baseUrl) }
    var showOverlay by remember { mutableStateOf(false) }

    val summaryText = when {
        qpState.isDeviceEnrolled && qpState.accountEmail.isNotBlank() ->
            "已登录账号：${qpState.accountEmail} · 跨网快捷配对已启用"
        qpState.isDeviceEnrolled ->
            "已完成设备注册（每设备硬件密钥鉴权已启用）"
        baseUrl.isNotBlank() ->
            "已配置自托管远程唤醒服务"
        else ->
            "未配置（纯局域网与近场蓝牙模式）"
    }

    Surface(
        modifier = Modifier.fillMaxWidth().clickable { showOverlay = true },
        shape = RoundedCornerShape(28.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Icon(
                Icons.Rounded.CloudQueue,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
            )
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text("远程唤醒与账号登录", style = MaterialTheme.typography.titleMedium)
                Text(
                    text = summaryText,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Icon(
                Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                contentDescription = "展开设置",
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }

    if (showOverlay) {
        EdgeAccountDialog(
            onDismiss = {
                baseUrl = EdgeRelayConfigStore.load(context).baseUrl
                showOverlay = false
            },
        )
    }
}
