package dev.coval.app.ui

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.coval.core.transport.EdgeDoorbellClient
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class EdgeRelayConfig(val baseUrl: String, val issueToken: String)

object EdgeRelayConfigStore {
    private const val PREF_NAME = "coval_edge_relay"
    private const val KEY_URL = "base_url"
    private const val KEY_TOKEN = "issue_token"

    fun load(context: Context): EdgeRelayConfig {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return EdgeRelayConfig(
            baseUrl = prefs.getString(KEY_URL, "").orEmpty(),
            issueToken = prefs.getString(KEY_TOKEN, "").orEmpty()
        )
    }

    fun save(context: Context, config: EdgeRelayConfig) {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val url = config.baseUrl.trim()
        val token = config.issueToken.trim()
        prefs.edit().apply {
            if (url.isEmpty() && token.isEmpty()) {
                remove(KEY_URL)
                remove(KEY_TOKEN)
            } else {
                putString(KEY_URL, url)
                putString(KEY_TOKEN, token)
            }
        }.apply()
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EdgeRelaySettingsCard() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val initial = remember { EdgeRelayConfigStore.load(context) }
    var baseUrl by remember { mutableStateOf(initial.baseUrl) }
    var issueToken by remember { mutableStateOf(initial.issueToken) }
    var statusText by remember {
        mutableStateOf(
            if (initial.baseUrl.isBlank()) "当前状态：未配置（纯局域网与近场蓝牙模式）"
            else "当前状态：已配置自托管服务"
        )
    }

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
            Text(text = "远程唤醒服务（可选自托管）", style = MaterialTheme.typography.titleLarge)
            Text(
                text = "默认留空即纯局域网与近场蓝牙运行，不依赖外部服务器。如需跨网唤醒，可填写个人自建的 HTTPS 服务地址与访问令牌。",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            OutlinedTextField(
                value = baseUrl,
                onValueChange = { baseUrl = it },
                label = { Text("自托管服务地址（HTTPS）") },
                placeholder = { Text("https://your-service.example.com") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = issueToken,
                onValueChange = { issueToken = it },
                label = { Text("访问令牌（可选）") },
                visualTransformation = PasswordVisualTransformation(),
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            Text(
                text = statusText,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(
                    onClick = {
                        val trimmed = baseUrl.trim()
                        if (trimmed.isNotEmpty() && !trimmed.startsWith("https://", ignoreCase = true)) {
                            statusText = "服务地址必须以 https:// 开头"
                            return@Button
                        }
                        EdgeRelayConfigStore.save(context, EdgeRelayConfig(trimmed, issueToken))
                        statusText = if (trimmed.isEmpty()) "已清空并切回纯局域网模式" else "已保存自托管配置"
                    },
                    shape = RoundedCornerShape(20.dp)
                ) {
                    Text("保存")
                }

                OutlinedButton(
                    onClick = {
                        val trimmed = baseUrl.trim()
                        if (!trimmed.startsWith("https://", ignoreCase = true)) {
                            statusText = "请先填写有效的 https:// 地址"
                            return@OutlinedButton
                        }
                        statusText = "正在检测服务连通性..."
                        scope.launch {
                            val ok = withContext(Dispatchers.IO) {
                                val pfxFile = File(context.filesDir, "edge-client.pfx")
                                runCatching { EdgeDoorbellClient.checkHealth(trimmed, issueToken, pfxFile) }.getOrDefault(false)
                            }
                            statusText = if (ok) "连通测试成功，双向认证已通过" else "服务拒绝访问，请检查令牌或客户端证书"
                        }
                    },
                    shape = RoundedCornerShape(20.dp)
                ) {
                    Text("测试")
                }

                OutlinedButton(
                    onClick = {
                        baseUrl = ""
                        issueToken = ""
                        EdgeRelayConfigStore.save(context, EdgeRelayConfig("", ""))
                        statusText = "已清空并切回纯局域网模式"
                    },
                    shape = RoundedCornerShape(20.dp)
                ) {
                    Text("清空")
                }
            }
        }
    }
}
