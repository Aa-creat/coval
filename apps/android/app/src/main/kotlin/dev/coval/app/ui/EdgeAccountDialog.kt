package dev.coval.app.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudQueue
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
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
import dev.coval.app.network.AndroidQuickPairRuntime
import dev.coval.app.ui.theme.CovalShapeTokens
import dev.coval.core.transport.EdgeAccessAuthFlow
import dev.coval.core.transport.EdgeDoorbellClient
import dev.coval.core.transport.QuickPairUiPresenter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EdgeAccountDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val initial = remember { EdgeRelayConfigStore.load(context) }
    val qpState by AndroidQuickPairRuntime.state.collectAsState()

    var baseUrl by remember { mutableStateOf(initial.baseUrl) }
    // Security: never pre-fill decrypted legacy token or persist transient Cloudflare Access JWT.
    var savedToken by remember { mutableStateOf(initial.issueToken) }
    var tokenInput by remember { mutableStateOf("") }
    var transientJwtInput by remember { mutableStateOf("") }
    var localStandbyEnabled by remember { mutableStateOf(initial.localStandbyListenerEnabled) }
    var busy by remember { mutableStateOf(false) }
    var statusText by remember {
        mutableStateOf(
            when {
                initial.isDeviceEnrolled && initial.accountEmail.isNotBlank() -> "已登录：${initial.accountEmail}"
                initial.baseUrl.isBlank() -> "未配置（纯局域网与近场蓝牙模式）"
                else -> "已配置自托管远程唤醒服务"
            },
        )
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier.fillMaxWidth(0.92f).widthIn(max = 560.dp).heightIn(max = 720.dp),
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            tonalElevation = 6.dp,
        ) {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()).padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.CloudQueue, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(8.dp))
                    Text("远程唤醒与账号登录", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                    IconButton(onClick = onDismiss) { Icon(Icons.Rounded.Close, contentDescription = "关闭") }
                }
                Text(
                    text = "默认留空即纯局域网与近场蓝牙运行。自托管 HTTPS 服务支持 Cloudflare Access 登录并自动绑定本机硬件密钥（每设备独立 PoP 鉴权）。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = baseUrl,
                    onValueChange = { baseUrl = it },
                    label = { Text("自托管服务地址（HTTPS）") },
                    placeholder = { Text("https://coval.example.com") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = tokenInput,
                    onValueChange = { tokenInput = it },
                    label = { Text("兼容访问令牌（可选）") },
                    placeholder = {
                        Text(
                            if (savedToken.isNotEmpty()) "已保存（留空保持不变，输入新值以覆盖）"
                            else "使用账号登录后无需填写共享令牌",
                        )
                    },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("离线局域网被动监听", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            "默认关闭（优先门铃唤醒更省电）；无外网环境下可开启",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = localStandbyEnabled,
                        onCheckedChange = { enabled ->
                            localStandbyEnabled = enabled
                            val cur = EdgeRelayConfigStore.load(context)
                            EdgeRelayConfigStore.save(context, cur.copy(localStandbyListenerEnabled = enabled))
                            dev.coval.app.service.LinkForegroundService.refreshStandbyListenersNow(context)
                        },
                    )
                }

                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        enabled = !busy,
                        shape = CovalShapeTokens.LargeIncreased,
                        onClick = {
                            val cur = EdgeRelayConfigStore.load(context)
                            val normalizedUrl = baseUrl.trim()
                            val urlChanged = !normalizedUrl.equals(cur.baseUrl.trim(), ignoreCase = true)
                            val effectiveToken = tokenInput.ifEmpty { savedToken }
                            savedToken = effectiveToken
                            tokenInput = ""
                            EdgeRelayConfigStore.save(
                                context,
                                cur.copy(
                                    baseUrl = normalizedUrl,
                                    issueToken = effectiveToken,
                                    localStandbyListenerEnabled = localStandbyEnabled,
                                    accountEmail = if (urlChanged) "" else cur.accountEmail,
                                    isDeviceEnrolled = if (urlChanged) false else cur.isDeviceEnrolled,
                                ),
                            )
                            if (urlChanged) AndroidQuickPairRuntime.resetCachedState(context)
                            statusText = if (normalizedUrl.isBlank()) "已恢复纯局域网模式" else "配置已保存"
                        },
                    ) { Text("保存配置") }
                    OutlinedButton(
                        enabled = !busy,
                        shape = CovalShapeTokens.LargeIncreased,
                        onClick = {
                            baseUrl = ""; savedToken = ""; tokenInput = ""; transientJwtInput = ""
                            runCatching {
                                EdgeRelayConfigStore.save(
                                    context,
                                    EdgeRelayConfig("", "", localStandbyEnabled, "", false),
                                )
                                AndroidQuickPairRuntime.resetCachedState(context)
                                statusText = "未配置（纯局域网与近场蓝牙模式）"
                            }.onFailure { e -> statusText = "清空失败：${e.message ?: "请重试"}" }
                        },
                    ) { Text("清空") }
                    OutlinedButton(
                        enabled = !busy,
                        shape = CovalShapeTokens.LargeIncreased,
                        onClick = {
                            val target = baseUrl.trim()
                            if (!target.startsWith("https://", ignoreCase = true)) {
                                statusText = "请先填写有效的 https:// 服务地址"
                                return@OutlinedButton
                            }
                            val effectiveToken = tokenInput.ifEmpty { savedToken }.trim()
                            busy = true
                            statusText = "正在测试连接…"
                            scope.launch {
                                val (res, hasCert, usedPop) = withContext(Dispatchers.IO) {
                                    val pfx = EdgeDoorbellClient.resolveClientCertFile(context.filesDir)
                                    val popSigner = AndroidQuickPairRuntime.createOptionalPopSigner(context)
                                    val outcome = runCatching {
                                        EdgeDoorbellClient.checkHealthDetailed(target, effectiveToken, pfx, popSigner = popSigner)
                                    }.getOrElse { e ->
                                        dev.coval.core.transport.EdgeHealthOutcome(false, 0, e.message ?: e.javaClass.simpleName)
                                    }
                                    Triple(outcome, pfx != null, popSigner != null)
                                }
                                busy = false
                                statusText = when {
                                    res.ok -> if (usedPop) "连接成功（每设备硬件密钥 PoP 认证已通过）" else "连接测试成功，安全认证已通过"
                                    res.statusCode > 0 -> "服务拒绝访问（状态码 ${res.statusCode}），请检查账号注册或令牌（凭证=${if (hasCert) "已就绪" else "未就绪"}）"
                                    else -> "连接失败：${res.errorMessage ?: "请检查网络或凭证"}"
                                }
                            }
                        },
                    ) { Text("测试连接") }
                }

                // Flat inline Cloudflare Access & Account Devices section (zero nested sub-pages per #173 §二-1)
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(20.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text("Cloudflare Access 账号与设备注册", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = if (qpState.isDeviceEnrolled) {
                                "已注册本机（${qpState.accountEmail.ifBlank { "同账号已就绪" }}）· 指纹 ${QuickPairUiPresenter.formatShortFingerprint(AndroidQuickPairRuntime.localDeviceId)}"
                            } else {
                                "打开浏览器完成 Cloudflare Access 登录，粘贴一次性 Access JWT 完成硬件密钥注册（仅本次使用，绝不落盘）。"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilledTonalButton(
                                enabled = !busy,
                                shape = CovalShapeTokens.LargeIncreased,
                                onClick = {
                                    val target = baseUrl.trim()
                                    if (!target.startsWith("https://", ignoreCase = true)) {
                                        statusText = "请先填写有效的 https:// 服务地址"
                                        return@FilledTonalButton
                                    }
                                    runCatching {
                                        val authSession = EdgeAccessAuthFlow.createSession(
                                            edgeBaseUrl = target,
                                            redirectUri = EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI,
                                            nowMonoMs = System.nanoTime() / 1_000_000L,
                                            deviceId = AndroidQuickPairRuntime.localDeviceId,
                                        )
                                        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(authSession.authorizeUrl)))
                                        statusText = "已在浏览器打开登录页，完成后请粘贴一次性 Access JWT"
                                    }.onFailure { e -> statusText = "无法打开浏览器：${e.message ?: "请检查地址格式"}" }
                                },
                            ) { Text("打开浏览器登录") }
                            if (qpState.isDeviceEnrolled) {
                                OutlinedButton(
                                    enabled = !busy,
                                    shape = CovalShapeTokens.LargeIncreased,
                                    onClick = {
                                        busy = true
                                        statusText = "正在刷新同账号设备…"
                                        scope.launch {
                                            withContext(Dispatchers.IO) { AndroidQuickPairRuntime.refreshNow(context) }
                                            busy = false
                                            statusText = AndroidQuickPairRuntime.state.value.lastError?.let { "刷新失败：$it" }
                                                ?: "账号设备列表已刷新"
                                        }
                                    },
                                ) { Text("刷新账号设备") }
                            }
                        }
                        OutlinedTextField(
                            value = transientJwtInput,
                            onValueChange = { transientJwtInput = it },
                            label = { Text("一次性 Cloudflare Access JWT") },
                            placeholder = { Text("仅用于本次 /v1/enroll 注册，不会保存") },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Button(
                            enabled = !busy && transientJwtInput.isNotBlank(),
                            shape = CovalShapeTokens.LargeIncreased,
                            onClick = {
                                val target = baseUrl.trim()
                                if (!target.startsWith("https://", ignoreCase = true)) {
                                    statusText = "请先填写有效的 https:// 服务地址"
                                    return@Button
                                }
                                val jwt = transientJwtInput.trim()
                                transientJwtInput = ""
                                busy = true
                                statusText = "正在向服务注册本机硬件公钥…"
                                scope.launch {
                                    val outcome = withContext(Dispatchers.IO) {
                                        runCatching { AndroidQuickPairRuntime.enrollWithAccessJwt(context, target, jwt) }
                                            .getOrElse { e -> dev.coval.core.transport.EdgeDirectoryEnrollOutcome(statusCode = 0, ok = false, error = e.message) }
                                    }
                                    busy = false
                                    statusText = if (outcome.ok) {
                                        "设备注册成功，已启用每设备硬件密钥鉴权与同账号发现"
                                    } else {
                                        "注册失败：${outcome.error ?: "状态码 ${outcome.statusCode}"}"
                                    }
                                }
                            },
                        ) { Text("完成设备注册") }

                        val accountDevices = qpState.directory?.reconciliation?.devices.orEmpty()
                        if (accountDevices.isNotEmpty()) {
                            Text("账号下的设备（${accountDevices.size}）", style = MaterialTheme.typography.titleSmall)
                            val selfId = AndroidQuickPairRuntime.localDeviceId
                            accountDevices.forEach { devRec ->
                                val isSelf = devRec.deviceId.equals(selfId, ignoreCase = true)
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = devRec.label.orEmpty().ifBlank { "未命名设备" } + if (isSelf) "（本机）" else "",
                                            style = MaterialTheme.typography.bodyMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            text = "${QuickPairUiPresenter.formatShortFingerprint(devRec.deviceId)} · ${devRec.alg}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    TextButton(
                                        enabled = !busy,
                                        onClick = {
                                            busy = true
                                            statusText = if (isSelf) "正在退出本机账号注册…" else "正在移除设备…"
                                            scope.launch {
                                                val res = withContext(Dispatchers.IO) {
                                                    runCatching {
                                                        AndroidQuickPairRuntime.revokeDeviceFromAccount(
                                                            context = context,
                                                            targetDeviceId = devRec.deviceId,
                                                            displayName = devRec.label.orEmpty().ifBlank { "未命名设备" },
                                                        )
                                                    }.getOrElse { e -> dev.coval.core.transport.EdgeRevokeOutcome(statusCode = 0, ok = false, error = e.message) }
                                                }
                                                busy = false
                                                statusText = if (res.ok) {
                                                    if (isSelf) "已退出此设备的账号注册" else "已从账号中移除该设备"
                                                } else {
                                                    "操作失败：${res.error ?: "状态码 ${res.statusCode}"}"
                                                }
                                            }
                                        },
                                    ) { Text(if (isSelf) "退出此设备" else "从此账号移除") }
                                }
                            }
                        }
                    }
                }

                Text(
                    text = statusText,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
