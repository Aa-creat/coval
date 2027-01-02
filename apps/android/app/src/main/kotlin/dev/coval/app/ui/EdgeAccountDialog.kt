package dev.coval.app.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import dev.coval.app.network.AndroidBrowserEnrollController
import dev.coval.app.network.AndroidQuickPairRuntime
import dev.coval.app.network.BrowserEnrollPhase
import dev.coval.app.security.AndroidDeviceKeyRotator
import dev.coval.app.ui.theme.CovalShapeTokens
import dev.coval.core.transport.AccountDeviceTrustState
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
    val browserEnrollState by AndroidBrowserEnrollController.status.collectAsState()
    val waitingBrowser = browserEnrollState.phase == BrowserEnrollPhase.WAITING_CALLBACK ||
        browserEnrollState.phase == BrowserEnrollPhase.COMPLETING

    LaunchedEffect(qpState.isDeviceEnrolled) {
        if (qpState.isDeviceEnrolled && qpState.directory == null) {
            withContext(Dispatchers.IO) { AndroidQuickPairRuntime.refreshNow(context) }
        }
    }

    var baseUrl by remember { mutableStateOf(initial.baseUrl) }
    var savedToken by remember { mutableStateOf(initial.issueToken) }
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
                            EdgeRelayConfigStore.save(
                                context,
                                cur.copy(
                                    baseUrl = normalizedUrl,
                                    issueToken = savedToken,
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
                            baseUrl = ""; savedToken = ""
                            AndroidBrowserEnrollController.cancelPending()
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
                            if (!qpState.isDeviceEnrolled && savedToken.isBlank()) {
                                statusText = "本机尚未完成账号登录绑定，请先点击下方「一键浏览器登录授权」后再测试连接。"
                                return@OutlinedButton
                            }
                            busy = true
                            statusText = "正在测试连接…"
                            scope.launch {
                                val result = withContext(Dispatchers.IO) {
                                    val pfx = EdgeDoorbellClient.resolveClientCertFile(context.filesDir)
                                    val popSigner = AndroidQuickPairRuntime.createOptionalPopSigner(context)
                                    if (popSigner == null && savedToken.isBlank()) {
                                        return@withContext HealthCheckUiResult(null, pfx != null, false, true)
                                    }
                                    val outcome = runCatching {
                                        EdgeDoorbellClient.checkHealthDetailed(target, savedToken.trim(), pfx, popSigner = popSigner)
                                    }.getOrElse { e ->
                                        dev.coval.core.transport.EdgeHealthOutcome(false, 0, e.message ?: e.javaClass.simpleName)
                                    }
                                    HealthCheckUiResult(outcome, pfx != null, popSigner != null, false)
                                }
                                busy = false
                                val res = result.outcome
                                statusText = when {
                                    result.missingAuth || res == null -> "本机尚未完成账号登录绑定，请先点击下方「一键浏览器登录授权」后再测试连接。"
                                    res.ok -> if (result.usedPop) "连接成功（每设备硬件密钥 PoP 认证已通过）" else "连接测试成功，安全认证已通过"
                                    res.statusCode > 0 -> "服务拒绝访问（状态码 ${res.statusCode}），请检查账号注册状态（凭证=${if (result.hasCert) "已就绪" else "未就绪"}）"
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
                                "点击下方按钮在系统浏览器完成 Cloudflare Access 登录，完成后自动回调绑定本机硬件密钥（全程无需粘贴令牌）。"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        browserEnrollState.message?.let { msg ->
                            Text(
                                text = msg,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (browserEnrollState.phase == BrowserEnrollPhase.FAILED) {
                                    MaterialTheme.colorScheme.error
                                } else {
                                    MaterialTheme.colorScheme.primary
                                },
                            )
                        }
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                enabled = !busy && !waitingBrowser,
                                shape = CovalShapeTokens.LargeIncreased,
                                onClick = {
                                    val target = baseUrl.trim()
                                    if (!target.startsWith("https://", ignoreCase = true)) {
                                        statusText = "请先填写有效的 https:// 服务地址"
                                        return@Button
                                    }
                                    runCatching {
                                        val authSession = AndroidBrowserEnrollController.startSession(
                                            baseUrl = target,
                                            localDeviceId = AndroidQuickPairRuntime.localDeviceId,
                                        )
                                        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(authSession.authorizeUrl)))
                                    }.onFailure { e ->
                                        AndroidBrowserEnrollController.cancelPending()
                                        statusText = "无法打开浏览器：${e.message ?: "请检查地址格式"}"
                                    }
                                },
                            ) { Text(if (qpState.isDeviceEnrolled) "重新浏览器登录授权" else "一键浏览器登录授权") }
                            if (waitingBrowser) {
                                OutlinedButton(
                                    shape = CovalShapeTokens.LargeIncreased,
                                    onClick = { AndroidBrowserEnrollController.cancelPending() },
                                ) { Text("取消等待") }
                            }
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
                                OutlinedButton(
                                    enabled = !busy,
                                    shape = CovalShapeTokens.LargeIncreased,
                                    onClick = {
                                        busy = true
                                        statusText = "正在生成新硬件密钥并执行双证明无缝轮换…"
                                        scope.launch {
                                            val outcome = withContext(Dispatchers.IO) {
                                                runCatching { AndroidDeviceKeyRotator.rotateLocalDeviceKey(context) }
                                                    .getOrElse { e -> dev.coval.core.transport.EdgeRotateDeviceOutcome(statusCode = 0, ok = false, error = e.message) }
                                            }
                                            busy = false
                                            statusText = if (outcome.ok) {
                                                val fp = QuickPairUiPresenter.formatShortFingerprint(outcome.newDeviceId ?: AndroidQuickPairRuntime.localDeviceId)
                                                "本机密钥轮换成功（新指纹 $fp · ${outcome.alg ?: "ES256"}）"
                                            } else {
                                                "密钥轮换失败：${outcome.error ?: "状态码 ${outcome.statusCode}"}"
                                            }
                                        }
                                    },
                                ) { Text("轮换本机密钥") }
                                OutlinedButton(
                                    enabled = !busy,
                                    shape = CovalShapeTokens.LargeIncreased,
                                    onClick = {
                                        busy = true
                                        statusText = "正在退出本机账号注册并吊销服务端授权…"
                                        scope.launch {
                                            val res = withContext(Dispatchers.IO) {
                                                runCatching {
                                                    AndroidQuickPairRuntime.revokeDeviceFromAccount(
                                                        context = context,
                                                        targetDeviceId = AndroidQuickPairRuntime.localDeviceId,
                                                        displayName = Build.MODEL?.ifBlank { "Android" } ?: "Android",
                                                        reason = "user_sign_out",
                                                    )
                                                }.getOrElse { e -> dev.coval.core.transport.EdgeRevokeOutcome(statusCode = 0, ok = false, error = e.message) }
                                            }
                                            busy = false
                                            statusText = if (res.ok) "已退出此设备的账号注册并吊销授权" else "本机已退出（服务端返回状态码 ${res.statusCode}）"
                                        }
                                    },
                                ) { Text("退出此设备") }
                            }
                        }

                        val allAccountDevices = qpState.directory?.reconciliation?.devices.orEmpty()
                        val activeAccountDevices = allAccountDevices.filter { it.state != AccountDeviceTrustState.REVOKED_REMOTE }
                        val revokedCount = allAccountDevices.size - activeAccountDevices.size
                        if (qpState.isDeviceEnrolled && qpState.directory?.reconciliation != null) {
                            Text("账号下的设备（${activeAccountDevices.size}）", style = MaterialTheme.typography.titleSmall)
                            if (activeAccountDevices.isEmpty()) {
                                Text(
                                    text = "当前账号下暂无其他活跃设备",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            activeAccountDevices.forEach { devRec ->
                                val stateLabel = if (devRec.state == AccountDeviceTrustState.PAIRED) "已配对" else "未配对"
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = devRec.label.orEmpty().ifBlank { "未命名设备" },
                                            style = MaterialTheme.typography.bodyMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            text = "$stateLabel · ${QuickPairUiPresenter.formatShortFingerprint(devRec.deviceId)} · ${devRec.alg}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    TextButton(
                                        enabled = !busy,
                                        onClick = {
                                            busy = true
                                            statusText = "正在从账号移除设备…"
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
                                                    "已从账号移除该设备并吊销授权"
                                                } else {
                                                    "移除失败：${res.error ?: "状态码 ${res.statusCode}"}"
                                                }
                                            }
                                        },
                                    ) { Text("从此账号移除") }
                                }
                            }
                            if (revokedCount > 0) {
                                Text(
                                    text = "已从账号移除 $revokedCount 台历史设备（授权已吊销）",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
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

private data class HealthCheckUiResult(
    val outcome: dev.coval.core.transport.EdgeHealthOutcome?,
    val hasCert: Boolean,
    val usedPop: Boolean,
    val missingAuth: Boolean,
)
