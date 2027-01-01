package dev.coval.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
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
import dev.coval.app.network.AndroidQuickPairRuntime
import dev.coval.app.ui.theme.CovalShapeTokens
import dev.coval.core.transport.QuickPairDeviceAction
import dev.coval.core.transport.QuickPairDeviceCardModel
import dev.coval.core.transport.QuickPairOrchestrationState
import dev.coval.core.transport.QuickPairUiPresenter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SameAccountDevicesSection(onShowMessage: (String) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val state by AndroidQuickPairRuntime.state.collectAsState()

    if (!state.isDeviceEnrolled && state.uiModel == null) return

    val candidates = state.uiModel?.candidateCards.orEmpty()
    val revoked = state.uiModel?.revokedCards.orEmpty()

    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = "同账号设备",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (state.accountEmail.isNotBlank()) {
                    Text(
                        text = state.accountEmail,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            TextButton(
                enabled = !state.isRefreshing,
                onClick = {
                    scope.launch {
                        withContext(Dispatchers.IO) { AndroidQuickPairRuntime.refreshNow(context) }
                        val err = AndroidQuickPairRuntime.state.value.lastError
                        if (err != null) onShowMessage("刷新同账号设备失败：$err")
                    }
                },
            ) { Text(if (state.isRefreshing) "刷新中…" else "刷新") }
        }

        Text(
            text = "同账号仅用于发现设备，绝不自动配对；点击发起后需对方一步点击同意并端到端协商新密钥。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 4.dp),
        )

        state.lastError?.let { err ->
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.errorContainer,
            ) {
                Text(
                    text = "同账号同步提示：$err",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                )
            }
        }

        if (candidates.isEmpty() && revoked.isEmpty()) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.extraLarge,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
            ) {
                Text(
                    text = "当前账号下暂无其他待配对设备。",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(18.dp),
                )
            }
        } else {
            (candidates + revoked).forEach { card ->
                val normId = card.deviceId.trim().lowercase(Locale.ROOT)
                val isInFlight = state.inFlightDeviceIds.contains(normId)
                SameAccountDeviceCard(
                    card = card,
                    isInFlight = isInFlight,
                    onInitiate = {
                        scope.launch {
                            onShowMessage("已向「${card.displayName}」发起跨网快捷配对，等待对方同意…")
                            val outcome = withContext(Dispatchers.IO) {
                                runCatching { AndroidQuickPairRuntime.initiateQuickPair(context, card) }
                            }
                            outcome.fold(
                                onSuccess = { res ->
                                    val msg = when (res.state) {
                                        QuickPairOrchestrationState.ACCEPTED -> "已与「${card.displayName}」完成跨网快捷配对"
                                        QuickPairOrchestrationState.REJECTED -> "「${card.displayName}」拒绝了配对请求"
                                        QuickPairOrchestrationState.EXPIRED -> "等待「${card.displayName}」确认超时"
                                        QuickPairOrchestrationState.CANCELLED -> "已取消对「${card.displayName}」的快捷配对"
                                        else -> "快捷配对未完成：${res.error ?: res.state.name}"
                                    }
                                    onShowMessage(msg)
                                },
                                onFailure = { ex -> onShowMessage("快捷配对失败：${ex.message ?: "请重试"}") },
                            )
                        }
                    },
                    onCancel = { AndroidQuickPairRuntime.cancelInFlightQuickPair(card.deviceId) },
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SameAccountDeviceCard(
    card: QuickPairDeviceCardModel,
    isInFlight: Boolean,
    onInitiate: () -> Unit,
    onCancel: () -> Unit,
) {
    ElevatedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.extraLarge,
        colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = card.displayName,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "指纹 ${card.shortFingerprint}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = if (card.isRemotelyRevoked) {
                        MaterialTheme.colorScheme.errorContainer
                    } else {
                        MaterialTheme.colorScheme.surfaceContainerHigh
                    },
                ) {
                    Text(
                        text = card.statusBadge,
                        style = MaterialTheme.typography.labelMedium,
                        color = if (card.isRemotelyRevoked) {
                            MaterialTheme.colorScheme.onErrorContainer
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                    )
                }
            }
            if (isInFlight) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onCancel, shape = CovalShapeTokens.LargeIncreased) {
                        Text("取消等待")
                    }
                }
            } else if (card.primaryAction == QuickPairDeviceAction.INITIATE_QUICK_PAIR ||
                card.primaryAction == QuickPairDeviceAction.RE_PAIR_AFTER_UNPAIR
            ) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilledTonalButton(onClick = onInitiate, shape = CovalShapeTokens.LargeIncreased) {
                        Text(card.primaryActionLabel ?: "发起快捷配对")
                    }
                }
            }
        }
    }
}

@Composable
fun QuickPairConsentOverlay(
    onTrustChanged: () -> Unit,
    onShowMessage: (String) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val state by AndroidQuickPairRuntime.state.collectAsState()
    var handling by remember { mutableStateOf(false) }

    LaunchedEffect(state.trustVersion) {
        if (state.trustVersion > 0L) onTrustChanged()
    }

    val prompt = state.activePrompt ?: return
    val model = remember(prompt) { QuickPairUiPresenter.toDialogModel(prompt) }

    AlertDialog(
        onDismissRequest = {
            if (!handling) AndroidQuickPairRuntime.releasePromptedRequest(prompt.requestId)
        },
        shape = RoundedCornerShape(28.dp),
        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        title = { Text(model.title, style = MaterialTheme.typography.headlineSmall) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(model.subtitle, style = MaterialTheme.typography.bodyMedium)
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.secondaryContainer,
                ) {
                    Text(
                        text = model.securityBadge,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !handling,
                shape = CovalShapeTokens.LargeIncreased,
                onClick = {
                    handling = true
                    scope.launch {
                        val res = withContext(Dispatchers.IO) {
                            runCatching { AndroidQuickPairRuntime.approveIncoming(context, prompt) }
                        }
                        handling = false
                        res.fold(
                            onSuccess = { outcome ->
                                if (outcome.state == QuickPairOrchestrationState.ACCEPTED) {
                                    onTrustChanged()
                                    onShowMessage("已同意并与「${model.callerDisplayName}」完成跨网配对")
                                } else {
                                    onShowMessage("配对未完成：${outcome.error ?: outcome.state.name}")
                                }
                            },
                            onFailure = { ex -> onShowMessage("同意配对失败：${ex.message ?: "请重试"}") },
                        )
                    }
                },
            ) { Text(model.confirmLabel) }
        },
        dismissButton = {
            TextButton(
                enabled = !handling,
                onClick = {
                    handling = true
                    scope.launch {
                        withContext(Dispatchers.IO) {
                            AndroidQuickPairRuntime.rejectIncoming(context, prompt.requestId)
                        }
                        handling = false
                        onShowMessage("已拒绝「${model.callerDisplayName}」的配对请求")
                    }
                },
            ) { Text(model.rejectLabel) }
        },
    )
}
