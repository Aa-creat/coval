package dev.coval.app.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Cast
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.coval.app.ScreenCastWindowActivity
import dev.coval.app.media.AndroidMediaSessionHub
import dev.coval.app.media.CvmdMediaTransport
import dev.coval.app.security.TrustedPeer
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.MediaCastForegroundService
import dev.coval.core.media.RtcSignalPayload

/**
 * Receiver-initiated Pull-only Screen Cast page:
 * - Tap "查看「设备名」屏幕" to pull the remote device's screen into a dedicated floating/full window.
 * - No in-app video preview; closing the cast window lets you reopen it here anytime.
 */
@Composable
internal fun ScreenCastSecondaryPage(
    activePeer: TrustedPeer?,
    isExpandedScreen: Boolean,
    onBack: () -> Unit,
    onFeedback: (String) -> Unit
) {
    BackHandler { onBack() }
    val context = LocalContext.current
    val activeSession by AndroidMediaSessionHub.activeSession.collectAsState()
    val incomingPeers by CvmdMediaTransport.activeIncomingPeers.collectAsState()
    val isVirtualCamActive by AndroidMediaSessionHub.isVirtualCamActive.collectAsState()
    var useFrontCamera by remember { mutableStateOf(false) }
    val isSendingOut = activeSession != null && activePeer != null && activeSession?.peerId == activePeer.deviceId
    val isReceivingFromActive = activePeer != null && activePeer.deviceId in incomingPeers

    fun startVirtualCamService(peer: TrustedPeer, front: Boolean, withMic: Boolean) {
        val intent = Intent(context, MediaCastForegroundService::class.java).apply {
            putExtra(MediaCastForegroundService.EXTRA_HAS_CAMERA, true)
            putExtra(MediaCastForegroundService.EXTRA_HAS_MIC, withMic)
            putExtra(MediaCastForegroundService.EXTRA_USE_FRONT_CAMERA, front)
            putExtra(MediaCastForegroundService.EXTRA_PEER_ID, peer.deviceId)
        }
        ContextCompat.startForegroundService(context, intent)
        onFeedback("已向「${peer.deviceName}」开启手机虚拟摄像头${if (withMic) "与麦克风" else ""}")
    }

    val vcamPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        val peer = activePeer ?: return@rememberLauncherForActivityResult
        val camOk = grants[Manifest.permission.CAMERA] == true ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        val micOk = grants[Manifest.permission.RECORD_AUDIO] == true ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        if (camOk) {
            startVirtualCamService(peer, useFrontCamera, micOk)
        } else {
            onFeedback("需要相机权限才能开启手机虚拟摄像头")
        }
    }

    Box(
        modifier = Modifier.fillMaxSize().padding(if (isExpandedScreen) 24.dp else 16.dp),
        contentAlignment = Alignment.TopCenter
    ) {
        Surface(
            modifier = Modifier.widthIn(max = 560.dp).fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow
        ) {
            Column(
                modifier = Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilledTonalButton(onClick = onBack, shape = RoundedCornerShape(16.dp)) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "返回", modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("返回")
                    }
                    Text(
                        text = activePeer?.deviceName ?: "未连接",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                if (activePeer == null) {
                    Text(
                        text = "请先连接已配对设备，即可一键请求查看对端屏幕。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    if (isReceivingFromActive) {
                        Button(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = { ScreenCastWindowActivity.launch(context, activePeer.deviceId, activePeer.deviceName) }
                        ) {
                            Icon(Icons.AutoMirrored.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("打开 / 重新打开「${activePeer.deviceName}」投屏窗口")
                        }
                        OutlinedButton(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                AndroidSynergyHub.sendRawControl(
                                    activePeer.deviceId,
                                    AndroidMediaSessionHub.buildSignalEnvelope(RtcSignalPayload("pull-stop", "stop"))
                                )
                                onFeedback("已通知「${activePeer.deviceName}」停止屏幕共享")
                            },
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error)
                        ) { Text("停止查看对端屏幕") }
                    } else {
                        Button(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                val sid = "pull-${System.nanoTime()}"
                                AndroidSynergyHub.sendRawControl(
                                    activePeer.deviceId,
                                    AndroidMediaSessionHub.buildSignalEnvelope(RtcSignalPayload(sid, "cast_request"))
                                )
                                ScreenCastWindowActivity.launch(context, activePeer.deviceId, activePeer.deviceName)
                                onFeedback("已请求查看「${activePeer.deviceName}」屏幕")
                            }
                        ) {
                            Icon(Icons.Rounded.Cast, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("查看「${activePeer.deviceName}」屏幕")
                        }
                    }

                    if (isSendingOut) {
                        OutlinedButton(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                val sid = activeSession?.sessionId.orEmpty()
                                AndroidSynergyHub.sendRawControl(
                                    activePeer.deviceId,
                                    AndroidMediaSessionHub.buildSignalEnvelope(RtcSignalPayload(sid, "stop"))
                                )
                                context.startService(Intent(context, MediaCastForegroundService::class.java).apply {
                                    action = MediaCastForegroundService.ACTION_STOP
                                    putExtra(MediaCastForegroundService.EXTRA_STOP_TARGET, MediaCastForegroundService.STOP_TARGET_CAST)
                                })
                                onFeedback("已停止向「${activePeer.deviceName}」共享本机屏幕")
                            },
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error)
                        ) { Text("停止共享本机屏幕") }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (isVirtualCamActive) {
                            OutlinedButton(
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    context.startService(Intent(context, MediaCastForegroundService::class.java).apply {
                                        action = MediaCastForegroundService.ACTION_STOP
                                        putExtra(MediaCastForegroundService.EXTRA_STOP_TARGET, MediaCastForegroundService.STOP_TARGET_VCAM)
                                    })
                                    onFeedback("已停止手机虚拟摄像头与麦克风")
                                },
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error)
                            ) { Text("停止虚拟摄像头") }
                        } else {
                            FilledTonalButton(
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    val camGranted = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
                                    val micGranted = ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
                                    if (camGranted) {
                                        startVirtualCamService(activePeer, useFrontCamera, micGranted)
                                    } else {
                                        vcamPermLauncher.launch(arrayOf(Manifest.permission.CAMERA, Manifest.permission.RECORD_AUDIO))
                                    }
                                }
                            ) { Text("作为电脑虚拟摄像头") }
                        }
                        FilledTonalButton(
                            onClick = { useFrontCamera = !useFrontCamera }
                        ) { Text(if (useFrontCamera) "前置" else "后置") }
                    }
                }

                Text(
                    text = "采用接收端按需拉取模式：点击查看对端屏幕后将自动新开独立窗口（支持横屏自动旋转与系统小窗），在投屏窗左侧「>」浮窗可随时动态调节码率。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
