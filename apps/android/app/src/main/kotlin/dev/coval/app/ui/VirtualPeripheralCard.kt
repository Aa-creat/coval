package dev.coval.app.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Videocam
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import dev.coval.app.media.AndroidMediaSessionHub
import dev.coval.app.security.TrustedPeer
import dev.coval.app.service.MediaCastForegroundService

/**
 * Dedicated Virtual Camera card decoupled from Screen Sharing.
 * Video-only (no virtual microphone). Lens switching is controlled by the requester (Windows)
 * during an active session; local start defaults to rear camera.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun VirtualPeripheralCard(
    onlinePeers: List<TrustedPeer>,
    onFeedback: (String) -> Unit
) {
    val context = LocalContext.current
    val isVirtualCamActive by AndroidMediaSessionHub.isVirtualCamActive.collectAsState()
    var pendingPeer by remember { mutableStateOf<TrustedPeer?>(null) }

    fun startVirtualCamService(peer: TrustedPeer) {
        val intent = Intent(context, MediaCastForegroundService::class.java).apply {
            putExtra(MediaCastForegroundService.EXTRA_HAS_CAMERA, true)
            putExtra(MediaCastForegroundService.EXTRA_USE_FRONT_CAMERA, false)
            putExtra(MediaCastForegroundService.EXTRA_PEER_ID, peer.deviceId)
        }
        ContextCompat.startForegroundService(context, intent)
        onFeedback("已向「${peer.deviceName}」开启手机虚拟摄像头")
    }

    val camPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        val peer = pendingPeer ?: return@rememberLauncherForActivityResult
        pendingPeer = null
        val camOk = granted ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        if (camOk) {
            startVirtualCamService(peer)
        } else {
            onFeedback("需要相机权限才能开启手机虚拟摄像头")
        }
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Rounded.Videocam, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Text(
                    "虚拟摄像头",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f)
                )
            }

            if (isVirtualCamActive) {
                OutlinedButton(
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        context.startService(Intent(context, MediaCastForegroundService::class.java).apply {
                            action = MediaCastForegroundService.ACTION_STOP
                            putExtra(MediaCastForegroundService.EXTRA_STOP_TARGET, MediaCastForegroundService.STOP_TARGET_VCAM)
                        })
                        onFeedback("已停止手机虚拟摄像头")
                    },
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    shape = RoundedCornerShape(16.dp)
                ) {
                    Text("停止虚拟摄像头")
                }
                Text(
                    "运行中：可在电脑端预览窗口随时切换前置/后置镜头。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else if (onlinePeers.isEmpty()) {
                Text(
                    "连接设备后，可将手机摄像头作为电脑虚拟摄像头使用（与屏幕共享独立运行）。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    onlinePeers.forEach { peer ->
                        FilledTonalButton(
                            onClick = {
                                val camGranted = ContextCompat.checkSelfPermission(
                                    context,
                                    Manifest.permission.CAMERA
                                ) == PackageManager.PERMISSION_GRANTED
                                if (camGranted) {
                                    startVirtualCamService(peer)
                                } else {
                                    pendingPeer = peer
                                    camPermLauncher.launch(Manifest.permission.CAMERA)
                                }
                            },
                            shape = RoundedCornerShape(16.dp)
                        ) {
                            Text("向「${peer.deviceName}」共享摄像头")
                        }
                    }
                }
            }
        }
    }
}
