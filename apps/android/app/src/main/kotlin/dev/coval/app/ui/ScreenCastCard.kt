package dev.coval.app.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.media.projection.MediaProjectionManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import dev.coval.app.media.AndroidMediaSessionHub
import dev.coval.app.security.TrustedPeer
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.MediaCastForegroundService
import dev.coval.core.media.RtcSignalPayload

@Composable
fun ScreenCastCard(
    activePeer: TrustedPeer?,
    onFeedback: (String) -> Unit
) {
    val context = LocalContext.current
    val activeSession by AndroidMediaSessionHub.activeSession.collectAsState()
    val isCastingToActive = activeSession != null && activePeer != null && activeSession?.peerId == activePeer.deviceId

    val projectionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val peer = activePeer ?: return@rememberLauncherForActivityResult
        if (result.resultCode != Activity.RESULT_OK || result.data == null) {
            onFeedback("已取消屏幕共享授权")
            return@rememberLauncherForActivityResult
        }
        val sessionId = "cast-${System.nanoTime()}"
        val svcIntent = Intent(context, MediaCastForegroundService::class.java).apply {
            putExtra(MediaCastForegroundService.EXTRA_HAS_PROJECTION, true)
            putExtra(MediaCastForegroundService.EXTRA_RESULT_CODE, result.resultCode)
            putExtra(MediaCastForegroundService.EXTRA_RESULT_DATA, result.data)
            putExtra(MediaCastForegroundService.EXTRA_PEER_ID, peer.deviceId)
            putExtra(MediaCastForegroundService.EXTRA_SESSION_ID, sessionId)
        }
        ContextCompat.startForegroundService(context, svcIntent)
        AndroidMediaSessionHub.startRtcOffer(
            peerId = peer.deviceId,
            sessionId = sessionId,
            bindAddress = null,
            iceServers = emptyArray(),
            signalSender = { envelope -> AndroidSynergyHub.sendRawControl(peer.deviceId, envelope) }
        )
        onFeedback("已开始向「${peer.deviceName}」共享屏幕")
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = "屏幕共享",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    val subtitle = when {
                        activePeer == null -> "连接设备后可将本机画面实时共享给对方"
                        isCastingToActive -> {
                            val mbps = (activeSession?.currentBitrateBps ?: 0) / 1_000_000.0
                            "正在共享至「${activePeer.deviceName}」· 自适应 %.1f Mbps".format(mbps)
                        }
                        else -> "将本机画面实时共享到「${activePeer.deviceName}」，支持横竖屏切换"
                    }
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            if (activePeer != null) {
                if (isCastingToActive) {
                    OutlinedButton(
                        onClick = {
                            val sid = activeSession?.sessionId.orEmpty()
                            AndroidSynergyHub.sendRawControl(
                                activePeer.deviceId,
                                AndroidMediaSessionHub.buildSignalEnvelope(RtcSignalPayload(sid, "stop"))
                            )
                            val stopIntent = Intent(context, MediaCastForegroundService::class.java).apply {
                                action = MediaCastForegroundService.ACTION_STOP
                            }
                            context.startService(stopIntent)
                            onFeedback("已停止屏幕共享")
                        },
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error)
                    ) {
                        Text("停止共享")
                    }
                } else {
                    Button(
                        onClick = {
                            val mgr = context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as? MediaProjectionManager
                            if (mgr == null) {
                                onFeedback("当前设备不支持屏幕共享")
                            } else {
                                projectionLauncher.launch(mgr.createScreenCaptureIntent())
                            }
                        }
                    ) {
                        Text("开始共享屏幕")
                    }
                }
            }
        }
    }
}
