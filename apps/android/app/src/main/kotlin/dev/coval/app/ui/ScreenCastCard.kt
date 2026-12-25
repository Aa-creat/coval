package dev.coval.app.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.media.MediaFormat
import android.media.projection.MediaProjectionManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import dev.coval.app.media.AndroidMediaSessionHub
import dev.coval.app.media.AndroidScreenCastEngine
import dev.coval.app.security.TrustedPeer
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.MediaCastForegroundService
import dev.coval.core.media.RtcSignalPayload

/**
 * Non-scrolling single-screen Screen Cast page:
 * - On tablets / expanded screens: left control menu (codec, resolution, bitrate) + right realistic phone-sized preview.
 * - On phones: compact top control bar + phone preview fitting strictly in one screen.
 */
@OptIn(ExperimentalLayoutApi::class)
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
    val isCastingToActive = activeSession != null && activePeer != null && activeSession?.peerId == activePeer.deviceId

    val hasHevc = remember { AndroidScreenCastEngine.hasHardwareEncoder(MediaFormat.MIMETYPE_VIDEO_HEVC) }
    val hasAv1 = remember { AndroidScreenCastEngine.hasHardwareEncoder(MediaFormat.MIMETYPE_VIDEO_AV1) }
    var selectedMime by remember { mutableStateOf(AndroidScreenCastEngine.pickDefaultHardwareMime()) }
    var selectedMaxEdge by remember { mutableIntStateOf(0) } // 0=原生, 1920=1080p, 1280=720p
    fun recommendedBitrateMbps(maxEdge: Int, mime: String): Float {
        val base = when (maxEdge) {
            1280 -> 3.0f
            1920 -> 6.0f
            else -> 10.0f
        }
        return if (mime == MediaFormat.MIMETYPE_VIDEO_AVC) (base * 1.25f).coerceAtMost(16f) else base
    }
    var bitrateMbps by remember { mutableFloatStateOf(recommendedBitrateMbps(selectedMaxEdge, selectedMime)) }
    var incomingMeta by remember { mutableStateOf<String?>(null) }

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
            putExtra(MediaCastForegroundService.EXTRA_CODEC_MIME, selectedMime)
            putExtra(MediaCastForegroundService.EXTRA_BITRATE_BPS, (bitrateMbps * 1_000_000f).toInt())
            putExtra(MediaCastForegroundService.EXTRA_MAX_EDGE, selectedMaxEdge)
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

    val controlPanel: @Composable (Modifier) -> Unit = { panelMod ->
        Surface(
            modifier = panelMod,
            shape = RoundedCornerShape(26.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLow
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    FilledTonalButton(onClick = onBack, shape = RoundedCornerShape(18.dp)) {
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

                if (activePeer != null) {
                    if (isCastingToActive) {
                        OutlinedButton(
                            modifier = Modifier.fillMaxWidth(),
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
                        ) { Text("停止共享屏幕") }
                    } else {
                        Button(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                val mgr = context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as? MediaProjectionManager
                                if (mgr == null) onFeedback("当前设备不支持屏幕共享")
                                else projectionLauncher.launch(mgr.createScreenCaptureIntent())
                            }
                        ) { Text("开始共享屏幕") }
                    }
                }

                Text("编码格式", style = MaterialTheme.typography.labelLarge)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (hasHevc) {
                        FilterChip(
                            selected = selectedMime == MediaFormat.MIMETYPE_VIDEO_HEVC,
                            onClick = {
                                selectedMime = MediaFormat.MIMETYPE_VIDEO_HEVC
                                bitrateMbps = recommendedBitrateMbps(selectedMaxEdge, selectedMime)
                            },
                            label = { Text("HEVC (推荐)") }
                        )
                    }
                    if (hasAv1) {
                        FilterChip(
                            selected = selectedMime == MediaFormat.MIMETYPE_VIDEO_AV1,
                            onClick = {
                                selectedMime = MediaFormat.MIMETYPE_VIDEO_AV1
                                bitrateMbps = recommendedBitrateMbps(selectedMaxEdge, selectedMime)
                            },
                            label = { Text("AV1 (硬编)") }
                        )
                    }
                    FilterChip(
                        selected = selectedMime == MediaFormat.MIMETYPE_VIDEO_AVC,
                        onClick = {
                            selectedMime = MediaFormat.MIMETYPE_VIDEO_AVC
                            bitrateMbps = recommendedBitrateMbps(selectedMaxEdge, selectedMime)
                        },
                        label = { Text("H.264") }
                    )
                }

                Text("分辨率", style = MaterialTheme.typography.labelLarge)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "原生 1:1", 1920 to "1080p", 1280 to "720p").forEach { (edge, label) ->
                        FilterChip(
                            selected = selectedMaxEdge == edge,
                            onClick = {
                                selectedMaxEdge = edge
                                bitrateMbps = recommendedBitrateMbps(edge, selectedMime)
                                if (isCastingToActive) {
                                    AndroidMediaSessionHub.updateActiveCastMaxEdge(edge)
                                    AndroidMediaSessionHub.updateActiveCastBitrate((bitrateMbps * 1_000_000f).toInt())
                                }
                            },
                            label = { Text(label) }
                        )
                    }
                }

                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = "目标码率：%.1f Mbps".format(bitrateMbps),
                        style = MaterialTheme.typography.labelLarge
                    )
                    Slider(
                        value = bitrateMbps,
                        onValueChange = { v ->
                            bitrateMbps = v
                            if (isCastingToActive) {
                                AndroidMediaSessionHub.updateActiveCastBitrate((v * 1_000_000f).toInt())
                            }
                        },
                        valueRange = 1.5f..16f
                    )
                }

                incomingMeta?.let { meta ->
                    Text(
                        text = "接收流：$meta",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }
        }
    }

    if (isExpandedScreen) {
        // Tablet / desktop-class screen: strictly single-screen non-scrolling split pane
        Row(
            modifier = Modifier.fillMaxSize().padding(horizontal = 24.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.spacedBy(20.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            controlPanel(Modifier.width(330.dp).fillMaxHeight())
            if (activePeer != null) {
                AndroidVideoDecoderView(
                    peerId = activePeer.deviceId,
                    modifier = Modifier.weight(1f).fillMaxHeight(),
                    onStreamMeta = { codec, w, h -> incomingMeta = "$codec · ${w}×${h}" }
                )
            }
        }
    } else {
        Column(
            modifier = Modifier.fillMaxSize().padding(horizontal = 14.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            controlPanel(Modifier.fillMaxWidth().weight(0.45f))
            if (activePeer != null) {
                AndroidVideoDecoderView(
                    peerId = activePeer.deviceId,
                    modifier = Modifier.fillMaxWidth().weight(0.55f),
                    onStreamMeta = { codec, w, h -> incomingMeta = "$codec · ${w}×${h}" }
                )
            }
        }
    }
}
