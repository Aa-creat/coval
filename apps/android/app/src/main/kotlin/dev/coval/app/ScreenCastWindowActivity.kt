package dev.coval.app

import android.content.Context
import android.content.Intent
import android.content.pm.ActivityInfo
import android.media.MediaFormat
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ChevronLeft
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.coval.app.media.AndroidAudioPlayer
import dev.coval.app.media.AndroidMediaSessionHub
import dev.coval.app.media.AndroidScreenCastEngine
import dev.coval.app.media.CvmdMediaTransport
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.ui.AndroidVideoDecoderView
import dev.coval.app.ui.RemoteControlQuickActions
import dev.coval.app.ui.RemoteImeInputHost
import dev.coval.app.ui.RemoteInputOverlay
import dev.coval.app.ui.theme.CovalTheme
import dev.coval.app.ui.theme.CovalThemeStore
import dev.coval.core.media.RtcSignalPayload

/**
 * Dedicated independent screen-cast window for Android tablets / multi-window devices.
 * Maximizes video display area to fill the window and hides settings behind a left-edge '>' floating drawer.
 */
class ScreenCastWindowActivity : ComponentActivity() {
    companion object {
        private const val EXTRA_PEER_ID = "peer_id"
        private const val EXTRA_PEER_NAME = "peer_name"

        fun isTabletWindowCapable(context: Context): Boolean =
            context.resources.configuration.smallestScreenWidthDp >= 600

        fun launch(context: Context, peerId: String, peerName: String) {
            val intent = Intent(context, ScreenCastWindowActivity::class.java).apply {
                data = Uri.parse("coval://cast/$peerId")
                putExtra(EXTRA_PEER_ID, peerId)
                putExtra(EXTRA_PEER_NAME, peerName)
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP
                )
            }
            runCatching { context.startActivity(intent) }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
        )
        val peerId = intent.getStringExtra(EXTRA_PEER_ID).orEmpty()
        val peerName = intent.getStringExtra(EXTRA_PEER_NAME).orEmpty().ifBlank { "远端设备" }
        if (peerId.isBlank()) {
            finish()
            return
        }
        title = "屏幕共享 · $peerName"

        setContent {
            val themePref = remember { CovalThemeStore.load(this@ScreenCastWindowActivity) }
            CovalTheme(preference = themePref, darkTheme = true) {
                CastWindowContent(
                    peerId = peerId,
                    peerName = peerName,
                    onStreamOrientation = { isLandscape ->
                        if (!isTabletWindowCapable(this@ScreenCastWindowActivity) || !isInMultiWindowMode) {
                            val target = if (isLandscape) ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
                            else ActivityInfo.SCREEN_ORIENTATION_SENSOR_PORTRAIT
                            if (requestedOrientation != target) requestedOrientation = target
                        }
                    },
                    onCloseWindow = { finishAndRemoveTask() }
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CastWindowContent(
    peerId: String,
    peerName: String,
    onStreamOrientation: (Boolean) -> Unit,
    onCloseWindow: () -> Unit
) {
    val activeIncoming by CvmdMediaTransport.activeIncomingPeers.collectAsState()
    var sawActiveStream by remember { mutableStateOf(false) }
    var showSettings by remember { mutableStateOf(false) }
    var codecLabel by remember { mutableStateOf("HEVC") }
    var streamW by remember { mutableIntStateOf(0) }
    var streamH by remember { mutableIntStateOf(0) }
    var selectedMaxEdge by remember { mutableIntStateOf(0) }
    var bitrateMbps by remember { mutableFloatStateOf(6.0f) }
    var bitrateInitialized by remember { mutableStateOf(false) }
    var audioMuted by remember { mutableStateOf(false) }
    var remoteControlEnabled by remember { mutableStateOf(false) }
    var keyboardActive by remember { mutableStateOf(false) }

    val audioPlayer = remember(peerId) { AndroidAudioPlayer(peerId) }
    DisposableEffect(audioPlayer) {
        audioPlayer.start()
        onDispose { audioPlayer.release() }
    }
    LaunchedEffect(audioMuted) {
        audioPlayer.muted = audioMuted
    }

    LaunchedEffect(activeIncoming) {
        if (peerId in activeIncoming) {
            sawActiveStream = true
        } else if (sawActiveStream) {
            onCloseWindow()
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0xFF0E1117))
    ) {
        AndroidVideoDecoderView(
            peerId = peerId,
            modifier = Modifier.fillMaxSize(),
            onStreamMeta = { codec, w, h ->
                codecLabel = codec
                streamW = w
                streamH = h
                if (w > 0 && h > 0) {
                    onStreamOrientation(w > h)
                }
                if (!bitrateInitialized && w > 0 && h > 0) {
                    val mime = when (codec) {
                        "AV1" -> MediaFormat.MIMETYPE_VIDEO_AV1
                        "H.264" -> MediaFormat.MIMETYPE_VIDEO_AVC
                        else -> MediaFormat.MIMETYPE_VIDEO_HEVC
                    }
                    bitrateMbps = AndroidScreenCastEngine.recommendedBitrateForOutput(w, h, mime)
                    bitrateInitialized = true
                }
            }
        )

        RemoteInputOverlay(
            peerId = peerId,
            enabled = remoteControlEnabled && !showSettings,
            videoWidth = streamW,
            videoHeight = streamH,
            modifier = Modifier.fillMaxSize()
        )

        RemoteImeInputHost(
            peerId = peerId,
            active = keyboardActive && !showSettings,
            modifier = Modifier.align(Alignment.BottomCenter)
        )

        if (remoteControlEnabled && !showSettings) {
            Surface(
                onClick = { keyboardActive = !keyboardActive },
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(16.dp),
                shape = RoundedCornerShape(16.dp),
                color = if (keyboardActive) MaterialTheme.colorScheme.primaryContainer
                else MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.88f),
                contentColor = if (keyboardActive) MaterialTheme.colorScheme.onPrimaryContainer
                else MaterialTheme.colorScheme.onSurface,
                tonalElevation = 6.dp
            ) {
                Box(modifier = Modifier.padding(12.dp)) {
                    Icon(
                        imageVector = Icons.Rounded.Keyboard,
                        contentDescription = if (keyboardActive) "收起系统键盘" else "调出系统键盘",
                        modifier = Modifier.size(22.dp)
                    )
                }
            }
        }

        // Left-edge '>' floating handle when settings overlay is collapsed
        if (!showSettings) {
            Surface(
                onClick = { showSettings = true },
                modifier = Modifier
                    .align(Alignment.CenterStart)
                    .padding(start = 4.dp),
                shape = RoundedCornerShape(topEnd = 16.dp, bottomEnd = 16.dp, topStart = 8.dp, bottomStart = 8.dp),
                color = MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.84f),
                contentColor = MaterialTheme.colorScheme.onSurface,
                tonalElevation = 6.dp
            ) {
                Box(modifier = Modifier.padding(horizontal = 6.dp, vertical = 18.dp)) {
                    Icon(
                        imageVector = Icons.Rounded.ChevronRight,
                        contentDescription = "展开设置浮窗",
                        modifier = Modifier.size(22.dp)
                    )
                }
            }
        }

        // Scrim to dismiss floating settings when clicking outside
        AnimatedVisibility(
            visible = showSettings,
            enter = fadeIn(),
            exit = fadeOut()
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Black.copy(alpha = 0.35f))
                    .clickable(
                        indication = null,
                        interactionSource = remember { MutableInteractionSource() }
                    ) { showSettings = false }
            )
        }

        // Floating settings overlay anchored to left edge
        AnimatedVisibility(
            visible = showSettings,
            modifier = Modifier
                .align(Alignment.CenterStart)
                .statusBarsPadding()
                .padding(start = 12.dp, top = 12.dp, bottom = 12.dp),
            enter = slideInHorizontally { -it } + fadeIn(),
            exit = slideOutHorizontally { -it } + fadeOut()
        ) {
            Surface(
                modifier = Modifier.widthIn(min = 270.dp, max = 330.dp),
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.95f),
                contentColor = MaterialTheme.colorScheme.onSurface,
                tonalElevation = 8.dp
            ) {
                Column(
                    modifier = Modifier
                        .verticalScroll(rememberScrollState())
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = peerName,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        IconButton(onClick = { showSettings = false }) {
                            Icon(Icons.Rounded.ChevronLeft, contentDescription = "收起")
                        }
                    }

                    Text(
                        text = if (streamW > 0 && streamH > 0) "实时流：$codecLabel · ${streamW}×${streamH}" else "正在等待画面…",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary
                    )

                    RemoteControlQuickActions(
                        peerId = peerId,
                        remoteControlEnabled = remoteControlEnabled,
                        onToggleRemoteControl = { remoteControlEnabled = it },
                        audioMuted = audioMuted,
                        onToggleAudioMuted = { audioMuted = it },
                        keyboardActive = keyboardActive,
                        onToggleKeyboard = {
                            keyboardActive = it
                            if (it) showSettings = false
                        }
                    )

                    Text("分辨率", style = MaterialTheme.typography.labelLarge)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(0 to "原生 1:1", 1920 to "1080p", 1280 to "720p").forEach { (edge, label) ->
                            FilterChip(
                                selected = selectedMaxEdge == edge,
                                onClick = {
                                    selectedMaxEdge = edge
                                    AndroidSynergyHub.sendRawControl(
                                        peerId,
                                        AndroidMediaSessionHub.buildSignalEnvelope(
                                            RtcSignalPayload("cast-win", "telemetry", windowId = "res:$edge")
                                        )
                                    )
                                },
                                label = { Text(label) }
                            )
                        }
                    }

                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = "请求码率：%.1f Mbps".format(bitrateMbps),
                            style = MaterialTheme.typography.labelLarge
                        )
                        Slider(
                            value = bitrateMbps,
                            onValueChange = { v -> bitrateMbps = v },
                            onValueChangeFinished = {
                                AndroidSynergyHub.sendRawControl(
                                    peerId,
                                    AndroidMediaSessionHub.buildSignalEnvelope(
                                        RtcSignalPayload("cast-win", "telemetry", bitrateBps = (bitrateMbps * 1_000_000f).toInt())
                                    )
                                )
                            },
                            valueRange = 1.5f..50f
                        )
                    }

                    if (streamW > 0 && streamH > 0) {
                        val mime = when (codecLabel) {
                            "AV1" -> MediaFormat.MIMETYPE_VIDEO_AV1
                            "H.264" -> MediaFormat.MIMETYPE_VIDEO_AVC
                            else -> MediaFormat.MIMETYPE_VIDEO_HEVC
                        }
                        val rec = AndroidScreenCastEngine.recommendedBitrateForOutput(streamW, streamH, mime)
                        FilledTonalButton(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                bitrateMbps = rec
                                AndroidSynergyHub.sendRawControl(
                                    peerId,
                                    AndroidMediaSessionHub.buildSignalEnvelope(
                                        RtcSignalPayload("cast-win", "telemetry", bitrateBps = (rec * 1_000_000f).toInt())
                                    )
                                )
                            }
                        ) {
                            Text("应用动态推荐码率（%.1f Mbps）".format(rec))
                        }
                    }

                    OutlinedButton(
                        modifier = Modifier.fillMaxWidth(),
                        onClick = onCloseWindow,
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error)
                    ) {
                        Icon(Icons.Rounded.Close, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("关闭投屏窗口")
                    }
                }
            }
        }
    }
}
