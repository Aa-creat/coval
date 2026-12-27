package dev.coval.app.ui

import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.unit.dp
import dev.coval.app.media.AndroidMediaSessionHub
import dev.coval.app.service.AndroidSynergyHub
import kotlinx.coroutines.delay

/**
 * Full-window pointer overlay that maps Android touch gestures to Windows SendInput events
 * (`mouse_abs` in [0, 65535], `mouse_btn`, `mouse_wheel`) with a 250ms deadman heartbeat
 * and guaranteed `release_all` on disable or dispose.
 */
@Composable
fun RemoteInputOverlay(
    peerId: String,
    enabled: Boolean,
    videoWidth: Int = 0,
    videoHeight: Int = 0,
    modifier: Modifier = Modifier
) {
    val latestVideoW by rememberUpdatedState(videoWidth)
    val latestVideoH by rememberUpdatedState(videoHeight)
    LaunchedEffect(peerId, enabled) {
        if (!enabled) return@LaunchedEffect
        while (true) {
            AndroidSynergyHub.sendRawControl(
                peerId,
                AndroidMediaSessionHub.buildInputEnvelope(kind = "heartbeat")
            )
            delay(250L)
        }
    }

    DisposableEffect(peerId, enabled) {
        onDispose {
            if (enabled) {
                AndroidSynergyHub.sendRawControl(
                    peerId,
                    AndroidMediaSessionHub.buildInputEnvelope(kind = "release_all")
                )
            }
        }
    }

    if (!enabled) return

    Box(
        modifier = modifier
            .fillMaxSize()
            .pointerInput(peerId) {
                awaitEachGesture {
                    val down = awaitFirstDown(requireUnconsumed = false)
                    val w = size.width.coerceAtLeast(1).toFloat()
                    val h = size.height.coerceAtLeast(1).toFloat()
                    val availRatio = w / h
                    val vw = latestVideoW
                    val vh = latestVideoH
                    val videoRatio = if (vw > 0 && vh > 0) (vw.toFloat() / vh.toFloat()).coerceIn(0.38f, 2.6f) else availRatio
                    val videoW: Float
                    val videoH: Float
                    if (videoRatio > availRatio) {
                        videoW = w
                        videoH = (w / videoRatio).coerceAtLeast(1f)
                    } else {
                        videoH = h
                        videoW = (h * videoRatio).coerceAtLeast(1f)
                    }
                    val offsetX = (w - videoW) * 0.5f
                    val offsetY = (h - videoH) * 0.5f
                    fun toAbsX(px: Float): Float = (((px - offsetX) / videoW).coerceIn(0f, 1f) * 65535f)
                    fun toAbsY(py: Float): Float = (((py - offsetY) / videoH).coerceIn(0f, 1f) * 65535f)

                    var leftDownSent = false
                    var lastTwoFingerY = Float.NaN
                    AndroidSynergyHub.sendRawControl(
                        peerId,
                        AndroidMediaSessionHub.buildInputEnvelope(
                            kind = "mouse_abs",
                            dx = toAbsX(down.position.x),
                            dy = toAbsY(down.position.y)
                        )
                    )

                    while (true) {
                        val event = awaitPointerEvent()
                        val pressed = event.changes.filter { it.pressed }
                        if (pressed.isEmpty()) {
                            if (!leftDownSent && lastTwoFingerY.isNaN()) {
                                // Quick tap -> left click
                                AndroidSynergyHub.sendRawControl(
                                    peerId,
                                    AndroidMediaSessionHub.buildInputEnvelope(kind = "mouse_btn", code = 0, down = true)
                                )
                                AndroidSynergyHub.sendRawControl(
                                    peerId,
                                    AndroidMediaSessionHub.buildInputEnvelope(kind = "mouse_btn", code = 0, down = false)
                                )
                            } else if (leftDownSent) {
                                AndroidSynergyHub.sendRawControl(
                                    peerId,
                                    AndroidMediaSessionHub.buildInputEnvelope(kind = "mouse_btn", code = 0, down = false)
                                )
                            }
                            break
                        }

                        if (pressed.size >= 2) {
                            val avgY = (pressed[0].position.y + pressed[1].position.y) * 0.5f
                            if (!lastTwoFingerY.isNaN()) {
                                val deltaY = avgY - lastTwoFingerY
                                if (kotlin.math.abs(deltaY) >= 8f) {
                                    val wheel = if (deltaY > 0f) -120f else 120f
                                    AndroidSynergyHub.sendRawControl(
                                        peerId,
                                        AndroidMediaSessionHub.buildInputEnvelope(kind = "mouse_wheel", dy = wheel)
                                    )
                                    lastTwoFingerY = avgY
                                }
                            } else {
                                lastTwoFingerY = avgY
                            }
                            continue
                        }

                        if (!lastTwoFingerY.isNaN()) continue
                        val p = pressed[0]
                        val distSq = (p.position.x - down.position.x) * (p.position.x - down.position.x) +
                            (p.position.y - down.position.y) * (p.position.y - down.position.y)
                        if (!leftDownSent && distSq > 144f) {
                            leftDownSent = true
                            AndroidSynergyHub.sendRawControl(
                                peerId,
                                AndroidMediaSessionHub.buildInputEnvelope(kind = "mouse_btn", code = 0, down = true)
                            )
                        }
                        AndroidSynergyHub.sendRawControl(
                            peerId,
                            AndroidMediaSessionHub.buildInputEnvelope(
                                kind = "mouse_abs",
                                dx = toAbsX(p.position.x),
                                dy = toAbsY(p.position.y)
                            )
                        )
                    }
                }
            }
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun RemoteControlQuickActions(
    peerId: String,
    remoteControlEnabled: Boolean,
    onToggleRemoteControl: (Boolean) -> Unit,
    audioMuted: Boolean,
    onToggleAudioMuted: (Boolean) -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("声音与反控", style = MaterialTheme.typography.labelLarge)
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            FilterChip(
                selected = !audioMuted,
                onClick = { onToggleAudioMuted(!audioMuted) },
                label = { Text(if (audioMuted) "声音：静音" else "声音：开启") }
            )
            FilterChip(
                selected = remoteControlEnabled,
                onClick = { onToggleRemoteControl(!remoteControlEnabled) },
                label = { Text(if (remoteControlEnabled) "触控反控：开" else "触控反控：关") }
            )
            FilterChip(
                selected = false,
                onClick = {
                    AndroidSynergyHub.sendRawControl(
                        peerId,
                        AndroidMediaSessionHub.buildInputEnvelope(kind = "mouse_btn", code = 1, down = true)
                    )
                    AndroidSynergyHub.sendRawControl(
                        peerId,
                        AndroidMediaSessionHub.buildInputEnvelope(kind = "mouse_btn", code = 1, down = false)
                    )
                },
                label = { Text("右键") }
            )
            FilterChip(
                selected = false,
                onClick = {
                    AndroidSynergyHub.sendRawControl(
                        peerId,
                        AndroidMediaSessionHub.buildInputEnvelope(kind = "key_down", code = 0x1B, down = true)
                    )
                    AndroidSynergyHub.sendRawControl(
                        peerId,
                        AndroidMediaSessionHub.buildInputEnvelope(kind = "key_up", code = 0x1B, down = false)
                    )
                },
                label = { Text("Esc") }
            )
            FilterChip(
                selected = false,
                onClick = {
                    AndroidSynergyHub.sendRawControl(
                        peerId,
                        AndroidMediaSessionHub.buildInputEnvelope(kind = "release_all")
                    )
                },
                label = { Text("释放按键") }
            )
        }
    }
}
