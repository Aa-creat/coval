package dev.coval.app.ui

import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import dev.coval.app.media.AndroidMediaSessionHub
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.core.media.InputEventCodec
import kotlinx.coroutines.delay

internal object RemoteImeInputBridge {
    const val SENTINEL = "\u200B"

    sealed interface Action {
        data object HoldComposing : Action
        data object Backspace : Action
        data class Commit(val text: String) : Action
        data object NoOp : Action
    }

    fun evaluateChange(text: String, isComposing: Boolean): Action {
        if (isComposing) return Action.HoldComposing
        if (text.isEmpty()) return Action.Backspace
        val stripped = text.replace(SENTINEL, "")
        return if (stripped.isNotEmpty()) Action.Commit(stripped) else Action.NoOp
    }
}

@Composable
fun RemoteImeInputHost(
    peerId: String,
    active: Boolean,
    modifier: Modifier = Modifier
) {
    val focusRequester = remember { FocusRequester() }
    val keyboard = LocalSoftwareKeyboardController.current
    var buffer by remember {
        mutableStateOf(TextFieldValue(RemoteImeInputBridge.SENTINEL, TextRange(1)))
    }

    LaunchedEffect(active) {
        if (active) {
            buffer = TextFieldValue(RemoteImeInputBridge.SENTINEL, TextRange(1))
            delay(40L)
            runCatching { focusRequester.requestFocus() }
            keyboard?.show()
        } else {
            keyboard?.hide()
        }
    }

    if (!active) return

    BasicTextField(
        value = buffer,
        onValueChange = { next ->
            when (val action = RemoteImeInputBridge.evaluateChange(next.text, next.composition != null)) {
                RemoteImeInputBridge.Action.HoldComposing -> buffer = next
                RemoteImeInputBridge.Action.Backspace -> {
                    AndroidSynergyHub.sendRawControl(peerId, AndroidMediaSessionHub.buildImeKeyEnvelope("backspace"))
                    buffer = TextFieldValue(RemoteImeInputBridge.SENTINEL, TextRange(1))
                }
                is RemoteImeInputBridge.Action.Commit -> {
                    AndroidSynergyHub.sendRawControl(peerId, AndroidMediaSessionHub.buildImeCommitEnvelope(action.text))
                    buffer = TextFieldValue(RemoteImeInputBridge.SENTINEL, TextRange(1))
                }
                RemoteImeInputBridge.Action.NoOp -> {
                    buffer = TextFieldValue(RemoteImeInputBridge.SENTINEL, TextRange(1))
                }
            }
        },
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
        keyboardActions = KeyboardActions(
            onSend = {
                AndroidSynergyHub.sendRawControl(peerId, AndroidMediaSessionHub.buildImeKeyEnvelope("enter"))
                buffer = TextFieldValue(RemoteImeInputBridge.SENTINEL, TextRange(1))
            }
        ),
        singleLine = true,
        modifier = modifier
            .size(1.dp)
            .alpha(0f)
            .focusRequester(focusRequester)
    )
}

/**
 * Full-window pointer overlay that maps Android touch gestures to unified cross-platform
 * `input_event` payloads (`mouse_abs` in normalized `x`/`y` + `coordSpace="norm"`,
 * `mouse_btn` with `1=Left, 2=Right`, `mouse_wheel`) with a 250ms deadman heartbeat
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
                    fun toNormX(px: Float): Float = ((px - offsetX) / videoW).coerceIn(0f, 1f)
                    fun toNormY(py: Float): Float = ((py - offsetY) / videoH).coerceIn(0f, 1f)

                    var leftDownSent = false
                    var lastTwoFingerY = Float.NaN
                    val downNx = toNormX(down.position.x)
                    val downNy = toNormY(down.position.y)
                    var lastNx = downNx
                    var lastNy = downNy
                    AndroidSynergyHub.sendRawControl(
                        peerId,
                        AndroidMediaSessionHub.buildInputEnvelope(
                            kind = "mouse_abs",
                            x = downNx,
                            y = downNy,
                            coordSpace = InputEventCodec.COORD_SPACE_NORM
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
                                    AndroidMediaSessionHub.buildInputEnvelope(
                                        kind = "mouse_btn",
                                        code = InputEventCodec.MOUSE_BUTTON_LEFT,
                                        down = true,
                                        x = lastNx,
                                        y = lastNy,
                                        coordSpace = InputEventCodec.COORD_SPACE_NORM
                                    )
                                )
                                AndroidSynergyHub.sendRawControl(
                                    peerId,
                                    AndroidMediaSessionHub.buildInputEnvelope(
                                        kind = "mouse_btn",
                                        code = InputEventCodec.MOUSE_BUTTON_LEFT,
                                        down = false,
                                        x = lastNx,
                                        y = lastNy,
                                        coordSpace = InputEventCodec.COORD_SPACE_NORM
                                    )
                                )
                            } else if (leftDownSent) {
                                AndroidSynergyHub.sendRawControl(
                                    peerId,
                                    AndroidMediaSessionHub.buildInputEnvelope(
                                        kind = "mouse_btn",
                                        code = InputEventCodec.MOUSE_BUTTON_LEFT,
                                        down = false,
                                        x = lastNx,
                                        y = lastNy,
                                        coordSpace = InputEventCodec.COORD_SPACE_NORM
                                    )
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
                        lastNx = toNormX(p.position.x)
                        lastNy = toNormY(p.position.y)
                        val distSq = (p.position.x - down.position.x) * (p.position.x - down.position.x) +
                            (p.position.y - down.position.y) * (p.position.y - down.position.y)
                        if (!leftDownSent && distSq > 144f) {
                            leftDownSent = true
                            AndroidSynergyHub.sendRawControl(
                                peerId,
                                AndroidMediaSessionHub.buildInputEnvelope(
                                    kind = "mouse_btn",
                                    code = InputEventCodec.MOUSE_BUTTON_LEFT,
                                    down = true,
                                    x = downNx,
                                    y = downNy,
                                    coordSpace = InputEventCodec.COORD_SPACE_NORM
                                )
                            )
                        }
                        AndroidSynergyHub.sendRawControl(
                            peerId,
                            AndroidMediaSessionHub.buildInputEnvelope(
                                kind = "mouse_abs",
                                x = lastNx,
                                y = lastNy,
                                coordSpace = InputEventCodec.COORD_SPACE_NORM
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
    onToggleAudioMuted: (Boolean) -> Unit,
    keyboardActive: Boolean = false,
    onToggleKeyboard: (Boolean) -> Unit = {}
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
                selected = keyboardActive,
                onClick = { onToggleKeyboard(!keyboardActive) },
                label = { Text(if (keyboardActive) "键盘：开" else "键盘") }
            )
            FilterChip(
                selected = false,
                onClick = {
                    AndroidSynergyHub.sendRawControl(
                        peerId,
                        AndroidMediaSessionHub.buildInputEnvelope(kind = "mouse_btn", code = InputEventCodec.MOUSE_BUTTON_RIGHT, down = true)
                    )
                    AndroidSynergyHub.sendRawControl(
                        peerId,
                        AndroidMediaSessionHub.buildInputEnvelope(kind = "mouse_btn", code = InputEventCodec.MOUSE_BUTTON_RIGHT, down = false)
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
