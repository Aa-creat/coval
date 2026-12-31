package dev.coval.core.media

import kotlinx.serialization.Serializable

@Serializable
data class RtcSignalPayload(
    val sessionId: String,
    val kind: String,
    val sdp: String? = null,
    val candidate: String? = null,
    val mid: String? = null,
    val windowId: String? = null,
    val streamEpoch: Int? = null,
    val srttMs: Double? = null,
    val bitrateBps: Int? = null,
    val accepted: Boolean? = null,
    val error: String? = null,
    val useFront: Boolean? = null
)

@Serializable
data class InputEventPayload(
    val kind: String,
    val windowId: String? = null,
    val code: Int = 0,
    val down: Boolean = false,
    val x: Float = 0f,
    val y: Float = 0f,
    val dx: Float = 0f,
    val dy: Float = 0f,
    val seq: Long = 0L,
    val coordSpace: String? = null
)

object InputEventCodec {
    const val MOUSE_BUTTON_LEFT = 1
    const val MOUSE_BUTTON_RIGHT = 2
    const val MOUSE_BUTTON_MIDDLE = 3
    const val COORD_SPACE_NORM = "norm"
    const val COORD_SPACE_U16 = "u16"

    fun normalizeMouseButton(code: Int): Int = when (code) {
        MOUSE_BUTTON_RIGHT -> MOUSE_BUTTON_RIGHT
        MOUSE_BUTTON_MIDDLE -> MOUSE_BUTTON_MIDDLE
        else -> MOUSE_BUTTON_LEFT
    }

    fun resolveAbsoluteNorm(
        x: Double,
        y: Double,
        dx: Double = Double.NaN,
        dy: Double = Double.NaN,
        coordSpace: String? = null
    ): Pair<Float, Float>? {
        val hasXY = !x.isNaN() && !y.isNaN()
        val hasLegacyDxDy = coordSpace.isNullOrEmpty() &&
            (!hasXY || (x == 0.0 && y == 0.0)) &&
            !dx.isNaN() && !dy.isNaN() && (dx != 0.0 || dy != 0.0)
        val rx: Double
        val ry: Double
        val effectiveSpace: String?
        if (hasLegacyDxDy) {
            rx = dx
            ry = dy
            effectiveSpace = if (rx > 1.0 || ry > 1.0) COORD_SPACE_U16 else COORD_SPACE_NORM
        } else if (hasXY) {
            rx = x
            ry = y
            effectiveSpace = coordSpace
        } else {
            return null
        }
        val isU16 = effectiveSpace == COORD_SPACE_U16 ||
            (effectiveSpace.isNullOrEmpty() && (rx > 1.0 || ry > 1.0))
        val nx = (if (isU16) rx / 65535.0 else rx).toFloat().coerceIn(0f, 1f)
        val ny = (if (isU16) ry / 65535.0 else ry).toFloat().coerceIn(0f, 1f)
        return nx to ny
    }

    fun resolveAbsoluteU16(payload: InputEventPayload): Pair<Int, Int> {
        val (nx, ny) = resolveAbsoluteNorm(
            x = payload.x.toDouble(),
            y = payload.y.toDouble(),
            dx = payload.dx.toDouble(),
            dy = payload.dy.toDouble(),
            coordSpace = payload.coordSpace
        ) ?: (0f to 0f)
        return kotlin.math.round(nx * 65535f).toInt() to kotlin.math.round(ny * 65535f).toInt()
    }
}
