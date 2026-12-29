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
    val seq: Long = 0L
)
