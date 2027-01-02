package dev.coval.core.transport

import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

enum class WanInboundControlAction {
    DROP_UNTRUSTED,
    HANDLE_PING,
    IGNORE_PONG,
    HANDLE_REMOTE_UNPAIR,
    HANDLE_REMOTE_DISCONNECT,
    FORWARD_TO_SYNERGY
}

/**
 * Pure classification and envelope builder for WAN (WebRTC P2P & WSS Relay) session control frames.
 * Ensures untrusted peers fail closed and inbound unpair/disconnect frames are never silently dropped.
 */
object WanSessionControlPolicy {
    fun classifyInboundEnvelope(type: String?, isPeerTrusted: Boolean): WanInboundControlAction {
        if (!isPeerTrusted) return WanInboundControlAction.DROP_UNTRUSTED
        return when (type) {
            "ping" -> WanInboundControlAction.HANDLE_PING
            "pong" -> WanInboundControlAction.IGNORE_PONG
            "unpair" -> WanInboundControlAction.HANDLE_REMOTE_UNPAIR
            "disconnect" -> WanInboundControlAction.HANDLE_REMOTE_DISCONNECT
            else -> WanInboundControlAction.FORWARD_TO_SYNERGY
        }
    }

    fun buildPeerControlEnvelopeJson(frameType: String, reason: String, monoMs: Long): String {
        val safeType = frameType.trim().ifEmpty { "disconnect" }
        val safeReason = reason.trim().ifEmpty { "user_disconnect" }
        return buildJsonObject {
            put("v", 5)
            put("id", "wan-$safeType-$monoMs")
            put("monoMs", monoMs)
            put("type", safeType)
            put("payload", buildJsonObject { put("reason", safeReason) })
        }.toString()
    }
}
