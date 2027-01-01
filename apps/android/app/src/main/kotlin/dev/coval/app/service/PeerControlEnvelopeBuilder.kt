package dev.coval.app.service

import java.util.Locale

/**
 * Pure-Kotlin builder for v5 LAN/USB peer control envelopes, capability manifests,
 * hello/hello_ack payloads, canonical CVDT salt ordering, and platform timeout policies.
 * Shared by [UsbHandshakeRunner] and [AndroidPeerServer] without Android framework dependencies.
 */
object PeerControlEnvelopeBuilder {
    const val PROTOCOL_VERSION = 5
    const val ACTIVE_TIER = 1
    const val POWER_SCORE = 60
    const val DEFAULT_DESKTOP_READ_TIMEOUT_MS = 40_000

    fun isMobilePlatform(platform: String): Boolean =
        platform == "android" || platform == "tablet"

    fun canonicalCvdtSalt(localBootId: String, remoteBootId: String): String =
        if (localBootId <= remoteBootId) "$localBootId:$remoteBootId" else "$remoteBootId:$localBootId"

    fun readTimeoutMs(
        platform: String,
        mobileTimeoutMs: Int,
        desktopTimeoutMs: Int = DEFAULT_DESKTOP_READ_TIMEOUT_MS,
    ): Int = if (isMobilePlatform(platform)) mobileTimeoutMs else desktopTimeoutMs

    fun buildCapabilityManifestJson(
        deviceId: String,
        deviceName: String,
        platform: String,
        clipboardAutoPush: Boolean,
    ): String = buildString(256) {
        append('{')
        appendKey("deviceId"); appendJsonString(deviceId)
        append(','); appendKey("deviceName"); appendJsonString(deviceName)
        append(','); appendKey("platform"); appendJsonString(platform)
        append(",\"protocolVersion\":"); append(PROTOCOL_VERSION)
        append(",\"activeTier\":"); append(ACTIVE_TIER)
        append(",\"powerScore\":"); append(POWER_SCORE)
        append(",\"features\":{")
        append("\"cloudFilesVfs\":false,\"thumbnails\":false,\"clipboardAutoPush\":")
        append(clipboardAutoPush)
        append(",\"notificationsInlineReply\":false,\"sctpScreenCast\":false")
        append(",\"virtualWebcam\":false,\"tier2MultiWindow\":false}}")
    }

    fun buildHelloPayloadJson(
        deviceId: String,
        deviceName: String,
        platform: String,
        bootId: String,
        connSeq: Long,
        clipboardAutoPush: Boolean,
        cryptoCapabilitiesJson: String? = null,
    ): String = buildString(384) {
        append("{\"protocolVersion\":"); append(PROTOCOL_VERSION)
        append(",\"minSupportedVersion\":"); append(PROTOCOL_VERSION)
        append(','); appendKey("deviceId"); appendJsonString(deviceId)
        append(','); appendKey("bootId"); appendJsonString(bootId)
        append(",\"connSeq\":"); append(connSeq)
        append(",\"powerScore\":"); append(POWER_SCORE)
        append(",\"capabilityManifest\":")
        append(buildCapabilityManifestJson(deviceId, deviceName, platform, clipboardAutoPush))
        if (!cryptoCapabilitiesJson.isNullOrBlank()) {
            append(",\"cryptoCapabilities\":")
            append(cryptoCapabilitiesJson.trim())
        }
        append('}')
    }

    fun buildHelloAckPayloadJson(
        deviceId: String,
        deviceName: String,
        platform: String,
        bootId: String,
        connSeq: Long,
        clipboardAutoPush: Boolean,
        cryptoCapabilitiesJson: String? = null,
    ): String = buildString(384) {
        append("{\"protocolVersion\":"); append(PROTOCOL_VERSION)
        append(",\"minSupportedVersion\":"); append(PROTOCOL_VERSION)
        append(",\"effectiveVersion\":"); append(PROTOCOL_VERSION)
        append(','); appendKey("deviceId"); appendJsonString(deviceId)
        append(','); appendKey("bootId"); appendJsonString(bootId)
        append(",\"connSeq\":"); append(connSeq)
        append(",\"powerScore\":"); append(POWER_SCORE)
        append(",\"capabilityManifest\":")
        append(buildCapabilityManifestJson(deviceId, deviceName, platform, clipboardAutoPush))
        if (!cryptoCapabilitiesJson.isNullOrBlank()) {
            append(",\"cryptoCapabilities\":")
            append(cryptoCapabilitiesJson.trim())
        }
        append('}')
    }

    fun buildEnvelopeJson(
        id: String,
        monoMs: Long,
        type: String,
        payloadRawJson: String,
        replyTo: String? = null,
    ): String = buildString(payloadRawJson.length + 96) {
        append("{\"v\":"); append(PROTOCOL_VERSION)
        append(','); appendKey("id"); appendJsonString(id)
        if (!replyTo.isNullOrBlank()) {
            append(','); appendKey("replyTo"); appendJsonString(replyTo)
        }
        append(",\"monoMs\":"); append(monoMs)
        append(','); appendKey("type"); appendJsonString(type)
        append(",\"payload\":"); append(payloadRawJson)
        append('}')
    }

    fun buildPongEnvelopeJson(id: String, monoMs: Long, replyTo: String? = null): String =
        buildEnvelopeJson(id, monoMs, "pong", "{\"origin\":\"android\"}", replyTo)

    fun buildIdentityRotateEnvelopeJson(
        id: String,
        monoMs: Long,
        payloadRawJson: String,
    ): String = buildEnvelopeJson(id, monoMs, "identity_rotate", payloadRawJson)

    fun buildIdentityRotateAckEnvelopeJson(
        id: String,
        monoMs: Long,
        payloadRawJson: String,
        replyTo: String? = null,
    ): String = buildEnvelopeJson(id, monoMs, "identity_rotate_ack", payloadRawJson, replyTo)

    fun buildDisconnectEnvelopeJson(
        id: String,
        monoMs: Long,
        frameType: String,
        reason: String,
    ): String {
        val payload = buildString(48) {
            append('{'); appendKey("reason"); appendJsonString(reason); append('}')
        }
        return buildEnvelopeJson(id, monoMs, frameType, payload)
    }

    private fun StringBuilder.appendKey(key: String) {
        append('"'); append(key); append("\":")
    }

    private fun StringBuilder.appendJsonString(value: String) {
        append('"')
        for (ch in value) {
            when (ch) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\b' -> append("\\b")
                '\u000C' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (ch.code < 0x20) {
                    append("\\u%04x".format(Locale.ROOT, ch.code))
                } else {
                    append(ch)
                }
            }
        }
        append('"')
    }
}
