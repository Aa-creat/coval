package dev.coval.app.media

import dev.coval.core.media.RtcSignalPayload

/**
 * Pure Kotlin builder for v5 media, input, IME, and WebRTC signaling control envelopes.
 * Keeps JSON serialization deterministic, finite-number safe, and directly JVM-testable
 * without Android framework stubs.
 */
object MediaEnvelopeBuilder {

    fun buildInputEnvelope(
        kind: String,
        code: Int = 0,
        down: Boolean = false,
        dx: Float = 0f,
        dy: Float = 0f,
        x: Float = 0f,
        y: Float = 0f,
        coordSpace: String? = null,
        seq: Long,
        idNanos: Long = seq,
        monoMs: Long
    ): String {
        val payload = buildJsonObject {
            field("kind", kind)
            if (code != 0) field("code", code)
            if (down) field("down", true)
            if (dx != 0f) field("dx", finiteOrZero(dx.toDouble()))
            if (dy != 0f) field("dy", finiteOrZero(dy.toDouble()))
            if (coordSpace != null || kind == "mouse_abs" || x != 0f || y != 0f) {
                field("x", finiteOrZero(x.toDouble()))
                field("y", finiteOrZero(y.toDouble()))
            }
            if (coordSpace != null) field("coordSpace", coordSpace)
            field("seq", seq)
        }
        return wrapEnvelope(id = "inp-$idNanos", monoMs = monoMs, type = "input_event", payloadJson = payload)
    }

    fun buildImeCommitEnvelope(
        text: String,
        inputSeq: Long,
        monoMs: Long
    ): String {
        val payload = buildJsonObject {
            field("castSessionId", "cast")
            field("inputSeq", inputSeq)
            field("text", text)
        }
        return wrapEnvelope(id = "imec-$inputSeq", monoMs = monoMs, type = "ime_commit", payloadJson = payload)
    }

    fun buildImeKeyEnvelope(
        key: String,
        mods: List<String>? = null,
        inputSeq: Long,
        monoMs: Long
    ): String {
        val payload = buildJsonObject {
            field("castSessionId", "cast")
            field("inputSeq", inputSeq)
            field("key", key)
            if (!mods.isNullOrEmpty()) {
                fieldRaw("mods", buildStringArray(mods))
            }
        }
        return wrapEnvelope(id = "imek-$inputSeq", monoMs = monoMs, type = "ime_key", payloadJson = payload)
    }

    fun buildSignalEnvelope(
        signal: RtcSignalPayload,
        idNanos: Long,
        monoMs: Long
    ): String {
        val payload = buildJsonObject {
            field("sessionId", signal.sessionId)
            field("kind", signal.kind)
            signal.sdp?.let { field("sdp", it) }
            signal.candidate?.let { field("candidate", it) }
            signal.mid?.let { field("mid", it) }
            signal.windowId?.let { field("windowId", it) }
            signal.streamEpoch?.let { field("streamEpoch", it) }
            signal.srttMs?.let { field("srttMs", finiteOrZero(it)) }
            signal.bitrateBps?.let { field("bitrateBps", it) }
            signal.accepted?.let { field("accepted", it) }
            signal.error?.let { field("error", it) }
            signal.useFront?.let { field("useFront", it) }
        }
        return wrapEnvelope(id = "rtc-$idNanos", monoMs = monoMs, type = "rtc_signal", payloadJson = payload)
    }

    private fun wrapEnvelope(id: String, monoMs: Long, type: String, payloadJson: String): String =
        buildJsonObject {
            field("v", 5)
            field("id", id)
            field("monoMs", monoMs)
            field("type", type)
            fieldRaw("payload", payloadJson)
        }

    private fun finiteOrZero(value: Double): Double = if (!value.isFinite() || value == 0.0) 0.0 else value

    private fun buildStringArray(items: List<String>): String = buildString {
        append('[')
        items.forEachIndexed { idx, item ->
            if (idx > 0) append(',')
            appendJsonString(this, item)
        }
        append(']')
    }

    private class JsonObjectBuilder {
        private val sb = StringBuilder().append('{')
        private var first = true

        private fun appendKey(key: String) {
            if (!first) sb.append(',')
            first = false
            appendJsonString(sb, key)
            sb.append(':')
        }

        fun field(key: String, value: String) {
            appendKey(key)
            appendJsonString(sb, value)
        }

        fun field(key: String, value: Int) {
            appendKey(key)
            sb.append(value)
        }

        fun field(key: String, value: Long) {
            appendKey(key)
            sb.append(value)
        }

        fun field(key: String, value: Double) {
            appendKey(key)
            sb.append(value)
        }

        fun field(key: String, value: Boolean) {
            appendKey(key)
            sb.append(value)
        }

        fun fieldRaw(key: String, rawJson: String) {
            appendKey(key)
            sb.append(rawJson)
        }

        fun build(): String = sb.append('}').toString()
    }

    private inline fun buildJsonObject(block: JsonObjectBuilder.() -> Unit): String =
        JsonObjectBuilder().apply(block).build()

    private fun appendJsonString(sb: StringBuilder, value: String) {
        sb.append('"')
        for (ch in value) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch.code < 0x20) {
                    sb.append("\\u")
                    sb.append(ch.code.toString(16).padStart(4, '0'))
                } else {
                    sb.append(ch)
                }
            }
        }
        sb.append('"')
    }
}
