package dev.coval.app.network

import java.util.concurrent.ConcurrentHashMap

data class WanIceCandidate(val candidate: String, val mid: String)

data class WanSignalPayload(
    val type: String,
    val sdp: String,
    val candidates: List<WanIceCandidate> = emptyList()
)

/**
 * Pure-Kotlin RFC 8259 JSON codec for SignalBoxDO offer/answer payloads
 * (wire-compatible with Windows WanSignalEnvelope and Android org.json.JSONObject,
 * runnable in plain JVM unit tests without android.jar org.json stubs).
 */
object WanSignalCodec {
    fun encode(payload: WanSignalPayload): String = buildString {
        append("{\"type\":")
        appendJsonString(payload.type)
        append(",\"sdp\":")
        appendJsonString(payload.sdp)
        append(",\"candidates\":[")
        payload.candidates.forEachIndexed { idx, c ->
            if (idx > 0) append(',')
            append("{\"candidate\":")
            appendJsonString(c.candidate)
            append(",\"mid\":")
            appendJsonString(c.mid)
            append('}')
        }
        append("]}")
    }

    fun decode(json: String): WanSignalPayload? {
        val parser = MiniJsonParser(json)
        val root = parser.parseObject() ?: return null
        if (!parser.isAtEnd()) return null
        val type = root["type"] as? String ?: ""
        val sdp = root["sdp"] as? String ?: ""
        if (sdp.isBlank()) return null
        val rawCands = root["candidates"] as? List<*> ?: emptyList<Any>()
        val candidates = ArrayList<WanIceCandidate>(rawCands.size)
        for (item in rawCands) {
            val map = item as? Map<*, *> ?: continue
            val cand = map["candidate"] as? String ?: continue
            if (cand.isBlank()) continue
            val mid = map["mid"] as? String ?: ""
            candidates.add(WanIceCandidate(cand, mid))
        }
        return WanSignalPayload(type = type, sdp = sdp, candidates = candidates)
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
                    append("\\u%04x".format(ch.code))
                } else {
                    append(ch)
                }
            }
        }
        append('"')
    }

    private val PARSE_ERROR = Any()

    private class MiniJsonParser(private val src: String) {
        private var pos = 0

        fun isAtEnd(): Boolean {
            skipWs()
            return pos == src.length
        }

        fun parseObject(): Map<String, Any?>? {
            skipWs()
            if (pos >= src.length || src[pos] != '{') return null
            pos++
            val map = LinkedHashMap<String, Any?>()
            skipWs()
            if (pos < src.length && src[pos] == '}') { pos++; return map }
            while (pos < src.length) {
                val key = parseString() ?: return null
                skipWs()
                if (pos >= src.length || src[pos] != ':') return null
                pos++
                val value = parseValue()
                if (value === PARSE_ERROR) return null
                map[key] = value
                skipWs()
                if (pos < src.length && src[pos] == ',') { pos++; continue }
                if (pos < src.length && src[pos] == '}') { pos++; return map }
                return null
            }
            return null
        }

        private fun parseArray(): List<Any?>? {
            if (pos >= src.length || src[pos] != '[') return null
            pos++
            val list = ArrayList<Any?>()
            skipWs()
            if (pos < src.length && src[pos] == ']') { pos++; return list }
            while (pos < src.length) {
                val value = parseValue()
                if (value === PARSE_ERROR) return null
                list.add(value)
                skipWs()
                if (pos < src.length && src[pos] == ',') { pos++; continue }
                if (pos < src.length && src[pos] == ']') { pos++; return list }
                return null
            }
            return null
        }

        private fun parseValue(): Any? {
            skipWs()
            if (pos >= src.length) return PARSE_ERROR
            return when (src[pos]) {
                '{' -> parseObject() ?: PARSE_ERROR
                '[' -> parseArray() ?: PARSE_ERROR
                '"' -> parseString() ?: PARSE_ERROR
                't' -> if (src.startsWith("true", pos)) { pos += 4; true } else PARSE_ERROR
                'f' -> if (src.startsWith("false", pos)) { pos += 5; false } else PARSE_ERROR
                'n' -> if (src.startsWith("null", pos)) { pos += 4; null } else PARSE_ERROR
                else -> parseNumber() ?: PARSE_ERROR
            }
        }

        private fun parseString(): String? {
            skipWs()
            if (pos >= src.length || src[pos] != '"') return null
            pos++
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                if (ch == '"') return sb.toString()
                if (ch == '\\') {
                    if (pos >= src.length) return null
                    when (val esc = src[pos++]) {
                        '"', '\\', '/' -> sb.append(esc)
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 > src.length) return null
                            val hex = src.substring(pos, pos + 4)
                            sb.append(hex.toIntOrNull(16)?.toChar() ?: return null)
                            pos += 4
                        }
                        else -> return null
                    }
                } else {
                    sb.append(ch)
                }
            }
            return null
        }

        private fun parseNumber(): String? {
            val start = pos
            while (pos < src.length && src[pos] in "0123456789+-eE.") pos++
            return if (pos > start) src.substring(start, pos) else null
        }

        private fun skipWs() {
            while (pos < src.length && src[pos].isWhitespace()) pos++
        }
    }
}

/**
 * Monotonic per-peer cooldown gate preventing SignalBoxDO polling storms when a peer is
 * behind symmetric NAT while allowing immediate retry after network changes.
 */
class WanP2pDialPolicy(private val cooldownMs: Long = DEFAULT_COOLDOWN_MS) {
    private val nextAttemptAtMs = ConcurrentHashMap<String, Long>()

    fun canAttempt(peerId: String, nowMonoMs: Long): Boolean {
        val blockedUntil = nextAttemptAtMs[peerId] ?: return true
        return nowMonoMs >= blockedUntil
    }

    fun recordFailure(peerId: String, nowMonoMs: Long) {
        nextAttemptAtMs[peerId] = nowMonoMs + cooldownMs
    }

    fun recordSuccess(peerId: String) {
        nextAttemptAtMs.remove(peerId)
    }

    fun resetPeer(peerId: String) {
        nextAttemptAtMs.remove(peerId)
    }

    fun resetAll() {
        nextAttemptAtMs.clear()
    }

    companion object {
        const val DEFAULT_COOLDOWN_MS = 45_000L
    }
}
