package dev.coval.core.transport

import java.util.Locale
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull

data class EdgeIceServer(
    val urls: List<String>,
    val username: String? = null,
    val credential: String? = null,
) {
    override fun toString(): String {
        val redactedUser = if (username == null) "null" else "[REDACTED]"
        val redactedCred = if (credential == null) "null" else "[REDACTED]"
        return "EdgeIceServer(urls=$urls, username=$redactedUser, credential=$redactedCred)"
    }
}

data class EdgeTurnCredentials(
    val iceServers: List<EdgeIceServer>,
    val ttlSeconds: Int,
    val issuedAtMs: Long,
    val expiresAtMs: Long,
) {
    fun shouldRefresh(
        nowMs: Long,
        refreshMarginMs: Long = EdgeTurnCredentialsCodec.DEFAULT_REFRESH_MARGIN_MS,
    ): Boolean {
        val ttlMs = ttlSeconds.toLong() * 1000L
        val clampedMargin = refreshMarginMs.coerceIn(0L, ttlMs)
        return nowMs >= expiresAtMs - clampedMargin
    }

    override fun toString(): String =
        "EdgeTurnCredentials(iceServerCount=${iceServers.size}, ttlSeconds=$ttlSeconds, expiresAtMs=$expiresAtMs)"
}

sealed interface EdgeTurnCredentialsParseResult {
    data class Ok(val value: EdgeTurnCredentials) : EdgeTurnCredentialsParseResult
    data class Err(val code: String) : EdgeTurnCredentialsParseResult
}

object EdgeTurnCredentialsCodec {
    const val MAX_PAYLOAD_BYTES = 8192
    const val MAX_JSON_DEPTH = 8
    const val MAX_ICE_SERVERS = 8
    const val MAX_URLS_PER_SERVER = 8
    const val MAX_URL_LENGTH = 256
    const val MAX_CREDENTIAL_FIELD_LENGTH = 512
    const val MIN_TTL_SECONDS = 60
    const val MAX_TTL_SECONDS = 86_400
    const val DEFAULT_TTL_SECONDS = 3600
    const val DEFAULT_REFRESH_MARGIN_MS = 30_000L

    private val allowedSchemes = setOf("stun", "stuns", "turn", "turns")

    fun isValidIceUrl(url: String?): Boolean {
        if (url.isNullOrEmpty() || url.length > MAX_URL_LENGTH) return false
        for (ch in url) {
            if (ch.isISOControl() || ch.isWhitespace() || ch == '@' || ch == '/' || ch == '#') return false
        }
        val colonIdx = url.indexOf(':')
        if (colonIdx <= 0 || colonIdx >= url.length - 1) return false
        val scheme = url.substring(0, colonIdx).lowercase(Locale.ROOT)
        if (scheme !in allowedSchemes) return false
        val remainder = url.substring(colonIdx + 1)
        val hostPart = remainder.substringBefore('?')
        return isValidHostAndOptionalPort(hostPart)
    }

    fun parse(json: String, nowMs: Long): EdgeTurnCredentialsParseResult {
        if (nowMs <= 0L) return EdgeTurnCredentialsParseResult.Err("invalid_timestamp")
        if (json.isBlank()) return EdgeTurnCredentialsParseResult.Err("empty_payload")
        if (json.toByteArray(Charsets.UTF_8).size > MAX_PAYLOAD_BYTES) {
            return EdgeTurnCredentialsParseResult.Err("payload_too_large")
        }
        if (exceedsMaxJsonDepth(json, MAX_JSON_DEPTH)) {
            return EdgeTurnCredentialsParseResult.Err("invalid_json")
        }

        val root = try {
            Json.parseToJsonElement(json)
        } catch (_: Exception) {
            return EdgeTurnCredentialsParseResult.Err("invalid_json")
        }

        if (root !is JsonObject) {
            return EdgeTurnCredentialsParseResult.Err("root_not_object")
        }

        val serversEl = root["iceServers"]
            ?: return EdgeTurnCredentialsParseResult.Err("missing_ice_servers")

        val servers = mutableListOf<EdgeIceServer>()
        when (serversEl) {
            is JsonArray -> {
                if (serversEl.isEmpty() || serversEl.size > MAX_ICE_SERVERS) {
                    return EdgeTurnCredentialsParseResult.Err("ice_servers_out_of_bounds")
                }
                for (entry in serversEl) {
                    when (val parsed = parseServer(entry)) {
                        is ServerParseResult.Ok -> servers.add(parsed.server)
                        is ServerParseResult.Err -> return EdgeTurnCredentialsParseResult.Err(parsed.code)
                    }
                }
            }
            is JsonObject -> {
                when (val parsed = parseServer(serversEl)) {
                    is ServerParseResult.Ok -> servers.add(parsed.server)
                    is ServerParseResult.Err -> return EdgeTurnCredentialsParseResult.Err(parsed.code)
                }
            }
            else -> return EdgeTurnCredentialsParseResult.Err("invalid_ice_servers_type")
        }

        val ttlSeconds = when (val ttlEl = root["ttl"]) {
            null -> DEFAULT_TTL_SECONDS
            is JsonPrimitive -> {
                if (ttlEl.isString) return EdgeTurnCredentialsParseResult.Err("invalid_ttl")
                val raw = ttlEl.intOrNull ?: return EdgeTurnCredentialsParseResult.Err("invalid_ttl")
                if (raw <= 0) return EdgeTurnCredentialsParseResult.Err("invalid_ttl")
                raw.coerceIn(MIN_TTL_SECONDS, MAX_TTL_SECONDS)
            }
            else -> return EdgeTurnCredentialsParseResult.Err("invalid_ttl")
        }

        val ttlMs = ttlSeconds.toLong() * 1000L
        if (nowMs > Long.MAX_VALUE - ttlMs) {
            return EdgeTurnCredentialsParseResult.Err("invalid_timestamp")
        }

        return EdgeTurnCredentialsParseResult.Ok(
            EdgeTurnCredentials(
                iceServers = servers,
                ttlSeconds = ttlSeconds,
                issuedAtMs = nowMs,
                expiresAtMs = nowMs + ttlMs,
            ),
        )
    }

    private fun isValidHostAndOptionalPort(hostPart: String): Boolean {
        if (hostPart.isEmpty()) return false
        if (hostPart[0] == '[') {
            val closeIdx = hostPart.indexOf(']')
            if (closeIdx <= 1) return false
            val ipv6 = hostPart.substring(1, closeIdx)
            if (!ipv6.contains(':')) return false
            for (c in ipv6) {
                val ok = (c in '0'..'9') || (c in 'a'..'f') || (c in 'A'..'F') || c == ':' || c == '.'
                if (!ok) return false
            }
            if (closeIdx == hostPart.length - 1) return true
            if (hostPart[closeIdx + 1] != ':') return false
            return isValidPort(hostPart.substring(closeIdx + 2))
        }

        val colonIdx = hostPart.indexOf(':')
        if (colonIdx < 0) return isValidHostName(hostPart)
        if (colonIdx == 0 || hostPart.indexOf(':', colonIdx + 1) >= 0) return false
        return isValidHostName(hostPart.substring(0, colonIdx)) && isValidPort(hostPart.substring(colonIdx + 1))
    }

    private fun isValidHostName(host: String): Boolean {
        if (host.isEmpty() || host.contains('[') || host.contains(']')) return false
        for (c in host) {
            val ok = (c in 'a'..'z') || (c in 'A'..'Z') || (c in '0'..'9') || c == '.' || c == '-'
            if (!ok) return false
        }
        return !host.startsWith('.') && !host.endsWith('.') && !host.contains("..")
    }

    private fun isValidPort(port: String): Boolean {
        if (port.isEmpty() || port.length > 5) return false
        if (port.any { it !in '0'..'9' }) return false
        val num = port.toIntOrNull() ?: return false
        return num in 1..65535
    }

    private fun exceedsMaxJsonDepth(json: String, maxDepth: Int): Boolean {
        var depth = 0
        var inString = false
        var escaped = false
        for (c in json) {
            if (inString) {
                if (escaped) {
                    escaped = false
                } else if (c == '\\') {
                    escaped = true
                } else if (c == '"') {
                    inString = false
                }
            } else {
                when (c) {
                    '"' -> inString = true
                    '{', '[' -> {
                        depth += 1
                        if (depth > maxDepth) return true
                    }
                    '}', ']' -> depth -= 1
                }
            }
        }
        return false
    }

    private sealed interface ServerParseResult {
        data class Ok(val server: EdgeIceServer) : ServerParseResult
        data class Err(val code: String) : ServerParseResult
    }

    private fun parseServer(element: JsonElement): ServerParseResult {
        if (element !is JsonObject) return ServerParseResult.Err("ice_server_not_object")
        val urlsEl = element["urls"] ?: return ServerParseResult.Err("missing_ice_urls")

        val urls = mutableListOf<String>()
        when (urlsEl) {
            is JsonPrimitive -> {
                if (!urlsEl.isString || !isValidIceUrl(urlsEl.content)) {
                    return ServerParseResult.Err("invalid_ice_url")
                }
                urls.add(urlsEl.content)
            }
            is JsonArray -> {
                if (urlsEl.isEmpty() || urlsEl.size > MAX_URLS_PER_SERVER) {
                    return ServerParseResult.Err("ice_urls_out_of_bounds")
                }
                for (u in urlsEl) {
                    if (u !is JsonPrimitive || !u.isString || !isValidIceUrl(u.content)) {
                        return ServerParseResult.Err("invalid_ice_url")
                    }
                    urls.add(u.content)
                }
            }
            else -> return ServerParseResult.Err("invalid_ice_urls_type")
        }

        val username = when (val u = readOptionalSecret(element, "username")) {
            is FieldResult.Ok -> u.value
            is FieldResult.Err -> return ServerParseResult.Err(u.code)
        }
        val credential = when (val c = readOptionalSecret(element, "credential")) {
            is FieldResult.Ok -> c.value
            is FieldResult.Err -> return ServerParseResult.Err(c.code)
        }

        val requiresAuth = urls.any {
            it.startsWith("turn:", ignoreCase = true) || it.startsWith("turns:", ignoreCase = true)
        }
        if (requiresAuth && (username.isNullOrEmpty() || credential.isNullOrEmpty())) {
            return ServerParseResult.Err("missing_turn_credentials")
        }

        return ServerParseResult.Ok(EdgeIceServer(urls, username, credential))
    }

    private sealed interface FieldResult {
        data class Ok(val value: String?) : FieldResult
        data class Err(val code: String) : FieldResult
    }

    private fun readOptionalSecret(obj: JsonObject, key: String): FieldResult {
        val el = obj[key]
        if (el == null || el is JsonNull) return FieldResult.Ok(null)
        if (el !is JsonPrimitive || !el.isString) return FieldResult.Err("invalid_$key")
        val raw = el.content
        if (raw.isEmpty() || raw.length > MAX_CREDENTIAL_FIELD_LENGTH || raw.any { it.isISOControl() }) {
            return FieldResult.Err("invalid_$key")
        }
        return FieldResult.Ok(raw)
    }
}
