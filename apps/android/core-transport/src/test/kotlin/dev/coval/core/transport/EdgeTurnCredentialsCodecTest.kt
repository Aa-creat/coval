package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EdgeTurnCredentialsCodecTest {

    private val nowMs = 1_770_000_000_000L

    @Test
    fun parse_supportsArrayAndSingleObjectIceServers() {
        val arrayJson = """
            {
              "ttl": 1800,
              "iceServers": [
                { "urls": "stun:stun.cloudflare.com:3478" },
                {
                  "urls": ["turn:turn.cloudflare.com:3478?transport=udp", "turns:turn.cloudflare.com:5349?transport=tcp"],
                  "username": "u-123",
                  "credential": "super-secret-turn-token"
                }
              ]
            }
        """.trimIndent()

        val res = EdgeTurnCredentialsCodec.parse(arrayJson, nowMs)
        assertTrue(res is EdgeTurnCredentialsParseResult.Ok)
        val creds = (res as EdgeTurnCredentialsParseResult.Ok).value
        assertEquals(2, creds.iceServers.size)
        assertEquals(1800, creds.ttlSeconds)
        assertEquals(nowMs + 1_800_000L, creds.expiresAtMs)

        val singleObjJson = """
            {
              "iceServers": {
                "urls": ["turns:turn.cloudflare.com:5349?transport=tcp"],
                "username": "cf-user",
                "credential": "cf-pass"
              }
            }
        """.trimIndent()
        val singleRes = EdgeTurnCredentialsCodec.parse(singleObjJson, nowMs)
        assertTrue(singleRes is EdgeTurnCredentialsParseResult.Ok)
        val singleCreds = (singleRes as EdgeTurnCredentialsParseResult.Ok).value
        assertEquals(1, singleCreds.iceServers.size)
        assertEquals(EdgeTurnCredentialsCodec.DEFAULT_TTL_SECONDS, singleCreds.ttlSeconds)
    }

    @Test
    fun isValidIceUrl_rejectsUnsafeSchemesAndInjectedChars() {
        val badUrls = listOf(
            "http://evil.example/turn",
            "https://evil.example/turn",
            "javascript:alert(1)",
            "turn:user:pass@turn.example:3478",
            "turn:turn.example:3478\r\nX-Injected: 1",
            "stun://turn.example:3478",
        )
        for (url in badUrls) {
            assertFalse("Expected invalid: $url", EdgeTurnCredentialsCodec.isValidIceUrl(url))
        }
    }

    @Test
    fun parse_rejectsMissingTurnCredentialsAndClampsTtl() {
        val missingCreds = """{"iceServers":[{"urls":["turns:turn.cloudflare.com:5349?transport=tcp"]}]}"""
        assertEquals(
            EdgeTurnCredentialsParseResult.Err("missing_turn_credentials"),
            EdgeTurnCredentialsCodec.parse(missingCreds, nowMs),
        )

        val lowTtl = """{"ttl":10,"iceServers":[{"urls":"stun:stun.cloudflare.com:3478"}]}"""
        val lowRes = EdgeTurnCredentialsCodec.parse(lowTtl, nowMs) as EdgeTurnCredentialsParseResult.Ok
        assertEquals(EdgeTurnCredentialsCodec.MIN_TTL_SECONDS, lowRes.value.ttlSeconds)

        val highTtl = """{"ttl":999999,"iceServers":[{"urls":"stun:stun.cloudflare.com:3478"}]}"""
        val highRes = EdgeTurnCredentialsCodec.parse(highTtl, nowMs) as EdgeTurnCredentialsParseResult.Ok
        assertEquals(EdgeTurnCredentialsCodec.MAX_TTL_SECONDS, highRes.value.ttlSeconds)
    }

    @Test
    fun shouldRefresh_andToStringRedaction_workAsExpected() {
        val server = EdgeIceServer(
            urls = listOf("turns:turn.cloudflare.com:5349?transport=tcp"),
            username = "u-123",
            credential = "top-secret-password-999",
        )
        val creds = EdgeTurnCredentials(listOf(server), 120, nowMs, nowMs + 120_000L)

        assertFalse(creds.shouldRefresh(nowMs + 89_999L, 30_000L))
        assertTrue(creds.shouldRefresh(nowMs + 90_000L, 30_000L))

        assertFalse(server.toString().contains("top-secret-password-999"))
        assertTrue(server.toString().contains("[REDACTED]"))
        assertFalse(creds.toString().contains("top-secret-password-999"))
    }
}
