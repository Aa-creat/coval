package dev.coval.core.transport

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class EdgeDoorbellClientTest {
    @Test
    fun callerProofIsDeterministicAndLowercaseHex() {
        val callerHash = "b".repeat(64)
        val targetId = "a".repeat(64)
        val nonce = "1".repeat(32)
        val p1 = EdgeDoorbellClient.computeCallerProofHex(callerHash, targetId, 1_700_000_000_000L, nonce)
        val p2 = EdgeDoorbellClient.computeCallerProofHex(callerHash, targetId.uppercase(), 1_700_000_000_000L, nonce.uppercase())
        assertEquals(64, p1.length)
        assertEquals(p1, p2)
    }

    @Test
    fun rejectsNonHttpsBaseUrl() {
        assertThrows(IllegalArgumentException::class.java) {
            EdgeDoorbellClient.requireHttpsBaseUrl("http://insecure.example.com")
        }
        assertEquals(
            "https://edge.example.com/",
            EdgeDoorbellClient.requireHttpsBaseUrl("https://edge.example.com")
        )
    }

    @Test
    fun rejectsWakeWhenFcmDispatchedIsFalse() {
        assertFalse(
            EdgeDoorbellClient.isWakeAccepted(
                202,
                """{"status":"accepted","fcmDispatched":false,"cooldownSec":900}"""
            )
        )
        assertTrue(
            EdgeDoorbellClient.isWakeAccepted(
                200,
                """{"status":"dispatched","fcmDispatched":true,"cooldownSec":900}"""
            )
        )
        assertTrue(EdgeDoorbellClient.isWakeAccepted(200, null))
        assertFalse(EdgeDoorbellClient.isWakeAccepted(429, """{"error":"wake_cooldown_active"}"""))
    }

    @Test
    fun parsesTurnIceUrlsAndTtlSec() {
        val (urls, ttlSec) = EdgeDoorbellClient.parseTurnResponse(
            """{"iceUrls":["turn:a.example.com:3478","turns:b.example.com:5349"],"ttlSec":1800}"""
        )
        assertArrayEquals(arrayOf("turn:a.example.com:3478", "turns:b.example.com:5349"), urls)
        assertEquals(1800, ttlSec)
    }
}
