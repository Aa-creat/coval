package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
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
}
