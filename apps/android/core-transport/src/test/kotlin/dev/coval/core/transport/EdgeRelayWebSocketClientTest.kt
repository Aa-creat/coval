package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class EdgeRelayWebSocketClientTest {
    @Test
    fun deriveRoomIdAndValidateRoomIdEnforceStrictBounds() {
        val pairKey = ByteArray(32) { (it + 5).toByte() }
        val roomId = EdgeRelayWebSocketClient.deriveRoomId(pairKey)
        assertEquals(64, roomId.length)
        assertEquals(roomId, EdgeRelayWebSocketClient.validateRoomId(roomId.uppercase()))

        assertThrows(IllegalArgumentException::class.java) {
            EdgeRelayWebSocketClient.deriveRoomId(ByteArray(16))
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeRelayWebSocketClient.validateRoomId("../wake")
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeRelayWebSocketClient.validateRoomId("${roomId}\r\nX-Injected: 1")
        }
    }

    @Test
    fun sanitizeBearerHeaderBlocksCrlfInjection() {
        assertNull(EdgeRelayWebSocketClient.sanitizeBearerHeader("   "))
        assertEquals("tok_123", EdgeRelayWebSocketClient.sanitizeBearerHeader("  tok_123  "))
        assertThrows(IllegalArgumentException::class.java) {
            EdgeRelayWebSocketClient.sanitizeBearerHeader("tok\r\nEvil: 1")
        }
    }

    @Test
    fun constructorValidatesInputsAndRoundTripsE2eeFrameWithRoomAad() {
        val key = ByteArray(32) { (it + 9).toByte() }
        val roomA = EdgeRelayWebSocketClient.deriveRoomId(key)
        val roomB = "f".repeat(64)

        assertThrows(IllegalArgumentException::class.java) {
            EdgeRelayWebSocketClient("https://edge.example.com", "bad-room", key, null, null, {}, {})
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeRelayWebSocketClient("https://edge.example.com", roomA, ByteArray(16), null, null, {}, {})
        }

        val clientA = EdgeRelayWebSocketClient("https://edge.example.com", roomA, key, "tok", null, {}, {})
        val clientB = EdgeRelayWebSocketClient("https://edge.example.com", roomB, key, "tok", null, {}, {})

        val encrypted = clientA.encryptFrame("""{"type":"ping"}""".toByteArray(Charsets.UTF_8))
        assertEquals("""{"type":"ping"}""", clientA.decryptFrame(encrypted))
        assertThrows(Exception::class.java) {
            clientB.decryptFrame(encrypted)
        }
    }
}
