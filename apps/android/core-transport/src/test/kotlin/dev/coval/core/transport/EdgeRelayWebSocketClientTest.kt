package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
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
    fun sanitizeBearerHeaderBlocksAllControlCharactersIncludingLeadingAndTrailing() {
        assertNull(EdgeRelayWebSocketClient.sanitizeBearerHeader(null))
        assertNull(EdgeRelayWebSocketClient.sanitizeBearerHeader("   "))
        assertEquals("tok_123", EdgeRelayWebSocketClient.sanitizeBearerHeader("  tok_123  "))

        val badTokens = listOf(
            "tok\r\nEvil: 1",
            "tok\r\n",
            "\ntok",
            "tok\u0000x",
            "tok\u000bx",
            "tok\u000cx",
            "tok\tx",
            "tok\u007f"
        )
        for (bad in badTokens) {
            assertThrows(IllegalArgumentException::class.java) {
                EdgeRelayWebSocketClient.sanitizeBearerHeader(bad)
            }
        }
    }

    @Test
    fun frameGuardsEnforce4MiBLimitAndRfc6455ControlFrameRules() {
        // Outbound plaintext size boundary (4 MiB minus 28-byte AES-GCM nonce+tag overhead)
        EdgeRelayWebSocketClient.validateOutboundPlaintextSize(EdgeRelayWebSocketClient.MAX_FRAME_BYTES - 28)
        assertThrows(IllegalArgumentException::class.java) {
            EdgeRelayWebSocketClient.validateOutboundPlaintextSize(EdgeRelayWebSocketClient.MAX_FRAME_BYTES - 27)
        }

        // Outbound control frame <= 125 bytes
        EdgeRelayWebSocketClient.validateOutboundFrame(0x09, 125)
        assertThrows(IllegalArgumentException::class.java) {
            EdgeRelayWebSocketClient.validateOutboundFrame(0x09, 126)
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeRelayWebSocketClient.validateOutboundFrame(0x02, EdgeRelayWebSocketClient.MAX_FRAME_BYTES + 1)
        }

        // Incoming frame header: control frame must have fin=true and len <= 125; data frame <= 4 MiB
        assertTrue(EdgeRelayWebSocketClient.isValidIncomingFrameHeader(0x09, fin = true, len = 125))
        assertFalse(EdgeRelayWebSocketClient.isValidIncomingFrameHeader(0x09, fin = true, len = 126))
        assertFalse(EdgeRelayWebSocketClient.isValidIncomingFrameHeader(0x09, fin = false, len = 4))
        assertFalse(EdgeRelayWebSocketClient.isValidIncomingFrameHeader(0x08, fin = false, len = 2))
        assertTrue(EdgeRelayWebSocketClient.isValidIncomingFrameHeader(0x02, fin = false, len = 1024))
        assertFalse(
            EdgeRelayWebSocketClient.isValidIncomingFrameHeader(
                0x02,
                fin = true,
                len = EdgeRelayWebSocketClient.MAX_FRAME_BYTES.toLong() + 1L
            )
        )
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

    @Test
    fun buildUpgradeRequestEmitsVerifiedDevicePopHeadersWithoutBearer() {
        val kpg = java.security.KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }
        val kp = kpg.generateKeyPair()
        val spki = kp.public.encoded
        val nowMs = 1_735_600_000_000L
        val key = ByteArray(32) { (it + 3).toByte() }
        val roomId = EdgeRelayWebSocketClient.deriveRoomId(key)
        val path = "/v1/relay/$roomId"

        val client = EdgeRelayWebSocketClient(
            baseUrl = "https://edge.example.com",
            roomId = roomId,
            pairKey32 = key,
            bearerToken = "ignored_bearer",
            clientPfxFile = null,
            onPlaintextMessage = {},
            onClosed = {},
            popSigner = { m, p, b -> EdgeDeviceAuthSigner.signEs256(kp.private, spki, m, p, b, nowMs) }
        )

        val upgrade = client.buildUpgradeRequest("edge.example.com", 443, path, "dGhlIHNhbXBsZSBub25jZQ==")
        assertFalse(upgrade.contains("Authorization:"))
        val headerMap = upgrade.split("\r\n")
            .drop(1)
            .filter { it.contains(": ") }
            .associate {
                val idx = it.indexOf(": ")
                it.substring(0, idx) to it.substring(idx + 2)
            }
        val parsed = EdgeDeviceRequestHeaders(
            deviceId = headerMap.getValue(EdgeDeviceRequestHeaders.HEADER_DEVICE_ID),
            alg = headerMap.getValue(EdgeDeviceRequestHeaders.HEADER_KEY_ALG),
            timestampMs = headerMap.getValue(EdgeDeviceRequestHeaders.HEADER_TIMESTAMP).toLong(),
            nonceHex = headerMap.getValue(EdgeDeviceRequestHeaders.HEADER_NONCE),
            signatureB64Url = headerMap.getValue(EdgeDeviceRequestHeaders.HEADER_SIGNATURE),
        )
        val verify = EdgeDeviceAuthSigner.verify(parsed, "GET", path, ByteArray(0), spki, nowMs)
        assertTrue(verify.errorCode ?: "ok", verify.isValid)

        assertThrows(IllegalArgumentException::class.java) {
            EdgeRelayWebSocketClient.sanitizeHeaderValue("bad\r\nInjected: 1")
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeRelayWebSocketClient.sanitizeHeaderValue("non-ascii-é")
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeRelayWebSocketClient.sanitizeHeaderValue("del\u007fchar")
        }
        assertEquals("X-Coval-Device-Id", EdgeRelayWebSocketClient.sanitizeHeaderName("X-Coval-Device-Id"))
        for (badName in listOf("", "X-Bad:Name", "X Bad", "X-Bad\r\n", "X-非ASCII")) {
            assertThrows(IllegalArgumentException::class.java) {
                EdgeRelayWebSocketClient.sanitizeHeaderName(badName)
            }
        }
    }
}
