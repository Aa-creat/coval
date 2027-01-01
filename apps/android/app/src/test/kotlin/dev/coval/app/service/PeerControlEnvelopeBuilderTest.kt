package dev.coval.app.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PeerControlEnvelopeBuilderTest {
    @Test
    fun isMobilePlatform_andReadTimeoutMs_classifyCorrectly() {
        assertTrue(PeerControlEnvelopeBuilder.isMobilePlatform("android"))
        assertTrue(PeerControlEnvelopeBuilder.isMobilePlatform("tablet"))
        assertFalse(PeerControlEnvelopeBuilder.isMobilePlatform("windows"))
        assertFalse(PeerControlEnvelopeBuilder.isMobilePlatform("unknown"))

        assertEquals(600_000, PeerControlEnvelopeBuilder.readTimeoutMs("android", 600_000, 40_000))
        assertEquals(600_000, PeerControlEnvelopeBuilder.readTimeoutMs("tablet", 600_000, 40_000))
        assertEquals(40_000, PeerControlEnvelopeBuilder.readTimeoutMs("windows", 600_000, 40_000))
    }

    @Test
    fun canonicalCvdtSalt_ordersLexicographically() {
        assertEquals("a:z", PeerControlEnvelopeBuilder.canonicalCvdtSalt("a", "z"))
        assertEquals("a:z", PeerControlEnvelopeBuilder.canonicalCvdtSalt("z", "a"))
        assertEquals("same:same", PeerControlEnvelopeBuilder.canonicalCvdtSalt("same", "same"))
    }

    @Test
    fun buildHelloAndHelloAckPayloads_containExpectedFieldsAndEscaping() {
        val hello = PeerControlEnvelopeBuilder.buildHelloPayloadJson(
            deviceId = "dev-1",
            deviceName = "Pixel \"Pro\"\\dir\n\t\b\u000C\r\u0001",
            platform = "android",
            bootId = "boot-a",
            connSeq = 7L,
            clipboardAutoPush = true,
        )
        assertTrue(hello.contains("\"protocolVersion\":5"))
        assertTrue(hello.contains("\"minSupportedVersion\":5"))
        assertFalse(hello.contains("\"effectiveVersion\""))
        assertFalse(hello.contains("\"cryptoCapabilities\""))
        assertTrue(hello.contains("\"connSeq\":7"))
        assertTrue(hello.contains("\"clipboardAutoPush\":true"))
        assertTrue(hello.contains("Pixel \\\"Pro\\\"\\\\dir\\n\\t\\b\\f\\r\\u0001"))

        val capsJson = "{\"protocolVersion\":5,\"identityAlgs\":[\"ML-DSA-65\",\"ES256\"],\"kemSuites\":[\"X25519MLKEM768\",\"X25519\"]}"
        val ack = PeerControlEnvelopeBuilder.buildHelloAckPayloadJson(
            deviceId = "dev-2",
            deviceName = "Tab",
            platform = "tablet",
            bootId = "boot-b",
            connSeq = 9L,
            clipboardAutoPush = false,
            cryptoCapabilitiesJson = capsJson,
        )
        assertTrue(ack.contains("\"effectiveVersion\":5"))
        assertTrue(ack.contains("\"clipboardAutoPush\":false"))
        assertTrue(ack.contains("\"cryptoCapabilities\":$capsJson"))
    }

    @Test
    fun buildEnvelopePongDisconnectAndIdentityRotate_formatValidV5Json() {
        val noReply = PeerControlEnvelopeBuilder.buildEnvelopeJson(
            id = "msg-00000001",
            monoMs = 1234L,
            type = "hello",
            payloadRawJson = "{}",
            replyTo = "   ",
        )
        assertEquals("{\"v\":5,\"id\":\"msg-00000001\",\"monoMs\":1234,\"type\":\"hello\",\"payload\":{}}", noReply)

        val pong = PeerControlEnvelopeBuilder.buildPongEnvelopeJson("srv-00000002", 555L, replyTo = "p-1")
        assertEquals(
            "{\"v\":5,\"id\":\"srv-00000002\",\"replyTo\":\"p-1\",\"monoMs\":555,\"type\":\"pong\",\"payload\":{\"origin\":\"android\"}}",
            pong,
        )

        val disc = PeerControlEnvelopeBuilder.buildDisconnectEnvelopeJson("disc-9", 9L, "unpair", "user_unpair")
        assertEquals(
            "{\"v\":5,\"id\":\"disc-9\",\"monoMs\":9,\"type\":\"unpair\",\"payload\":{\"reason\":\"user_unpair\"}}",
            disc,
        )

        val rot = PeerControlEnvelopeBuilder.buildIdentityRotateEnvelopeJson("rot-1", 700L, "{\"oldAlg\":\"ES256\"}")
        assertEquals(
            "{\"v\":5,\"id\":\"rot-1\",\"monoMs\":700,\"type\":\"identity_rotate\",\"payload\":{\"oldAlg\":\"ES256\"}}",
            rot,
        )

        val rotAck = PeerControlEnvelopeBuilder.buildIdentityRotateAckEnvelopeJson(
            id = "ack-1",
            monoMs = 710L,
            payloadRawJson = "{\"accepted\":true}",
            replyTo = "rot-1",
        )
        assertEquals(
            "{\"v\":5,\"id\":\"ack-1\",\"replyTo\":\"rot-1\",\"monoMs\":710,\"type\":\"identity_rotate_ack\",\"payload\":{\"accepted\":true}}",
            rotAck,
        )
    }
}
