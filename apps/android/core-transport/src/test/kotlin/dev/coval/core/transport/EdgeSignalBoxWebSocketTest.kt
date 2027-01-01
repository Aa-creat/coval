package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class EdgeSignalBoxWebSocketTest {
    private val pairKey = ByteArray(32) { (it + 1).toByte() }
    private val rvId = EdgeSignalBoxClient.deriveRendezvousId(pairKey, 28_333_333L)
    private val prevRvId = EdgeSignalBoxClient.deriveRendezvousId(pairKey, 28_333_332L)
    private val baseUrl = "https://edge.coval.example"

    @Test
    fun buildSignalWebSocketUri_convertsHttpsToWssWithRoleQuery() {
        val uri = EdgeSignalBoxWebSocketSubscriber.buildSignalWebSocketUri(baseUrl, rvId, "offer")
        assertEquals("wss", uri.scheme)
        assertEquals("/v1/signal/$rvId", uri.path)
        assertEquals("role=offer", uri.query)
    }

    @Test(expected = IllegalArgumentException::class)
    fun buildSignalWebSocketUri_rejectsInvalidRole() {
        EdgeSignalBoxWebSocketSubscriber.buildSignalWebSocketUri(baseUrl, rvId, "bogus")
    }

    @Test
    fun computeAcceptKey_matchesRfc6455Vector() {
        val accept = EdgeSignalBoxWebSocketSubscriber.computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==")
        assertEquals("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", accept)
    }

    @Test
    fun verifyUpgradeResponse_rejectsTruncatedOversizedHeadersWithoutTerminator() {
        val accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        val oversized = buildString {
            append("HTTP/1.1 101 Switching Protocols\r\n")
            append("Sec-WebSocket-Accept: $accept\r\n")
            append("X-Padding: ")
            append("A".repeat(9000))
            append("\r\n\r\n")
        }
        val bis = BufferedInputStream(ByteArrayInputStream(oversized.toByteArray(Charsets.US_ASCII)))
        assertFalse(EdgeSignalBoxWebSocketSubscriber.verifyUpgradeResponse(bis, accept))
    }

    @Test
    fun buildUpgradeRequest_signsPathWithoutQueryAndSupportsBearerFallback() {
        val uri = EdgeSignalBoxWebSocketSubscriber.buildSignalWebSocketUri(baseUrl, rvId, "offer")
        var signedPath: String? = null
        val popReq = EdgeSignalBoxWebSocketSubscriber.buildUpgradeRequest(
            wsUri = uri,
            secKey = "dGhlIHNhbXBsZSBub25jZQ==",
            bearerToken = "ignored-bearer",
            popSigner = { method, path, body ->
                assertEquals("GET", method)
                assertEquals(0, body.size)
                signedPath = path
                EdgeDeviceRequestHeaders("dev-android", "ES256", 1_700_000_000_000L, "ff00", "sig-val")
            }
        )
        assertEquals("/v1/signal/$rvId", signedPath)
        assertTrue(popReq.contains("GET /v1/signal/$rvId?role=offer HTTP/1.1\r\n"))
        assertTrue(popReq.contains("Upgrade: websocket\r\n"))
        assertTrue(popReq.contains("${EdgeDeviceRequestHeaders.HEADER_DEVICE_ID}: dev-android\r\n"))
        assertTrue(!popReq.contains("Authorization:"))

        val bearerReq = EdgeSignalBoxWebSocketSubscriber.buildUpgradeRequest(
            wsUri = uri,
            secKey = "dGhlIHNhbXBsZSBub25jZQ==",
            bearerToken = "my-secret-token",
            popSigner = null
        )
        assertTrue(bearerReq.contains("Authorization: Bearer my-secret-token\r\n"))
    }

    @Test
    fun readSingleTextFrame_reassemblesFragmentedAndRepliesToPing() {
        val wire = ByteArrayOutputStream()
        // Ping frame (0x89) with payload "hi"
        wire.write(buildServerFrame(fin = true, opcode = 0x9, payload = "hi".toByteArray()))
        // Fragment 1: Text (0x01)
        wire.write(buildServerFrame(fin = false, opcode = 0x1, payload = "{\"role\":\"offer\",".toByteArray()))
        // Fragment 2: Continuation (0x80)
        wire.write(buildServerFrame(fin = true, opcode = 0x0, payload = "\"blob\":\"xyz\"}".toByteArray()))

        val pongSink = ByteArrayOutputStream()
        val text = EdgeSignalBoxWebSocketSubscriber.readSingleTextFrame(
            ByteArrayInputStream(wire.toByteArray()),
            pongSink
        )
        assertEquals("{\"role\":\"offer\",\"blob\":\"xyz\"}", text)
        // Pong frame starts with 0x8A (FIN | Pong)
        assertTrue(pongSink.toByteArray().isNotEmpty())
        assertEquals(0x8A.toByte(), pongSink.toByteArray()[0])
    }

    @Test
    fun readSingleTextFrame_returnsNullOnCloseFrame() {
        val closeWire = buildServerFrame(fin = true, opcode = 0x8, payload = byteArrayOf(0x03, 0xE8.toByte()))
        val text = EdgeSignalBoxWebSocketSubscriber.readSingleTextFrame(ByteArrayInputStream(closeWire))
        assertNull(text)
    }

    @Test
    fun waitForSignal_prefersWebSocketPushAndFallsBackToHttp() {
        var httpCalls = 0
        val pushed = EdgeSignalBoxClient.waitForSignal(
            baseUrl = baseUrl,
            rendezvousId = rvId,
            role = "offer",
            pairKey32 = pairKey,
            timeoutMs = 3_000,
            wsSubscriber = { _, _, _, _, _, _, _, _ -> "{\"sdp\":\"ws-offer\"}" },
            httpFetcher = { _, _, _, _, _, _, _ ->
                httpCalls++
                null
            }
        )
        assertNotNull(pushed)
        assertEquals(rvId to "{\"sdp\":\"ws-offer\"}", pushed)
        assertEquals(0, httpCalls)

        val fallback = EdgeSignalBoxClient.waitForSignal(
            baseUrl = baseUrl,
            rendezvousId = rvId,
            role = "offer",
            pairKey32 = pairKey,
            timeoutMs = 3_000,
            fallbackRendezvousId = prevRvId,
            wsSubscriber = { _, _, _, _, _, _, _, _ -> throw IllegalStateException("ws failed") },
            httpFetcher = { _, id, _, _, _, _, _ ->
                if (id == rvId) "{\"sdp\":\"http-offer\"}" else null
            }
        )
        assertEquals(rvId to "{\"sdp\":\"http-offer\"}", fallback)
    }

    private fun buildServerFrame(fin: Boolean, opcode: Int, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((if (fin) 0x80 else 0x00) or (opcode and 0x0F))
        when {
            payload.size <= 125 -> out.write(payload.size)
            payload.size <= 65535 -> {
                out.write(126)
                out.write((payload.size ushr 8) and 0xFF)
                out.write(payload.size and 0xFF)
            }
            else -> throw IllegalArgumentException("Payload too large for test helper")
        }
        out.write(payload)
        return out.toByteArray()
    }
}
