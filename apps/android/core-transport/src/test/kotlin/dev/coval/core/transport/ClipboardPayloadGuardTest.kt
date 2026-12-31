package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ClipboardPayloadGuardTest {

    private val nowMs = 1_770_000_000_000L

    @Test
    fun evaluateOutbound_blocksSensitiveAndDisallowedMimeTypes() {
        val guard = ClipboardPayloadGuard()
        val data = "hello coval".toByteArray(Charsets.UTF_8)

        val sensitive = guard.evaluateOutbound("text/plain; charset=utf-8", data, isSensitive = true, nowMs = nowMs)
        assertFalse(sensitive.allowed)
        assertEquals("sensitive_content_blocked", sensitive.rejectReason)

        val html = guard.evaluateOutbound("text/html", data, isSensitive = false, nowMs = nowMs)
        assertFalse(html.allowed)
        assertEquals("unsupported_mime_type", html.rejectReason)

        val svg = guard.evaluateOutbound("image/svg+xml", data, isSensitive = false, nowMs = nowMs)
        assertFalse(svg.allowed)
        assertEquals("unsupported_mime_type", svg.rejectReason)
    }

    @Test
    fun recordInbound_suppressesOutboundEchoWithinWindowAndAllowsAfterExpiry() {
        val guard = ClipboardPayloadGuard(echoWindowMs = 5_000L)
        val data = "synced clipboard text".toByteArray(Charsets.UTF_8)

        val inbound = guard.recordInbound("text/plain; charset=utf-8", data, nowMs)
        assertTrue(inbound.allowed)
        assertEquals("text/plain", inbound.normalizedMimeType)

        val echo = guard.evaluateOutbound("text/plain", data, isSensitive = false, nowMs = nowMs + 2_000L)
        assertFalse(echo.allowed)
        assertEquals("echo_suppressed", echo.rejectReason)

        val afterExpiry = guard.evaluateOutbound("text/plain", data, isSensitive = false, nowMs = nowMs + 5_000L)
        assertTrue(afterExpiry.allowed)
        assertEquals(inbound.contentSha256Hex, afterExpiry.contentSha256Hex)
    }

    @Test
    fun evaluateOutbound_enforcesTextByteCap() {
        val guard = ClipboardPayloadGuard()
        val oversized = ByteArray(ClipboardPayloadGuard.MAX_TEXT_BYTES + 1)

        val res = guard.evaluateOutbound("text/plain", oversized, isSensitive = false, nowMs = nowMs)
        assertFalse(res.allowed)
        assertEquals("payload_too_large", res.rejectReason)
    }
}
