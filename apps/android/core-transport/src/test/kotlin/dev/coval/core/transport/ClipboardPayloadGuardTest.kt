package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ClipboardPayloadGuardTest {

    private val nowMs = 1_770_000_000_000L

    @Test
    fun evaluateOutbound_blocksSensitiveControlCharsAndDisallowedMimeTypes() {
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

        val nulMime = guard.evaluateOutbound("\u0000text/plain", data, isSensitive = false, nowMs = nowMs)
        assertFalse(nulMime.allowed)
        assertEquals("unsupported_mime_type", nulMime.rejectReason)

        val crlfMime = guard.evaluateOutbound("text/plain\r\n", data, isSensitive = false, nowMs = nowMs)
        assertFalse(crlfMime.allowed)
        assertEquals("unsupported_mime_type", crlfMime.rejectReason)

        val upperMime = guard.evaluateOutbound("TEXT/PLAIN; CHARSET=UTF-8", data, isSensitive = false, nowMs = nowMs)
        assertTrue(upperMime.allowed)
        assertEquals("text/plain", upperMime.normalizedMimeType)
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
    fun recordInbound_refreshesLruOrderAndSaturatesExpiryOverflow() {
        val guard = ClipboardPayloadGuard(echoWindowMs = 5_000L, maxEchoEntries = 2)
        val a = "entry-a".toByteArray(Charsets.UTF_8)
        val b = "entry-b".toByteArray(Charsets.UTF_8)
        val c = "entry-c".toByteArray(Charsets.UTF_8)

        assertTrue(guard.recordInbound("text/plain", a, nowMs).allowed)
        assertTrue(guard.recordInbound("text/plain", b, nowMs + 10L).allowed)
        assertTrue(guard.recordInbound("text/plain", a, nowMs + 20L).allowed)
        assertTrue(guard.recordInbound("text/plain", c, nowMs + 30L).allowed)

        assertEquals("echo_suppressed", guard.evaluateOutbound("text/plain", a, isSensitive = false, nowMs = nowMs + 40L).rejectReason)
        assertEquals("echo_suppressed", guard.evaluateOutbound("text/plain", c, isSensitive = false, nowMs = nowMs + 40L).rejectReason)
        assertTrue(guard.evaluateOutbound("text/plain", b, isSensitive = false, nowMs = nowMs + 40L).allowed)

        val satGuard = ClipboardPayloadGuard(echoWindowMs = 5_000L)
        assertTrue(satGuard.recordInbound("text/plain", a, Long.MAX_VALUE - 10L).allowed)
        val suppressed = satGuard.evaluateOutbound("text/plain", a, isSensitive = false, nowMs = Long.MAX_VALUE - 1L)
        assertFalse(suppressed.allowed)
        assertEquals("echo_suppressed", suppressed.rejectReason)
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
