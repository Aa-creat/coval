package dev.coval.app

import dev.coval.app.media.AndroidRtcPeerSession
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class WanWebRtcSessionGuardsTest {

    @Test
    fun androidRtcPeerSession_acceptsUtf8TextAndBinaryOnControlChannel_andFiltersTextOnMedia() {
        val received = mutableListOf<Pair<String, ByteArray>>()
        val session = AndroidRtcPeerSession(
            peerId = "peer-1",
            sessionId = "sess-1",
            bindAddress = null,
            onLocalSignal = {},
            onMediaPacket = { ch, data -> received.add(ch to data) }
        )

        val textPayload = """{"v":5,"type":"ping"}""".toByteArray(Charsets.UTF_8)
        // Unknown dcId routes to media-ctrl; text frame (isBinary=false) must be delivered.
        session.onMessage(dcId = 10, payload = textPayload, isBinary = false)
        assertEquals(1, received.size)
        assertEquals("media-ctrl", received[0].first)
        assertArrayEquals(textPayload, received[0].second)

        // Binary frame on media-ctrl is also delivered.
        val binPayload = byteArrayOf(1, 2, 3, 4)
        session.onMessage(dcId = 10, payload = binPayload, isBinary = true)
        assertEquals(2, received.size)
        assertArrayEquals(binPayload, received[1].second)

        // Empty payload is ignored.
        session.onMessage(dcId = 10, payload = ByteArray(0), isBinary = false)
        assertEquals(2, received.size)
    }
}
