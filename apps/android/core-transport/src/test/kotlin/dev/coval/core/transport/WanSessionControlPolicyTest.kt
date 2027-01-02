package dev.coval.core.transport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Test

class WanSessionControlPolicyTest {

    @Test
    fun classifyInboundEnvelopeFailsClosedWhenUntrusted() {
        assertEquals(WanInboundControlAction.DROP_UNTRUSTED, WanSessionControlPolicy.classifyInboundEnvelope("ping", false))
        assertEquals(WanInboundControlAction.DROP_UNTRUSTED, WanSessionControlPolicy.classifyInboundEnvelope("unpair", false))
        assertEquals(WanInboundControlAction.DROP_UNTRUSTED, WanSessionControlPolicy.classifyInboundEnvelope("clipboard_push", false))
    }

    @Test
    fun classifyInboundEnvelopeRoutesUnpairDisconnectAndSynergy() {
        assertEquals(WanInboundControlAction.HANDLE_PING, WanSessionControlPolicy.classifyInboundEnvelope("ping", true))
        assertEquals(WanInboundControlAction.IGNORE_PONG, WanSessionControlPolicy.classifyInboundEnvelope("pong", true))
        assertEquals(WanInboundControlAction.HANDLE_REMOTE_UNPAIR, WanSessionControlPolicy.classifyInboundEnvelope("unpair", true))
        assertEquals(WanInboundControlAction.HANDLE_REMOTE_DISCONNECT, WanSessionControlPolicy.classifyInboundEnvelope("disconnect", true))
        assertEquals(WanInboundControlAction.FORWARD_TO_SYNERGY, WanSessionControlPolicy.classifyInboundEnvelope("clipboard_push", true))
    }

    @Test
    fun buildPeerControlEnvelopeJsonProducesCanonicalV5Payload() {
        val json = WanSessionControlPolicy.buildPeerControlEnvelopeJson("unpair", "user_unpair", 42_000L)
        val parsed = Json.parseToJsonElement(json).jsonObject
        assertEquals(5, parsed["v"]!!.jsonPrimitive.int)
        assertEquals("unpair", parsed["type"]!!.jsonPrimitive.content)
        assertEquals(42_000L, parsed["monoMs"]!!.jsonPrimitive.long)
        assertEquals("user_unpair", parsed["payload"]!!.jsonObject["reason"]!!.jsonPrimitive.content)

        val fallback = Json.parseToJsonElement(WanSessionControlPolicy.buildPeerControlEnvelopeJson(" ", "", 7L)).jsonObject
        assertEquals("disconnect", fallback["type"]!!.jsonPrimitive.content)
        assertEquals("user_disconnect", fallback["payload"]!!.jsonObject["reason"]!!.jsonPrimitive.content)
    }
}
