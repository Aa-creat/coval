package dev.coval.app

import dev.coval.app.media.MediaEnvelopeBuilder
import dev.coval.core.media.RtcSignalPayload
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MediaEnvelopeBuilderTest {

    @Test
    fun buildInputEnvelopeOmitsZeroOptionalFieldsAndIncludesAbsCoords() {
        val keyEnv = MediaEnvelopeBuilder.buildInputEnvelope(
            kind = "key_down",
            code = 65,
            down = true,
            seq = 1001L,
            idNanos = 2002L,
            monoMs = 3003L
        )
        assertEquals(
            """{"v":5,"id":"inp-2002","monoMs":3003,"type":"input_event","payload":{"kind":"key_down","code":65,"down":true,"seq":1001}}""",
            keyEnv
        )

        val absEnv = MediaEnvelopeBuilder.buildInputEnvelope(
            kind = "mouse_abs",
            x = 0.5f,
            y = 0.25f,
            coordSpace = "norm",
            seq = 42L,
            idNanos = 42L,
            monoMs = 99L
        )
        assertEquals(
            """{"v":5,"id":"inp-42","monoMs":99,"type":"input_event","payload":{"kind":"mouse_abs","x":0.5,"y":0.25,"coordSpace":"norm","seq":42}}""",
            absEnv
        )
    }

    @Test
    fun buildInputEnvelopeClampsNonFiniteFloatsToZero() {
        val env = MediaEnvelopeBuilder.buildInputEnvelope(
            kind = "mouse_abs",
            dx = Float.NaN,
            dy = Float.POSITIVE_INFINITY,
            x = Float.NEGATIVE_INFINITY,
            y = Float.NaN,
            seq = 7L,
            idNanos = 7L,
            monoMs = 10L
        )
        assertFalse(env.contains("NaN"))
        assertFalse(env.contains("Infinity"))
        assertTrue(env.contains(""""dx":0.0"""))
        assertTrue(env.contains(""""dy":0.0"""))
        assertTrue(env.contains(""""x":0.0"""))
        assertTrue(env.contains(""""y":0.0"""))
    }

    @Test
    fun buildImeEnvelopesEscapeSpecialCharactersAndHandleModifiers() {
        val commit = MediaEnvelopeBuilder.buildImeCommitEnvelope(
            text = "line1\n\"quoted\"\\tab\t\u0001",
            inputSeq = 12L,
            monoMs = 500L
        )
        assertEquals(
            """{"v":5,"id":"imec-12","monoMs":500,"type":"ime_commit","payload":{"castSessionId":"cast","inputSeq":12,"text":"line1\n\"quoted\"\\tab\t\u0001"}}""",
            commit
        )

        val keyNoMods = MediaEnvelopeBuilder.buildImeKeyEnvelope(
            key = "Enter",
            mods = emptyList(),
            inputSeq = 13L,
            monoMs = 510L
        )
        assertEquals(
            """{"v":5,"id":"imek-13","monoMs":510,"type":"ime_key","payload":{"castSessionId":"cast","inputSeq":13,"key":"Enter"}}""",
            keyNoMods
        )

        val keyWithMods = MediaEnvelopeBuilder.buildImeKeyEnvelope(
            key = "c",
            mods = listOf("ctrl", "shift"),
            inputSeq = 14L,
            monoMs = 520L
        )
        assertEquals(
            """{"v":5,"id":"imek-14","monoMs":520,"type":"ime_key","payload":{"castSessionId":"cast","inputSeq":14,"key":"c","mods":["ctrl","shift"]}}""",
            keyWithMods
        )
    }

    @Test
    fun buildSignalEnvelopeSerializesPopulatedFieldsAndGuardsNonFiniteSrtt() {
        val env = MediaEnvelopeBuilder.buildSignalEnvelope(
            signal = RtcSignalPayload(
                sessionId = "sess-1",
                kind = "vcam_resp",
                accepted = true,
                useFront = false,
                srttMs = Double.NaN,
                bitrateBps = 4_000_000
            ),
            idNanos = 777L,
            monoMs = 888L
        )
        assertEquals(
            """{"v":5,"id":"rtc-777","monoMs":888,"type":"rtc_signal","payload":{"sessionId":"sess-1","kind":"vcam_resp","srttMs":0.0,"bitrateBps":4000000,"accepted":true,"useFront":false}}""",
            env
        )
    }

    @Test
    fun buildInputEnvelopeSerializesRelativeDeltasAndNormalizesNegativeZero() {
        val relEnv = MediaEnvelopeBuilder.buildInputEnvelope(
            kind = "mouse_move",
            dx = 12.5f,
            dy = -3.25f,
            seq = 55L,
            monoMs = 66L
        )
        assertEquals(
            """{"v":5,"id":"inp-55","monoMs":66,"type":"input_event","payload":{"kind":"mouse_move","dx":12.5,"dy":-3.25,"seq":55}}""",
            relEnv
        )

        val negZeroEnv = MediaEnvelopeBuilder.buildInputEnvelope(
            kind = "mouse_abs",
            x = -0.0f,
            y = -0.0f,
            seq = 56L,
            monoMs = 67L
        )
        assertFalse(negZeroEnv.contains("-0.0"))
        assertTrue(negZeroEnv.contains(""""x":0.0,"y":0.0"""))
    }

    @Test
    fun buildImeEnvelopesHandleNullModsAndControlEscapes() {
        val commit = MediaEnvelopeBuilder.buildImeCommitEnvelope(
            text = "a\bb\u000Cc\rd",
            inputSeq = 20L,
            monoMs = 600L
        )
        assertEquals(
            """{"v":5,"id":"imec-20","monoMs":600,"type":"ime_commit","payload":{"castSessionId":"cast","inputSeq":20,"text":"a\bb\fc\rd"}}""",
            commit
        )

        val keyNullMods = MediaEnvelopeBuilder.buildImeKeyEnvelope(
            key = "Backspace",
            mods = null,
            inputSeq = 21L,
            monoMs = 610L
        )
        assertEquals(
            """{"v":5,"id":"imek-21","monoMs":610,"type":"ime_key","payload":{"castSessionId":"cast","inputSeq":21,"key":"Backspace"}}""",
            keyNullMods
        )
    }

    @Test
    fun buildSignalEnvelopeSerializesSdpCandidateErrorAndGuardsInfinitiesAndNegZero() {
        val env = MediaEnvelopeBuilder.buildSignalEnvelope(
            signal = RtcSignalPayload(
                sessionId = "sess-2",
                kind = "offer",
                sdp = "v=0\r\no=- 1 2",
                candidate = "candidate:1 1 udp",
                error = "ice_failed",
                srttMs = Double.POSITIVE_INFINITY
            ),
            idNanos = 101L,
            monoMs = 202L
        )
        assertEquals(
            """{"v":5,"id":"rtc-101","monoMs":202,"type":"rtc_signal","payload":{"sessionId":"sess-2","kind":"offer","sdp":"v=0\r\no=- 1 2","candidate":"candidate:1 1 udp","srttMs":0.0,"error":"ice_failed"}}""",
            env
        )

        val negInf = MediaEnvelopeBuilder.buildSignalEnvelope(
            signal = RtcSignalPayload(sessionId = "s3", kind = "stats", srttMs = Double.NEGATIVE_INFINITY),
            idNanos = 102L,
            monoMs = 203L
        )
        assertTrue(negInf.contains(""""srttMs":0.0"""))

        val negZero = MediaEnvelopeBuilder.buildSignalEnvelope(
            signal = RtcSignalPayload(sessionId = "s4", kind = "stats", srttMs = -0.0),
            idNanos = 103L,
            monoMs = 204L
        )
        assertFalse(negZero.contains("-0.0"))
        assertTrue(negZero.contains(""""srttMs":0.0"""))
    }
}
