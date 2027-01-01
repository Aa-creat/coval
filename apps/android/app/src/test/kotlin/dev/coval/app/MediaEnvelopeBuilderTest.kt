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
}
