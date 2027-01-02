package dev.coval.app.media

import org.junit.Assert.assertEquals
import org.junit.Test

class AndroidAudioPlayerWraparoundTest {
    @Test
    fun unwrapPlaybackHeadFrames_handles32BitWraparoundBeyond24Hours() {
        var lastRaw = 0L
        var unwrapped = 0L

        // Approach 2^32 - 512 frames.
        val nearMax = 0xFFFF_FE00L
        unwrapped = AndroidAudioPlayer.unwrapPlaybackHeadFrames(lastRaw, nearMax, unwrapped)
        lastRaw = nearMax
        assertEquals(0xFFFF_FE00L, unwrapped)

        // Wrap across 2^32 by +768 frames (0xFFFF_FE00 -> 0x0000_0100).
        val wrapped = 0x0000_0100L
        unwrapped = AndroidAudioPlayer.unwrapPlaybackHeadFrames(lastRaw, wrapped, unwrapped)
        lastRaw = wrapped
        assertEquals(0x1_0000_0100L, unwrapped)

        // Queue depth calculation remains accurate after wraparound.
        val writtenFrames = 0x1_0000_0100L + 2_880L // 3 chunks of 960 frames queued
        val queuedFrames = (writtenFrames - unwrapped).coerceAtLeast(0L)
        val queuedChunks = (queuedFrames / 960L).toInt().coerceIn(0, 16)
        assertEquals(3, queuedChunks)
    }
}
