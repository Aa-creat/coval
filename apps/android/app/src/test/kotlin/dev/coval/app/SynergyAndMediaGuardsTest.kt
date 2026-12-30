package dev.coval.app

import dev.coval.app.ime.ImagePerceptualDedup
import dev.coval.app.ime.ImeHideLeaseManager
import dev.coval.app.media.CvmdMediaTransport
import dev.coval.core.media.MediaFragmentFlags
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SynergyAndMediaGuardsTest {
    @Test
    fun cvmdMediaTransportClassifiesAudioAndVirtualPeripherals() {
        assertTrue(CvmdMediaTransport.isAudioFrame(CvmdMediaTransport.FLAG_AUDIO_PCM))
        assertFalse(CvmdMediaTransport.isAudioFrame(CvmdMediaTransport.FLAG_VIRTUAL_CAM_NV12))
        assertTrue(CvmdMediaTransport.isVirtualCamOrMic(CvmdMediaTransport.FLAG_VIRTUAL_CAM_NV12))
        assertTrue(CvmdMediaTransport.isVirtualCamOrMic(CvmdMediaTransport.FLAG_VIRTUAL_MIC_PCM))
        assertFalse(CvmdMediaTransport.isVirtualCamOrMic(0x01))
    }

    @Test
    fun cvmdMediaTransportIsolatesConcurrentMultiPeerOutboundSessions() {
        CvmdMediaTransport.resetOutboundForTest()
        try {
            val queueA = CvmdMediaTransport.registerOutboundSessionForTest("peer-pc", CvmdMediaTransport.OWNER_VIRTUAL_CAM)
            val queueB = CvmdMediaTransport.registerOutboundSessionForTest("peer-tablet", CvmdMediaTransport.OWNER_SCREEN_CAST)

            assertEquals(setOf("peer-pc", "peer-tablet"), CvmdMediaTransport.activeOutboundPeerIds())

            CvmdMediaTransport.enqueueFrame("peer-pc", CvmdMediaTransport.FLAG_VIRTUAL_CAM_NV12, 1280, 720, 100L, byteArrayOf(1, 2))
            CvmdMediaTransport.enqueueFrame("peer-tablet", MediaFragmentFlags.KEYFRAME_IDR, 1920, 1080, 200L, byteArrayOf(3, 4))

            assertEquals(1, queueA.size)
            assertEquals("peer-pc", queueA.peek()?.peerId)
            assertEquals(1, queueB.size)
            assertEquals("peer-tablet", queueB.peek()?.peerId)

            // Stopping screen cast only tears down peer-tablet; virtual cam to peer-pc stays active
            CvmdMediaTransport.stopOutbound(CvmdMediaTransport.OWNER_SCREEN_CAST)
            assertEquals(setOf("peer-pc"), CvmdMediaTransport.activeOutboundPeerIds())
            assertEquals(0, queueB.size)
            assertEquals(1, queueA.size)

            // Adding second owner on peer-pc ref-counts cleanly
            CvmdMediaTransport.registerOutboundSessionForTest("peer-pc", CvmdMediaTransport.OWNER_SCREEN_CAST)
            CvmdMediaTransport.stopOutbound(CvmdMediaTransport.OWNER_VIRTUAL_CAM, peerId = "peer-pc")
            assertEquals(setOf("peer-pc"), CvmdMediaTransport.activeOutboundPeerIds())

            CvmdMediaTransport.stopOutbound(CvmdMediaTransport.OWNER_SCREEN_CAST, peerId = "peer-pc")
            assertTrue(CvmdMediaTransport.activeOutboundPeerIds().isEmpty())
        } finally {
            CvmdMediaTransport.resetOutboundForTest()
        }
    }

    @Test
    fun cvmdMediaTransportFlushesStaleFramesOnIdrWhilePreservingCsd() {
        CvmdMediaTransport.resetOutboundForTest()
        try {
            val queue = CvmdMediaTransport.registerOutboundSessionForTest("peer-cast", CvmdMediaTransport.OWNER_SCREEN_CAST)
            CvmdMediaTransport.enqueueFrame("peer-cast", MediaFragmentFlags.CODEC_CSD, 1920, 1080, 1L, byteArrayOf(0, 0, 1))
            repeat(12) { idx ->
                CvmdMediaTransport.enqueueFrame("peer-cast", 0, 1920, 1080, 10L + idx, byteArrayOf(idx.toByte()))
            }
            assertEquals(13, queue.size)

            // Fresh IDR with >= 12 queued frames flushes stale P-frames while preserving CSD + new IDR
            CvmdMediaTransport.enqueueFrame("peer-cast", MediaFragmentFlags.KEYFRAME_IDR, 1920, 1080, 99L, byteArrayOf(9))
            assertEquals(2, queue.size)
            assertEquals(MediaFragmentFlags.CODEC_CSD, queue.poll()?.flags)
            assertEquals(MediaFragmentFlags.KEYFRAME_IDR, queue.poll()?.flags)
        } finally {
            CvmdMediaTransport.resetOutboundForTest()
        }
    }

    @Test
    fun imagePerceptualDedupDetectsNearDuplicatesWithinWindowAndExpiresAfter() {
        val dedup = ImagePerceptualDedup(windowMs = 4_000L, maxHammingDistance = 6)
        val gradient = IntArray(72) { idx -> (idx % 9) * 28 }
        val dHash = ImagePerceptualDedup.computeDHashFromLuma9x8(gradient)
        assertEquals(0, ImagePerceptualDedup.hammingDistance(dHash, dHash))

        assertFalse(dedup.isDuplicateOrRecord(1080, 1920, dHash, nowMonoMs = 1_000L))
        // 1-bit flip within 4s window is treated as duplicate
        assertTrue(dedup.isDuplicateOrRecord(1080, 1920, dHash xor 1L, nowMonoMs = 2_500L))
        // Different dimensions are not deduplicated
        assertFalse(dedup.isDuplicateOrRecord(720, 1280, dHash, nowMonoMs = 2_600L))
        // After 4s window expires, same signature is accepted again
        assertFalse(dedup.isDuplicateOrRecord(1080, 1920, dHash, nowMonoMs = 6_000L))
    }

    @Test
    fun imeHideLeaseManagerTracksMultiPeerLeasesAndExpiry() {
        val mgr = ImeHideLeaseManager(defaultLeaseDurationMs = 12_000L)
        val firstPush = mgr.renewLease("peer-a", nowMonoMs = 1_000L)
        assertEquals(13_000L, firstPush)

        // Immediate renew below 2s threshold suppresses redundant broadcast while updating peer-a to 13_500L
        assertNull(mgr.renewLease("peer-a", nowMonoMs = 1_500L))

        // Second peer extending beyond threshold triggers broadcast
        val extended = mgr.renewLease("peer-b", nowMonoMs = 5_000L)
        assertEquals(17_000L, extended)
        assertEquals(17_000L, mgr.currentEffectiveUntilMonoMs(nowMonoMs = 6_000L))

        // Releasing peer-b shrinks effective deadline back to peer-a's updated 13_500L lease
        val shrunk = mgr.releaseLease("peer-b", nowMonoMs = 6_100L)
        assertNotNull(shrunk)
        assertEquals(13_500L, shrunk)

        // Clearing all leases resets deadline to 0
        assertEquals(0L, mgr.clearAll())
        assertEquals(0L, mgr.currentEffectiveUntilMonoMs(nowMonoMs = 6_200L))
    }
}
