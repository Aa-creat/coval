package dev.coval.app

import dev.coval.app.ime.ImagePerceptualDedup
import dev.coval.app.ime.ImeHideLeaseManager
import dev.coval.app.media.CvmdMediaTransport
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
