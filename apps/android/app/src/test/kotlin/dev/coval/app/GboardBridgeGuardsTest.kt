package dev.coval.app

import dev.coval.app.ime.CovalGboardBridgeContract
import dev.coval.app.ime.FrozenStateTracker
import dev.coval.app.ime.ImagePerceptualDedup
import dev.coval.app.ime.ImeHideLeaseManager
import dev.coval.app.ui.RemoteImeInputBridge
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicInteger

class GboardBridgeGuardsTest {
    @Test
    fun imagePerceptualDedupSuppressesNearIdenticalWithin4sWindow() {
        val dedup = ImagePerceptualDedup(windowMs = 4_000L, maxHammingDistance = 6)
        val gradient = IntArray(72) { idx -> (idx % 9) * 28 }
        val hash1 = ImagePerceptualDedup.computeDHashFromLuma9x8(gradient)
        // Flip 2 bits to simulate minor JPEG/PNG re-encoding noise
        val hash2 = hash1 xor 0b101L

        assertFalse(dedup.isDuplicateOrRecord(1080, 2400, hash1, nowMonoMs = 10_000L))
        assertTrue(dedup.isDuplicateOrRecord(1080, 2400, hash2, nowMonoMs = 12_500L))
        // Different dimensions should NOT collide
        assertFalse(dedup.isDuplicateOrRecord(720, 1600, hash1, nowMonoMs = 12_600L))
        // After 4s window expires, same image is accepted again
        assertFalse(dedup.isDuplicateOrRecord(1080, 2400, hash1, nowMonoMs = 14_500L))
    }

    @Test
    fun hideLeaseManagerAggregatesMultiplePeersAndReleasesCleanly() {
        val mgr = ImeHideLeaseManager(defaultLeaseDurationMs = 12_000L)
        val l1 = mgr.renewLease("peer-a", nowMonoMs = 1_000L)
        assertEquals(13_000L, l1)

        // Renewing within 2s threshold does not spam IPC
        assertNull(mgr.renewLease("peer-a", nowMonoMs = 2_000L))

        // Second peer extends lease further
        val l2 = mgr.renewLease("peer-b", nowMonoMs = 5_000L)
        assertEquals(17_000L, l2)

        // Releasing peer-b shrinks back to peer-a's remaining lease (14_000L from 2_000+12_000)
        val afterB = mgr.releaseLease("peer-b", nowMonoMs = 6_000L)
        assertEquals(14_000L, afterB)

        // Releasing peer-a drops effective lease to 0
        val afterA = mgr.releaseLease("peer-a", nowMonoMs = 6_500L)
        assertEquals(0L, afterA)
    }

    @Test
    fun frozenStateTrackerDefersLatestOneAndNeverBlocksWhenFrozen() {
        val directExec = Executor { it.run() }
        val tracker = FrozenStateTracker(directExec)
        val ran = AtomicInteger(0)

        tracker.onFrozenStateChanged(true)
        assertTrue(tracker.isFrozen())
        // Sync wait returns false immediately when maxWaitMs=0 while frozen
        assertFalse(tracker.awaitUnfrozenForSync(maxWaitMs = 0L))

        // Queue two clipboard tasks plus an independent hide-lease task; neither slot overwrites the other
        val hideRan = AtomicInteger(0)
        assertFalse(tracker.runOrDeferLatest(FrozenStateTracker.Slot.CLIPBOARD) { ran.set(1) })
        assertFalse(tracker.runOrDeferLatest(FrozenStateTracker.Slot.CLIPBOARD) { ran.set(2) })
        assertFalse(tracker.runOrDeferLatest(FrozenStateTracker.Slot.HIDE_LEASE) { hideRan.set(9) })
        assertEquals(0, ran.get())
        assertEquals(0, hideRan.get())

        tracker.onFrozenStateChanged(false)
        assertFalse(tracker.isFrozen())
        assertEquals(2, ran.get())
        assertEquals(9, hideRan.get())
    }

    @Test
    fun contractKeyModifierAndEditorActionMappingsAreDeterministic() {
        assertEquals(CovalGboardBridgeContract.KEY_BACKSPACE, CovalGboardBridgeContract.parseLogicalKey("backspace"))
        assertEquals(CovalGboardBridgeContract.KEY_PASTE, CovalGboardBridgeContract.parseLogicalKey("paste"))
        assertEquals(
            CovalGboardBridgeContract.MOD_CTRL or CovalGboardBridgeContract.MOD_SHIFT,
            CovalGboardBridgeContract.parseModifiers(listOf("ctrl", "Shift"))
        )
        assertEquals(4, CovalGboardBridgeContract.parseEditorAction("send"))
        assertNotNull(CovalGboardBridgeContract.COVAL_BIND_ACTION)
    }

    @Test
    fun remoteImeInputBridgeHandlesCompositionBackspaceAndUtf8Commit() {
        val s = RemoteImeInputBridge.SENTINEL
        // While Pinyin is composing, hold buffer without emitting ime_commit
        assertEquals(
            RemoteImeInputBridge.Action.HoldComposing,
            RemoteImeInputBridge.evaluateChange("${s}nihao", isComposing = true)
        )
        // Deleting sentinel triggers backspace
        assertEquals(
            RemoteImeInputBridge.Action.Backspace,
            RemoteImeInputBridge.evaluateChange("", isComposing = false)
        )
        // Committed Chinese/UTF-8 text strips sentinel and emits commit
        assertEquals(
            RemoteImeInputBridge.Action.Commit("你好世界"),
            RemoteImeInputBridge.evaluateChange("${s}你好世界", isComposing = false)
        )
        // Unchanged sentinel is a no-op
        assertEquals(
            RemoteImeInputBridge.Action.NoOp,
            RemoteImeInputBridge.evaluateChange(s, isComposing = false)
        )
    }
}
