package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class QuickPairConsentCoordinatorTest {
    private val localId = "a".repeat(64)
    private val pairedId = "b".repeat(64)
    private val candidateId = "c".repeat(64)
    private val locallyRevokedCandidateId = "d".repeat(64)
    private val remoteRevokedId = "e".repeat(64)
    private val callerPub = "A".repeat(43)

    @Test
    fun buildSnapshot_partitionsDevices_neverAutoPairs_andFlagsLocalRevocationRePair() {
        val directory = listOf(
            AccountDirectoryDeviceSummary(localId, "ES256", false, "This Phone"),
            AccountDirectoryDeviceSummary(pairedId, "ES256", false, "Work PC"),
            AccountDirectoryDeviceSummary(candidateId, "ES256", false, "Tablet"),
            AccountDirectoryDeviceSummary(locallyRevokedCandidateId, "ES256", false, "Old Phone"),
            AccountDirectoryDeviceSummary(remoteRevokedId, "ES256", true, "Lost Laptop"),
        )
        val reconciled = AccountDeviceTrustReconciler.reconcile(localId, directory, listOf(pairedId))

        val snap = QuickPairConsentCoordinator.buildSnapshot(
            localDeviceId = localId,
            reconciliation = reconciled,
            pendingItems = emptyList(),
            locallyRevokedDeviceIds = listOf(locallyRevokedCandidateId),
            nowEpochMs = 1_000L,
        )

        assertEquals(1, snap.pairedDevices.size)
        assertEquals(pairedId, snap.pairedDevices.single().deviceId)

        assertEquals(2, snap.quickPairCandidates.size)
        val cleanCandidate = snap.quickPairCandidates.single { it.deviceId == candidateId }
        assertTrue(cleanCandidate.canInitiateQuickPair)
        assertFalse(cleanCandidate.requiresRePairConfirmation)

        val revokedCandidate = snap.quickPairCandidates.single { it.deviceId == locallyRevokedCandidateId }
        assertTrue(revokedCandidate.canInitiateQuickPair)
        assertTrue(revokedCandidate.isLocallyRevoked)
        assertTrue(revokedCandidate.requiresRePairConfirmation)

        assertEquals(1, snap.revokedDevices.size)
        assertEquals(remoteRevokedId, snap.revokedDevices.single().deviceId)
        assertFalse(snap.revokedDevices.single().canInitiateQuickPair)
    }

    @Test
    fun buildSnapshot_filtersInvalidOrExpiredPrompts_setsHybridPqcBadge_andSortsByRemainingMs() {
        val reconciled = AccountDeviceTrustReconciler.reconcile(localId, emptyList(), emptyList())
        val pending = listOf(
            EdgeQuickPairItem("00000000000000000000000000000002", candidateId, localId, "X25519MLKEM768", "pending", 100L, 5_000L, "Tablet", callerPub),
            EdgeQuickPairItem("00000000000000000000000000000001", locallyRevokedCandidateId, localId, "X25519", "pending", 100L, 2_500L, null, callerPub),
            EdgeQuickPairItem("00000000000000000000000000000003", candidateId, localId, "X25519", "pending", 100L, 1_000L, "Expired", callerPub),
            EdgeQuickPairItem("00000000000000000000000000000004", candidateId, localId, "X25519", "accepted", 100L, 9_000L, "Accepted", callerPub),
            EdgeQuickPairItem("00000000000000000000000000000005", localId, localId, "X25519", "pending", 100L, 9_000L, "Self", callerPub),
            EdgeQuickPairItem("00000000000000000000000000000006", candidateId, pairedId, "X25519", "pending", 100L, 9_000L, "Other", callerPub),
            EdgeQuickPairItem("00000000000000000000000000000007", candidateId, localId, "X25519", "pending", 100L, 9_000L, "NoKey", null),
        )

        val snap = QuickPairConsentCoordinator.buildSnapshot(
            localDeviceId = localId,
            reconciliation = reconciled,
            pendingItems = pending,
            locallyRevokedDeviceIds = listOf(locallyRevokedCandidateId),
            nowEpochMs = 1_000L,
        )

        assertEquals(2, snap.incomingPrompts.size)

        val first = snap.incomingPrompts[0]
        assertEquals("00000000000000000000000000000001", first.requestId)
        assertEquals(1_500L, first.remainingMs)
        assertFalse(first.isHybridPqc)
        assertTrue(first.requiresRePairConfirmation)
        assertEquals(locallyRevokedCandidateId.substring(0, 12), first.callerDisplayName)

        val second = snap.incomingPrompts[1]
        assertEquals("00000000000000000000000000000002", second.requestId)
        assertEquals(4_000L, second.remainingMs)
        assertTrue(second.isHybridPqc)
        assertFalse(second.requiresRePairConfirmation)
        assertEquals("Tablet", second.callerDisplayName)
    }

    @Test
    fun buildSnapshot_rejectsInvalidLocalDeviceId() {
        val reconciled = AccountDeviceTrustReconciler.reconcile(localId, emptyList(), emptyList())
        var threw = false
        try {
            QuickPairConsentCoordinator.buildSnapshot("not-hex", reconciled, emptyList(), emptyList(), 1_000L)
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)
    }
}
