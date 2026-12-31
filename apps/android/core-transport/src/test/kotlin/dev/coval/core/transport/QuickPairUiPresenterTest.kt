package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class QuickPairUiPresenterTest {
    private val pairedId = "a1b2c3d4" + "0".repeat(56)
    private val candidateId = "deadbeef" + "1".repeat(56)
    private val rePairId = "cafebabe" + "2".repeat(56)
    private val revokedId = "f00dbabe" + "3".repeat(56)
    private val localId = "99999999" + "4".repeat(56)

    @Test
    fun formatShortFingerprintFormatsUppercaseFourFour() {
        assertEquals("A1B2-C3D4", QuickPairUiPresenter.formatShortFingerprint(pairedId))
        assertEquals("DEAD-BEEF", QuickPairUiPresenter.formatShortFingerprint("  dead-beef-1234  "))
        assertEquals("AB12", QuickPairUiPresenter.formatShortFingerprint("ab12"))
        assertEquals("", QuickPairUiPresenter.formatShortFingerprint("   "))
    }

    @Test
    fun projectMapsPairedCandidateRePairAndRevokedCards() {
        val snapshot = QuickPairConsentSnapshot(
            pairedDevices = listOf(
                QuickPairDirectoryEntry(
                    deviceId = pairedId,
                    displayName = "Workstation",
                    alg = "ES256",
                    state = AccountDeviceTrustState.PAIRED,
                    canInitiateQuickPair = false,
                    isLocallyRevoked = false,
                    requiresRePairConfirmation = false,
                ),
            ),
            quickPairCandidates = listOf(
                QuickPairDirectoryEntry(
                    deviceId = candidateId,
                    displayName = "Pixel 9",
                    alg = "ES256",
                    state = AccountDeviceTrustState.UNPAIRED_SAME_ACCOUNT,
                    canInitiateQuickPair = true,
                    isLocallyRevoked = false,
                    requiresRePairConfirmation = false,
                ),
                QuickPairDirectoryEntry(
                    deviceId = rePairId,
                    displayName = "Surface",
                    alg = "ML-DSA-65",
                    state = AccountDeviceTrustState.UNPAIRED_SAME_ACCOUNT,
                    canInitiateQuickPair = true,
                    isLocallyRevoked = true,
                    requiresRePairConfirmation = true,
                ),
            ),
            revokedDevices = listOf(
                QuickPairDirectoryEntry(
                    deviceId = revokedId,
                    displayName = "Old Phone",
                    alg = "ES256",
                    state = AccountDeviceTrustState.REVOKED_REMOTE,
                    canInitiateQuickPair = false,
                    isLocallyRevoked = false,
                    requiresRePairConfirmation = false,
                ),
            ),
            incomingPrompts = emptyList(),
        )

        val model = QuickPairUiPresenter.project(snapshot)

        assertEquals(1, model.pairedCards.size)
        val paired = model.pairedCards[0]
        assertEquals("A1B2-C3D4", paired.shortFingerprint)
        assertEquals(QuickPairUiPresenter.BADGE_PAIRED, paired.statusBadge)
        assertEquals(QuickPairDeviceAction.UNPAIR, paired.primaryAction)
        assertEquals(QuickPairUiPresenter.ACTION_UNPAIR, paired.primaryActionLabel)
        assertFalse(paired.isLocallyRevoked)
        assertFalse(paired.isRemotelyRevoked)

        assertEquals(2, model.candidateCards.size)
        val fresh = model.candidateCards[0]
        assertEquals(QuickPairUiPresenter.BADGE_UNPAIRED, fresh.statusBadge)
        assertEquals(QuickPairDeviceAction.INITIATE_QUICK_PAIR, fresh.primaryAction)
        assertEquals(QuickPairUiPresenter.ACTION_QUICK_PAIR, fresh.primaryActionLabel)

        val rePair = model.candidateCards[1]
        assertEquals(QuickPairUiPresenter.BADGE_UNPAIRED_LOCAL_REVOKED, rePair.statusBadge)
        assertEquals(QuickPairDeviceAction.RE_PAIR_AFTER_UNPAIR, rePair.primaryAction)
        assertEquals(QuickPairUiPresenter.ACTION_RE_PAIR, rePair.primaryActionLabel)
        assertTrue(rePair.isLocallyRevoked)

        assertEquals(1, model.revokedCards.size)
        val revoked = model.revokedCards[0]
        assertEquals(QuickPairUiPresenter.BADGE_REVOKED_REMOTE, revoked.statusBadge)
        assertEquals(QuickPairDeviceAction.NONE, revoked.primaryAction)
        assertNull(revoked.primaryActionLabel)
        assertTrue(revoked.isRemotelyRevoked)

        assertNull(model.activePrompt)
        assertEquals(0, model.pendingPromptCount)
    }

    @Test
    fun toDeviceCardCoversFallbackAndConvergedRePairBranches() {
        val pairedButLocallyRevoked = QuickPairUiPresenter.toDeviceCard(
            QuickPairDirectoryEntry(
                deviceId = pairedId,
                displayName = "Stale Paired",
                alg = "ES256",
                state = AccountDeviceTrustState.PAIRED,
                canInitiateQuickPair = false,
                isLocallyRevoked = true,
                requiresRePairConfirmation = false,
            ),
        )
        assertEquals(QuickPairUiPresenter.BADGE_UNPAIRED_LOCAL_REVOKED, pairedButLocallyRevoked.statusBadge)
        assertEquals(QuickPairDeviceAction.NONE, pairedButLocallyRevoked.primaryAction)
        assertNull(pairedButLocallyRevoked.primaryActionLabel)

        val unpairedCannotInitiate = QuickPairUiPresenter.toDeviceCard(
            QuickPairDirectoryEntry(
                deviceId = candidateId,
                displayName = "Read-Only Peer",
                alg = "ES256",
                state = AccountDeviceTrustState.UNPAIRED_SAME_ACCOUNT,
                canInitiateQuickPair = false,
                isLocallyRevoked = false,
                requiresRePairConfirmation = false,
            ),
        )
        assertEquals(QuickPairUiPresenter.BADGE_UNPAIRED, unpairedCannotInitiate.statusBadge)
        assertEquals(QuickPairDeviceAction.NONE, unpairedCannotInitiate.primaryAction)
        assertNull(unpairedCannotInitiate.primaryActionLabel)

        val locallyRevokedWithoutExplicitFlag = QuickPairUiPresenter.toDeviceCard(
            QuickPairDirectoryEntry(
                deviceId = rePairId,
                displayName = "Locally Revoked",
                alg = "ML-DSA-65",
                state = AccountDeviceTrustState.UNPAIRED_SAME_ACCOUNT,
                canInitiateQuickPair = true,
                isLocallyRevoked = true,
                requiresRePairConfirmation = false,
            ),
        )
        assertEquals(QuickPairUiPresenter.BADGE_UNPAIRED_LOCAL_REVOKED, locallyRevokedWithoutExplicitFlag.statusBadge)
        assertEquals(QuickPairDeviceAction.RE_PAIR_AFTER_UNPAIR, locallyRevokedWithoutExplicitFlag.primaryAction)
        assertEquals(QuickPairUiPresenter.ACTION_RE_PAIR, locallyRevokedWithoutExplicitFlag.primaryActionLabel)
    }

    @Test
    fun projectBuildsHybridPqcAndRePairConsentDialogModels() {
        val rawHybrid = EdgeQuickPairItem(
            requestId = "req-hybrid-1",
            callerDeviceId = candidateId,
            targetDeviceId = localId,
            alg = EdgeQuickPairClient.ALG_X25519_MLKEM768,
            status = "pending",
            createdAtMs = 1_000L,
            expiresAtMs = 181_000L,
            callerLabel = "Pixel 9",
        )
        val rawRePair = EdgeQuickPairItem(
            requestId = "req-repair-2",
            callerDeviceId = rePairId,
            targetDeviceId = localId,
            alg = EdgeQuickPairClient.ALG_X25519,
            status = "pending",
            createdAtMs = 1_000L,
            expiresAtMs = 181_000L,
            callerLabel = "Surface",
        )

        val p1 = QuickPairIncomingPrompt(
            requestId = rawHybrid.requestId,
            callerDeviceId = candidateId,
            callerDisplayName = "Pixel 9",
            alg = rawHybrid.alg,
            isHybridPqc = true,
            remainingMs = 45_200L,
            requiresRePairConfirmation = false,
            rawItem = rawHybrid,
        )
        val p2 = QuickPairIncomingPrompt(
            requestId = rawRePair.requestId,
            callerDeviceId = rePairId,
            callerDisplayName = "Surface",
            alg = rawRePair.alg,
            isHybridPqc = false,
            remainingMs = -500L,
            requiresRePairConfirmation = true,
            rawItem = rawRePair,
        )

        val ui = QuickPairUiPresenter.project(
            QuickPairConsentSnapshot(
                pairedDevices = emptyList(),
                quickPairCandidates = emptyList(),
                revokedDevices = emptyList(),
                incomingPrompts = listOf(p1, p2),
            ),
        )

        assertEquals(2, ui.pendingPromptCount)
        val active = ui.activePrompt
        assertNotNull(active)
        assertEquals("Pixel 9（同账号）请求配对", active!!.title)
        assertEquals("DEAD-BEEF", active.shortFingerprint)
        assertTrue(active.subtitle.contains("DEAD-BEEF"))
        assertEquals(QuickPairUiPresenter.SECURITY_BADGE_HYBRID_PQC, active.securityBadge)
        assertEquals(QuickPairUiPresenter.DIALOG_CONFIRM, active.confirmLabel)
        assertEquals(QuickPairUiPresenter.DIALOG_REJECT, active.rejectLabel)
        assertEquals(46L, active.remainingSeconds)
        assertTrue(active.isHybridPqc)

        val rePairDialog = QuickPairUiPresenter.toDialogModel(p2)
        assertEquals(QuickPairUiPresenter.DIALOG_CONFIRM_RE_PAIR, rePairDialog.confirmLabel)
        assertEquals(QuickPairUiPresenter.SECURITY_BADGE_CLASSICAL, rePairDialog.securityBadge)
        assertEquals(0L, rePairDialog.remainingSeconds)
        assertTrue(rePairDialog.requiresRePairConfirmation)
        assertTrue(rePairDialog.subtitle.contains("此前已在本机取消配对"))
    }

    @Test
    fun toDialogModelHandlesRemainingMsBoundariesAndEmptyFingerprint() {
        val raw = EdgeQuickPairItem(
            requestId = "req-boundary",
            callerDeviceId = "   ",
            targetDeviceId = localId,
            alg = EdgeQuickPairClient.ALG_X25519,
            status = "pending",
            createdAtMs = 1_000L,
            expiresAtMs = 2_000L,
            callerLabel = "Unknown",
        )
        fun promptWith(remainingMs: Long, callerId: String = candidateId) = QuickPairIncomingPrompt(
            requestId = raw.requestId,
            callerDeviceId = callerId,
            callerDisplayName = "Unknown",
            alg = raw.alg,
            isHybridPqc = false,
            remainingMs = remainingMs,
            requiresRePairConfirmation = false,
            rawItem = raw,
        )

        assertEquals(0L, QuickPairUiPresenter.toDialogModel(promptWith(0L)).remainingSeconds)
        assertEquals(1L, QuickPairUiPresenter.toDialogModel(promptWith(1L)).remainingSeconds)
        assertEquals(1L, QuickPairUiPresenter.toDialogModel(promptWith(1_000L)).remainingSeconds)
        assertEquals(
            Long.MAX_VALUE / 1000L + 1L,
            QuickPairUiPresenter.toDialogModel(promptWith(Long.MAX_VALUE)).remainingSeconds,
        )

        val blankFp = QuickPairUiPresenter.toDialogModel(promptWith(500L, callerId = "   "))
        assertEquals("", blankFp.shortFingerprint)
        assertEquals(1L, blankFp.remainingSeconds)
    }
}
