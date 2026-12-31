package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class AccountDeviceTrustReconcilerTest {
    private val selfId = "1".repeat(64)
    private val pairedId = "2".repeat(64)
    private val unpairedId = "3".repeat(64)
    private val revokedTrustedId = "4".repeat(64)
    private val revokedUntrustedId = "5".repeat(64)

    @Test
    fun reconcileNeverAutoPairsFlagsRevokedForPurgeAndExcludesSelf() {
        val directory = listOf(
            AccountDirectoryDeviceSummary(selfId.uppercase(), "ES256", isRevoked = false, label = "This Phone"),
            AccountDirectoryDeviceSummary(pairedId, "ES256", isRevoked = false, label = "Desktop"),
            AccountDirectoryDeviceSummary(unpairedId, "ML-DSA-65", isRevoked = false, label = "Laptop"),
            AccountDirectoryDeviceSummary(revokedTrustedId, "ES256", isRevoked = true, label = "Lost PC"),
            AccountDirectoryDeviceSummary(revokedUntrustedId, "ES256", isRevoked = true, label = "Old PC"),
        )

        val result = AccountDeviceTrustReconciler.reconcile(
            localDeviceId = selfId,
            directoryDevices = directory,
            localTrustedDeviceIds = listOf(pairedId.uppercase(), revokedTrustedId),
        )

        assertEquals(4, result.devices.size)
        assertTrue(result.devices.none { it.deviceId == selfId })

        val paired = result.devices.single { it.deviceId == pairedId }
        assertEquals(AccountDeviceTrustState.PAIRED, paired.state)
        assertFalse(paired.canInitiateQuickPair)
        assertFalse(paired.mustPurgeLocalTrust)

        val unpaired = result.devices.single { it.deviceId == unpairedId }
        assertEquals(AccountDeviceTrustState.UNPAIRED_SAME_ACCOUNT, unpaired.state)
        assertTrue(unpaired.canInitiateQuickPair)
        assertFalse(unpaired.mustPurgeLocalTrust)
        assertEquals(listOf(unpairedId), result.quickPairCandidateDeviceIds)

        val revokedTrusted = result.devices.single { it.deviceId == revokedTrustedId }
        assertEquals(AccountDeviceTrustState.REVOKED_REMOTE, revokedTrusted.state)
        assertFalse(revokedTrusted.canInitiateQuickPair)
        assertTrue(revokedTrusted.mustPurgeLocalTrust)
        assertEquals(listOf(revokedTrustedId), result.deviceIdsToPurgeFromLocalTrust)

        val revokedUntrusted = result.devices.single { it.deviceId == revokedUntrustedId }
        assertEquals(AccountDeviceTrustState.REVOKED_REMOTE, revokedUntrusted.state)
        assertFalse(revokedUntrusted.mustPurgeLocalTrust)
    }

    @Test
    fun duplicateEntriesFailClosedOnRevokedAndRejectInvalidSelfId() {
        val result = AccountDeviceTrustReconciler.reconcile(
            localDeviceId = selfId,
            directoryDevices = listOf(
                AccountDirectoryDeviceSummary(pairedId, "ES256", isRevoked = false, label = "Desktop"),
                AccountDirectoryDeviceSummary(pairedId.uppercase(), "ES256", isRevoked = true, label = "Desktop"),
            ),
            localTrustedDeviceIds = listOf(pairedId),
        )

        val entry = result.devices.single()
        assertEquals(AccountDeviceTrustState.REVOKED_REMOTE, entry.state)
        assertTrue(entry.mustPurgeLocalTrust)
        assertEquals(listOf(pairedId), result.deviceIdsToPurgeFromLocalTrust)

        // Reverse order (revoked first, active second) must also fail closed, and invalid/blank IDs are ignored.
        val reversed = AccountDeviceTrustReconciler.reconcile(
            localDeviceId = "  ${selfId.uppercase()}  ",
            directoryDevices = listOf(
                AccountDirectoryDeviceSummary(pairedId, "ES256", isRevoked = true, label = "Desktop"),
                AccountDirectoryDeviceSummary(pairedId.uppercase(), "ES256", isRevoked = false, label = "Desktop"),
                AccountDirectoryDeviceSummary("   ", "ES256", isRevoked = false, label = "Blank"),
                AccountDirectoryDeviceSummary("invalid-hex", "ES256", isRevoked = false, label = "Invalid"),
            ),
            localTrustedDeviceIds = listOf("", "bad-trusted-id", " ${pairedId.uppercase()} "),
        )

        val revEntry = reversed.devices.single()
        assertEquals(AccountDeviceTrustState.REVOKED_REMOTE, revEntry.state)
        assertTrue(revEntry.mustPurgeLocalTrust)
        assertEquals(listOf(pairedId), reversed.deviceIdsToPurgeFromLocalTrust)

        val empty = AccountDeviceTrustReconciler.reconcile(" ${selfId.uppercase()} ", emptyList(), emptyList())
        assertTrue(empty.devices.isEmpty())
        assertTrue(empty.deviceIdsToPurgeFromLocalTrust.isEmpty())
        assertTrue(empty.quickPairCandidateDeviceIds.isEmpty())

        try {
            AccountDeviceTrustReconciler.reconcile("bad-id", emptyList(), emptyList())
            fail("Expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }
}
