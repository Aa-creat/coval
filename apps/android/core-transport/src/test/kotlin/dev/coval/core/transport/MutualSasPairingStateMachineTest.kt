package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class MutualSasPairingStateMachineTest {

    private val pairSecret = ByteArray(32) { (it + 1).toByte() }
    private val nowMs = 1_770_000_000_000L

    @Test
    fun deriveSixDigitSas_isSymmetricAcrossDeviceOrder() {
        val sasA = MutualSasPairingStateMachine.deriveSixDigitSas(pairSecret, "dev-alpha", "dev-beta", "nonce-xyz")
        val sasB = MutualSasPairingStateMachine.deriveSixDigitSas(pairSecret, "dev-beta", "dev-alpha", "nonce-xyz")

        assertEquals(6, sasA.length)
        assertTrue(sasA.all { it.isDigit() })
        assertEquals(sasA, sasB)
    }

    @Test
    fun stateMachine_requiresBothLocalAndRemoteConfirmationBeforePaired() {
        val sm = MutualSasPairingStateMachine()
        val sas = sm.beginPairing(pairSecret, "dev-and", "dev-win", "nonce-1", nowMs)

        assertEquals(MutualSasState.AWAITING_MUTUAL_CONFIRM, sm.state)
        assertEquals(SasConfirmResult.Ok, sm.confirmLocal(sas, nowMs + 1_000L))
        assertTrue(sm.localConfirmed)
        assertFalse(sm.remoteConfirmed)
        assertEquals(MutualSasState.AWAITING_MUTUAL_CONFIRM, sm.state)

        val wrong = if (sas == "000000") "999999" else "000000"
        assertEquals(SasConfirmResult.Err("sas_mismatch"), sm.confirmRemote(wrong, nowMs + 2_000L))
        assertEquals(MutualSasState.AWAITING_MUTUAL_CONFIRM, sm.state)

        assertEquals(SasConfirmResult.Ok, sm.confirmRemote(sas, nowMs + 3_000L))
        assertEquals(MutualSasState.PAIRED, sm.state)
    }

    @Test
    fun stateMachine_expiresAfterTimeoutAndRevokeIsPermanent() {
        val sm = MutualSasPairingStateMachine()
        val sas = sm.beginPairing(pairSecret, "dev-and", "dev-win", "nonce-2", nowMs, timeoutMs = 30_000L)

        assertEquals(SasConfirmResult.Err("pairing_expired"), sm.confirmLocal(sas, nowMs + 31_000L))
        assertEquals(MutualSasState.IDLE, sm.state)

        val sas2 = sm.beginPairing(pairSecret, "dev-and", "dev-win", "nonce-3", nowMs + 40_000L)
        assertEquals(SasConfirmResult.Ok, sm.confirmLocal(sas2, nowMs + 41_000L))
        assertEquals(SasConfirmResult.Ok, sm.confirmRemote(sas2, nowMs + 42_000L))
        assertEquals(MutualSasState.PAIRED, sm.state)

        val notice = sm.revoke("remote_unpair", initiatedByLocal = false, nowMs = nowMs + 50_000L)
        assertEquals(MutualSasState.REVOKED, sm.state)
        assertEquals("remote_unpair", notice.reason)
        assertFalse(notice.initiatedByLocal)

        assertThrows(IllegalStateException::class.java) {
            sm.beginPairing(pairSecret, "dev-and", "dev-win", "nonce-4", nowMs + 60_000L)
        }
    }
}
