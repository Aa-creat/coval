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
    fun deriveSixDigitSas_matchesCrossPlatformKatAndIsSymmetric() {
        val sasA = MutualSasPairingStateMachine.deriveSixDigitSas(pairSecret, "dev-alpha", "dev-beta", "nonce-xyz")
        val sasB = MutualSasPairingStateMachine.deriveSixDigitSas(pairSecret, "dev-beta", "dev-alpha", "nonce-xyz")

        assertEquals("981213", sasA)
        assertEquals(sasA, sasB)
    }

    @Test
    fun deriveSixDigitSas_rejectsWeakSecretDelimiterOrIdenticalIds() {
        val zeroSecret = ByteArray(32)
        assertThrows(IllegalArgumentException::class.java) {
            MutualSasPairingStateMachine.deriveSixDigitSas(zeroSecret, "dev-a", "dev-b", "nonce-1")
        }
        assertThrows(IllegalArgumentException::class.java) {
            MutualSasPairingStateMachine.deriveSixDigitSas(pairSecret, "dev-a", "dev-a", "nonce-1")
        }
        assertThrows(IllegalArgumentException::class.java) {
            MutualSasPairingStateMachine.deriveSixDigitSas(pairSecret, "dev|a", "dev-b", "nonce-1")
        }
        assertThrows(IllegalArgumentException::class.java) {
            MutualSasPairingStateMachine.deriveSixDigitSas(pairSecret, "dev-a", "dev-b", "nonce|1")
        }
    }

    @Test
    fun constantTimeEqualsSas_rejectsNonAsciiDigits() {
        assertTrue(MutualSasPairingStateMachine.constantTimeEqualsSas("981213", "981213"))
        assertFalse(MutualSasPairingStateMachine.constantTimeEqualsSas("12345é", "12345ü"))
        assertFalse(MutualSasPairingStateMachine.constantTimeEqualsSas("12345a", "12345a"))
    }

    @Test
    fun stateMachine_requiresBothConfirmationsAndBlocksReentry() {
        val sm = MutualSasPairingStateMachine()
        val sas = sm.beginPairing(pairSecret, "dev-and", "dev-win", "nonce-1", nowMs)

        assertEquals(MutualSasState.AWAITING_MUTUAL_CONFIRM, sm.state)
        assertThrows(IllegalStateException::class.java) {
            sm.beginPairing(pairSecret, "dev-and", "dev-win", "nonce-2", nowMs + 100L)
        }

        assertEquals(SasConfirmResult.Err("invalid_timestamp"), sm.confirmLocal(sas, nowMs - 1L))
        assertEquals(SasConfirmResult.Ok, sm.confirmLocal(sas, nowMs + 1_000L))
        assertTrue(sm.localConfirmed)
        assertFalse(sm.remoteConfirmed)
        assertEquals(MutualSasState.AWAITING_MUTUAL_CONFIRM, sm.state)

        val wrong = if (sas == "000000") "999999" else "000000"
        assertEquals(SasConfirmResult.Err("sas_mismatch"), sm.confirmRemote(wrong, nowMs + 2_000L))
        assertEquals(MutualSasState.AWAITING_MUTUAL_CONFIRM, sm.state)

        assertEquals(SasConfirmResult.Ok, sm.confirmRemote(sas, nowMs + 3_000L))
        assertEquals(MutualSasState.PAIRED, sm.state)

        assertEquals(SasConfirmResult.Err("already_paired"), sm.confirmLocal(sas, nowMs + 4_000L))
        assertThrows(IllegalStateException::class.java) {
            sm.beginPairing(pairSecret, "dev-and", "dev-win", "nonce-3", nowMs + 5_000L)
        }
    }

    @Test
    fun stateMachine_locksOutAfterMaxFailedAttempts() {
        val sm = MutualSasPairingStateMachine()
        val sas = sm.beginPairing(pairSecret, "dev-and", "dev-win", "nonce-lock", nowMs)
        val wrong = if (sas == "000000") "999999" else "000000"

        for (i in 0 until MutualSasPairingStateMachine.MAX_FAILED_ATTEMPTS - 1) {
            assertEquals(SasConfirmResult.Err("sas_mismatch"), sm.confirmLocal(wrong, nowMs + 100L + i))
            assertEquals(MutualSasState.AWAITING_MUTUAL_CONFIRM, sm.state)
        }

        assertEquals(SasConfirmResult.Err("sas_attempts_exceeded"), sm.confirmLocal(wrong, nowMs + 200L))
        assertEquals(MutualSasState.IDLE, sm.state)
    }

    @Test
    fun stateMachine_guardsOverflowExpiresAndRevokeIsIdempotent() {
        val sm = MutualSasPairingStateMachine()
        assertThrows(IllegalArgumentException::class.java) {
            sm.beginPairing(pairSecret, "dev-and", "dev-win", "nonce-ovf", Long.MAX_VALUE - 10L, timeoutMs = 100L)
        }

        val sas = sm.beginPairing(pairSecret, "dev-and", "dev-win", "nonce-2", nowMs, timeoutMs = 30_000L)
        assertEquals(SasConfirmResult.Err("pairing_expired"), sm.confirmLocal(sas, nowMs + 31_000L))
        assertEquals(MutualSasState.IDLE, sm.state)

        val sas2 = sm.beginPairing(pairSecret, "dev-and", "dev-win", "nonce-3", nowMs + 40_000L)
        assertEquals(SasConfirmResult.Ok, sm.confirmLocal(sas2, nowMs + 41_000L))
        assertEquals(SasConfirmResult.Ok, sm.confirmRemote(sas2, nowMs + 42_000L))
        assertEquals(MutualSasState.PAIRED, sm.state)

        val notice1 = sm.revoke("remote_unpair", initiatedByLocal = false, nowMs = nowMs + 50_000L)
        val notice2 = sm.revoke("second_reason", initiatedByLocal = true, nowMs = nowMs + 60_000L)
        assertEquals(MutualSasState.REVOKED, sm.state)
        assertEquals(notice1, notice2)
        assertEquals("remote_unpair", notice2.reason)
        assertFalse(notice2.initiatedByLocal)

        assertThrows(IllegalStateException::class.java) {
            sm.beginPairing(pairSecret, "dev-and", "dev-win", "nonce-4", nowMs + 70_000L)
        }
    }
}
