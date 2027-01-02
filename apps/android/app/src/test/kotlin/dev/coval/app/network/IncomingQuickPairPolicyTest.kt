package dev.coval.app.network

import dev.coval.core.transport.EdgeQuickPairItem
import dev.coval.core.transport.QuickPairIncomingPrompt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IncomingQuickPairPolicyTest {
    private fun makePrompt(
        requestId: String = "req-1",
        callerId: String = "abcdef1234567890",
        callerName: String = "Surface Laptop",
        requiresRePair: Boolean = false,
    ): QuickPairIncomingPrompt = QuickPairIncomingPrompt(
        requestId = requestId,
        callerDeviceId = callerId,
        callerDisplayName = callerName,
        alg = "X25519MLKEM768",
        isHybridPqc = true,
        remainingMs = 120_000L,
        requiresRePairConfirmation = requiresRePair,
        rawItem = EdgeQuickPairItem(
            requestId = requestId,
            callerDeviceId = callerId,
            targetDeviceId = "target-1",
            alg = "X25519MLKEM768",
            status = "pending",
            createdAtMs = 1_000L,
            expiresAtMs = 181_000L,
            callerLabel = callerName,
        ),
    )

    @Test
    fun shouldPostNotification_onlyWhenBackgroundedPermittedAndNotDuplicate() {
        assertTrue(IncomingQuickPairPolicy.shouldPostNotification(false, true, "req-1", null))
        assertTrue(IncomingQuickPairPolicy.shouldPostNotification(false, true, "req-2", "req-1"))
        assertFalse(IncomingQuickPairPolicy.shouldPostNotification(true, true, "req-1", null))
        assertFalse(IncomingQuickPairPolicy.shouldPostNotification(false, false, "req-1", null))
        assertFalse(IncomingQuickPairPolicy.shouldPostNotification(false, true, "req-1", "req-1"))
        assertFalse(IncomingQuickPairPolicy.shouldPostNotification(false, true, "   ", null))
    }

    @Test
    fun buildNotice_usesCleanChineseCopyWithoutProtocolJargon() {
        val initial = IncomingQuickPairPolicy.buildNotice(makePrompt("req-1", callerName = "ThinkPad X1"))
        assertEquals("同账号快捷配对请求", initial.title)
        assertTrue(initial.body.contains("ThinkPad X1"))
        assertFalse(initial.body.contains("MLKEM", ignoreCase = true))
        assertFalse(initial.body.contains("X25519", ignoreCase = true))

        val rePair = IncomingQuickPairPolicy.buildNotice(
            makePrompt("req-2", callerId = "1122334455667788", callerName = "  ", requiresRePair = true),
        )
        assertEquals("同账号重新配对请求", rePair.title)
        assertTrue(rePair.body.contains("11223344"))
    }
}
