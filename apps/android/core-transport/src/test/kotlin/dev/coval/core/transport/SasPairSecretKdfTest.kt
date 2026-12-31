package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SasPairSecretKdfTest {
    @Test
    fun initiatorAndResponderDeriveIdentical64HexPairSecret() {
        val fpInit = ByteArray(32) { (it + 1).toByte() }
        val fpResp = ByteArray(32) { (0x80 + it).toByte() }
        val nonceInit = ByteArray(32) { (0x10 + it).toByte() }
        val nonceResp = ByteArray(32) { (0x40 + it).toByte() }

        val initiator = SasPairingInitiator(fpInit, fpResp, nonceInit)
        val responder = SasPairingResponder(fpInit, fpResp, nonceResp)

        val respNonceHex = responder.onInitiatorCommit(initiator.commitHex)
        val initNonceHex = initiator.onResponderNonce(respNonceHex)
        val result = responder.verifyRevealAndDerive(initNonceHex)

        assertTrue(result.isSuccess)
        assertEquals(initiator.derivedSasCode, result.getOrThrow())
        assertNotNull(initiator.derivedPairSecretHex)
        assertEquals(64, initiator.derivedPairSecretHex!!.length)
        assertEquals(initiator.derivedPairSecretHex, responder.derivedPairSecretHex)

        val direct = SasPairSecretKdf.derivePairSecretHex(fpInit, fpResp, nonceInit, nonceResp)
        assertEquals(direct, initiator.derivedPairSecretHex)

        val swapped = SasPairSecretKdf.derivePairSecretHex(fpResp, fpInit, nonceInit, nonceResp)
        assertNotEquals(direct, swapped)
    }
}
