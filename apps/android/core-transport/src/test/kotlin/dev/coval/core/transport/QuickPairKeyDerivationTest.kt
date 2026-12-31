package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.fail
import org.junit.Test

class QuickPairKeyDerivationTest {
    private val reqId = "0123456789abcdef0123456789abcdef"
    private val callerId = "a".repeat(64)
    private val targetId = "b".repeat(64)
    private val callerPub = "A".repeat(43)
    private val responderPub = "B".repeat(43)
    private val kemCt = "C".repeat(64)

    // Cross-platform golden vectors verified identically on Windows QuickPairKeyDerivationTests.
    private val goldenX25519Hex = "02ef7a951aaffc37b3f56d38f04c8e2fe7e2ee7bb87fd1ff0ce5469f26ff99de"
    private val goldenHybridHex = "0a0eefa2bea4271e65b60563e68dd95461f9649934b3229532df4aca155a4a00"

    private fun seqBytes(start: Int): ByteArray = ByteArray(32) { i -> (start + i).toByte() }

    @Test
    fun derivePairSecretHexX25519MatchesGoldenVectorAndIsRoleBound() {
        val classical = seqBytes(1)
        val input = QuickPairTranscriptInput(
            reqId, callerId, targetId, QuickPairKeyDerivation.ALG_X25519, callerPub, responderPub,
        )

        val hex1 = QuickPairKeyDerivation.derivePairSecretHex(input, classical)
        val hex2 = QuickPairKeyDerivation.derivePairSecretHex(input.copy(requestId = reqId.uppercase()), classical)
        val swapped = QuickPairKeyDerivation.derivePairSecretHex(
            input.copy(callerDeviceId = targetId, targetDeviceId = callerId),
            classical,
        )

        assertEquals(goldenX25519Hex, hex1)
        assertEquals(hex1, hex2)
        assertNotEquals(hex1, swapped)
    }

    @Test
    fun derivePairSecretHexHybridMlKem768MatchesGoldenVectorAndBindsCiphertext() {
        val classical = seqBytes(1)
        val pqc = seqBytes(0x41)
        val input = QuickPairTranscriptInput(
            reqId, callerId, targetId, QuickPairKeyDerivation.ALG_X25519_ML_KEM_768, callerPub, responderPub, kemCt,
        )

        val hexHybrid = QuickPairKeyDerivation.derivePairSecretHex(input, classical, pqc)
        val hexDiffCt = QuickPairKeyDerivation.derivePairSecretHex(
            input.copy(kemCiphertextB64 = "D".repeat(64)),
            classical,
            pqc,
        )

        assertEquals(goldenHybridHex, hexHybrid)
        assertNotEquals(hexHybrid, hexDiffCt)
        assertNotEquals(goldenX25519Hex, hexHybrid)
    }

    @Test
    fun rejectsInvalidInputsSelfPairAndAlgMismatches() {
        val classical = seqBytes(1)
        val pqc = seqBytes(0x41)

        assertThrowsIAE {
            QuickPairKeyDerivation.derivePairSecretHex(
                QuickPairTranscriptInput("short", callerId, targetId, QuickPairKeyDerivation.ALG_X25519, callerPub, responderPub),
                classical,
            )
        }
        assertThrowsIAE {
            QuickPairKeyDerivation.derivePairSecretHex(
                QuickPairTranscriptInput(reqId, callerId, callerId, QuickPairKeyDerivation.ALG_X25519, callerPub, responderPub),
                classical,
            )
        }
        assertThrowsIAE {
            QuickPairKeyDerivation.derivePairSecretHex(
                QuickPairTranscriptInput(reqId, callerId, targetId, "P256", callerPub, responderPub),
                classical,
            )
        }
        assertThrowsIAE {
            QuickPairKeyDerivation.derivePairSecretHex(
                QuickPairTranscriptInput(reqId, callerId, targetId, QuickPairKeyDerivation.ALG_X25519, "$callerPub==", responderPub),
                classical,
            )
        }
        assertThrowsIAE {
            QuickPairKeyDerivation.derivePairSecretHex(
                QuickPairTranscriptInput(reqId, callerId, targetId, QuickPairKeyDerivation.ALG_X25519, callerPub, responderPub, kemCt),
                classical,
            )
        }
        assertThrowsIAE {
            QuickPairKeyDerivation.derivePairSecretHex(
                QuickPairTranscriptInput(reqId, callerId, targetId, QuickPairKeyDerivation.ALG_X25519_ML_KEM_768, callerPub, responderPub, null),
                classical,
                pqc,
            )
        }
        assertThrowsIAE {
            QuickPairKeyDerivation.derivePairSecretHex(
                QuickPairTranscriptInput(reqId, callerId, targetId, QuickPairKeyDerivation.ALG_X25519, callerPub, responderPub),
                ByteArray(32),
            )
        }
    }

    private fun assertThrowsIAE(block: () -> Unit) {
        try {
            block()
            fail("Expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }
}
