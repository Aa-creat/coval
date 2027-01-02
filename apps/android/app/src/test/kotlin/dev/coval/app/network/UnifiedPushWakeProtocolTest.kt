package dev.coval.app.network

import dev.coval.core.transport.DoorbellCrypto
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class UnifiedPushWakeProtocolTest {
    private val https = "https" + "://"
    private val http = "http" + "://"

    @Test
    fun `isValidHttpsPushEndpoint accepts public HTTPS URLs and blocks SSRF targets`() {
        assertTrue(UnifiedPushProtocol.isValidHttpsPushEndpoint("${https}push.coval.test/up_topic_1"))
        assertTrue(UnifiedPushProtocol.isValidHttpsPushEndpoint("${https}push.relay.test/apps/uppush/push/xyz?up=1"))

        val rejected = listOf(
            "",
            "   ",
            "${http}push.coval.test/insecure",
            "${https}localhost/up",
            "${https}sub.localhost/up",
            "${https}127.0.0.1/up",
            "${https}169.254.169.254/latest/meta-data",
            "${https}10.0.0.1/up",
            "${https}192.168.1.1/up",
            "${https}[::1]/up",
            "${https}user:pass@push.coval.test/up",
            "${https}printer.local/up",
            "${https}meta.internal/up",
            "${https}intranet/up",
            "${https}push.coval.test/" + "a".repeat(520),
        )
        for (bad in rejected) {
            assertFalse("Expected rejection for $bad", UnifiedPushProtocol.isValidHttpsPushEndpoint(bad))
        }
    }

    @Test
    fun `parseIncomingWakeMessage parses valid WakeGateDO JSON and rejects malformed or wrong type`() {
        val peerHex = "a".repeat(64)
        val validJson = """{"type":"coval_wake_v5","e2eeDoorbellB64":"AQIDBA==","tsMs":"1735600000000"}"""
        val parsed = UnifiedPushProtocol.parseIncomingWakeMessage(validJson.toByteArray(StandardCharsets.UTF_8))
        assertNotNull(parsed)
        assertEquals("AQIDBA==", parsed!!.e2eeDoorbellB64)
        assertNull(parsed.peerDeviceId)
        assertEquals(1735600000000L, parsed.tsMs)

        val withPeerJson = """{"type":"coval_wake_v5","e2eeDoorbellB64":"AQIDBA==","peerDeviceId":"${peerHex.uppercase()}"}"""
        val parsedWithPeer = UnifiedPushProtocol.parseIncomingWakeMessage(withPeerJson.toByteArray(StandardCharsets.UTF_8))
        assertNotNull(parsedWithPeer)
        assertEquals(peerHex, parsedWithPeer!!.peerDeviceId)

        assertNull(UnifiedPushProtocol.parseIncomingWakeMessage("""{"type":"other","e2eeDoorbellB64":"AQIDBA=="}""".toByteArray()))
        assertNull(UnifiedPushProtocol.parseIncomingWakeMessage("""{"type":"coval_wake_v5","e2eeDoorbellB64":""}""".toByteArray()))
        assertNull(UnifiedPushProtocol.parseIncomingWakeMessage("""{"type":"coval_wake_v5","e2eeDoorbellB64":"not valid b64!"}""".toByteArray()))
        assertNull(UnifiedPushProtocol.parseIncomingWakeMessage("not-json".toByteArray()))
        assertNull(UnifiedPushProtocol.parseIncomingWakeMessage(ByteArray(UnifiedPushProtocol.MAX_MESSAGE_BYTES + 1)))
    }

    @Test
    fun `matchAndDecryptDoorbell matches trusted peer without metadata and rejects tampered blobs`() {
        val localId = "1".repeat(64)
        val peerA = "a".repeat(64)
        val peerB = "b".repeat(64)
        val keyA = ByteArray(32) { (it + 1).toByte() }
        val keyB = ByteArray(32) { (it + 41).toByte() }

        val nowMs = 1_735_600_000_000L
        val plaintext = "wake|$nowMs".toByteArray(StandardCharsets.UTF_8)
        val encrypted = DoorbellCrypto.encryptDoorbell(
            pairKey32 = keyB,
            plaintext = plaintext,
            aad = localId.toByteArray(StandardCharsets.UTF_8),
        )
        val b64 = Base64.getEncoder().encodeToString(encrypted)

        // Zero-metadata trial decryption finds peerB among multiple trusted peers.
        val matched = UnifiedPushProtocol.matchAndDecryptDoorbell(
            localDeviceId = localId,
            e2eeDoorbellB64 = b64,
            candidatePeerKeys = mapOf(peerA to keyA, peerB to keyB),
            explicitPeerId = null,
        )
        assertNotNull(matched)
        assertEquals(peerB, matched!!.peerDeviceId)
        assertEquals("wake|$nowMs", matched.decryptedUtf8)

        // Explicit wrong peerId rejects even though peerB's key is in the map.
        val wrongExplicit = UnifiedPushProtocol.matchAndDecryptDoorbell(
            localDeviceId = localId,
            e2eeDoorbellB64 = b64,
            candidatePeerKeys = mapOf(peerA to keyA, peerB to keyB),
            explicitPeerId = peerA,
        )
        assertNull(wrongExplicit)

        // Wrong localDeviceId (AAD mismatch) rejects.
        val wrongLocal = UnifiedPushProtocol.matchAndDecryptDoorbell(
            localDeviceId = "2".repeat(64),
            e2eeDoorbellB64 = b64,
            candidatePeerKeys = mapOf(peerA to keyA, peerB to keyB),
        )
        assertNull(wrongLocal)

        // Tampered ciphertext rejects.
        val tampered = encrypted.copyOf()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0xFF).toByte()
        val tamperedRes = UnifiedPushProtocol.matchAndDecryptDoorbell(
            localDeviceId = localId,
            e2eeDoorbellB64 = Base64.getEncoder().encodeToString(tampered),
            candidatePeerKeys = mapOf(peerA to keyA, peerB to keyB),
        )
        assertNull(tamperedRes)
    }

    @Test
    fun `CovalWakeDoorbellReceiver enforces freshness skew window and replay rejection`() {
        val nowWall = 1_735_600_100_000L
        val nowMono = 50_000L
        val freshKey = "unifiedpush-fresh-key-1"

        assertTrue(
            CovalWakeDoorbellReceiver.verifyFreshnessAndRecordReplay(
                payloadKey = freshKey,
                decryptedUtf8 = "wake|$nowWall",
                nowWallMs = nowWall,
                nowMonoMs = nowMono,
            ),
        )
        // Immediate replay of the same payload must be rejected.
        assertFalse(
            CovalWakeDoorbellReceiver.verifyFreshnessAndRecordReplay(
                payloadKey = freshKey,
                decryptedUtf8 = "wake|$nowWall",
                nowWallMs = nowWall + 1_000L,
                nowMonoMs = nowMono + 1_000L,
            ),
        )
        // Stale timestamp (> 5 min skew) must be rejected.
        assertFalse(
            CovalWakeDoorbellReceiver.verifyFreshnessAndRecordReplay(
                payloadKey = "unifiedpush-stale-key",
                decryptedUtf8 = "wake|${nowWall - 400_000L}",
                nowWallMs = nowWall,
                nowMonoMs = nowMono + 2_000L,
            ),
        )
    }
}
