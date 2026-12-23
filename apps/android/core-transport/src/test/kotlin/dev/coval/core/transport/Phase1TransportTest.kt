package dev.coval.core.transport

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.security.SecureRandom

class Phase1TransportTest {
    @Test
    fun controlFrameAndDataChunkStreamRoundTrip() {
        val out = ByteArrayOutputStream()
        val json = """{"v":5,"id":"msg-00000001","monoMs":100,"type":"ping","payload":{}}"""
        ControlFrameCodec.writeFrame(out, json)
        val decoded = ControlFrameCodec.readFrameOrNull(ByteArrayInputStream(out.toByteArray()))
        assertEquals(json, decoded)

        val chunkOut = ByteArrayOutputStream()
        val payload = "android-chunk".toByteArray(StandardCharsets.UTF_8)
        val hdr = DataChunkHeader(9u, 2048uL, ChunkPriority.HIGH, ChunkFlags.FIN, payload.size.toUInt())
        DataChunkStreamCodec.writeChunk(chunkOut, hdr, payload)
        val readBack = DataChunkStreamCodec.readChunkOrNull(ByteArrayInputStream(chunkOut.toByteArray()))
        assertNotNull(readBack)
        assertEquals(hdr, readBack!!.first)
        assertArrayEquals(payload, readBack.second)
    }

    @Test
    fun sasCommitRevealAndQrAntiReflectionWork() {
        val fpInit = ByteArray(32) { 0x11 }
        val fpResp = ByteArray(32) { 0x22 }
        val init = SasPairingInitiator(fpInit, fpResp)
        val resp = SasPairingResponder(fpInit, fpResp)

        val respNonce = resp.onInitiatorCommit(init.commitHex)
        val revealNonce = init.onResponderNonce(respNonce)
        val derived = resp.verifyRevealAndDerive(revealNonce)
        assertTrue(derived.isSuccess)
        assertEquals(init.derivedSasCode, derived.getOrThrow())

        // Tampered reveal must fail with ERR_SAS_COMMIT_MISMATCH
        val tampered = ByteArray(32) { 0x7F }.joinToString("") { "%02x".format(it) }
        val bad = resp.verifyRevealAndDerive(tampered)
        assertTrue(bad.isFailure)

        val kQr = ByteArray(32) { 0x33 }
        val nonce32 = ByteArray(32) { 0x66 }
        val scannerTag = SasAndQrCrypto.computeQrScannerHmac(kQr, fpInit, fpResp, nonce32)
        val hostTag = SasAndQrCrypto.computeQrHostHmac(kQr, fpInit, fpResp, nonce32)
        assertTrue(QrPairingVerifier.verifyScannerTag(kQr, fpInit, fpResp, nonce32, scannerTag))
        assertTrue(QrPairingVerifier.verifyHostTag(kQr, fpInit, fpResp, nonce32, hostTag))
        assertFalse(QrPairingVerifier.verifyHostTag(kQr, fpInit, fpResp, nonce32, scannerTag))

        val uri = QrPairingVerifier.encodeUriJson("""{"v":5}""")
        assertEquals("""{"v":5}""", QrPairingVerifier.decodeUriJson(uri))
    }

    @Test
    fun doorbellCryptoRoundTrip() {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val aad = "peer-android-1".toByteArray(StandardCharsets.UTF_8)
        val plain = """{"wake":"manual"}""".toByteArray(StandardCharsets.UTF_8)
        val blob = DoorbellCrypto.encryptDoorbell(key, plain, aad)
        assertArrayEquals(plain, DoorbellCrypto.decryptDoorbell(key, blob, aad))
        assertEquals(64, DoorbellCrypto.deriveRendezvousId(key, 42L).length)
    }
}
