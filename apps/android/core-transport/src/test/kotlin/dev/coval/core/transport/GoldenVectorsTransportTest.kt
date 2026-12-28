package dev.coval.core.transport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class GoldenVectorsTransportTest {
    private fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(it) }
    private fun String.hexToBytes(): ByteArray =
        chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun locateGoldenVectors(): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".")
        while (dir != null) {
            val candidate = File(dir, "spec/test-vectors/golden-vectors.json")
            if (candidate.isFile) return candidate
            dir = dir.parentFile
        }
        error("Could not locate spec/test-vectors/golden-vectors.json")
    }

    @Test
    fun sasQrAndBinaryFramingMatchGoldenVectors() {
        val root = Json.parseToJsonElement(locateGoldenVectors().readText()).jsonObject
        assertEquals(5, root["version"]!!.jsonPrimitive.int)

        val sas = root["sasCommitReveal"]!!.jsonObject
        val fpInit = sas["fpInitiatorHex"]!!.jsonPrimitive.content.hexToBytes()
        val fpResp = sas["fpResponderHex"]!!.jsonPrimitive.content.hexToBytes()
        val nInit = sas["nonceInitiatorHex"]!!.jsonPrimitive.content.hexToBytes()
        val nResp = sas["nonceResponderHex"]!!.jsonPrimitive.content.hexToBytes()

        val commit = SasAndQrCrypto.computeSasCommit(fpInit, fpResp, nInit)
        assertEquals(sas["expectedCommitHex"]!!.jsonPrimitive.content, commit.toHexLower())
        assertTrue(SasAndQrCrypto.verifySasCommit(commit, fpInit, fpResp, nInit))
        assertEquals(
            sas["expectedSasCode"]!!.jsonPrimitive.content,
            SasAndQrCrypto.deriveSixDigitSas(fpInit, fpResp, nInit, nResp)
        )

        val qr = root["qrDirectionalHmac"]!!.jsonObject
        val kQr = qr["kQrHex"]!!.jsonPrimitive.content.hexToBytes()
        val fpScanner = qr["fpScannerHex"]!!.jsonPrimitive.content.hexToBytes()
        val fpHost = qr["fpHostHex"]!!.jsonPrimitive.content.hexToBytes()
        val sessionNonce = qr["sessionNonceHex"]!!.jsonPrimitive.content.hexToBytes()

        val scannerTag = SasAndQrCrypto.computeQrScannerHmac(kQr, fpScanner, fpHost, sessionNonce).toHexLower()
        val hostTag = SasAndQrCrypto.computeQrHostHmac(kQr, fpScanner, fpHost, sessionNonce).toHexLower()
        assertEquals(qr["expectedScannerTagHex"]!!.jsonPrimitive.content, scannerTag)
        assertEquals(qr["expectedHostTagHex"]!!.jsonPrimitive.content, hostTag)
        assertNotEquals(scannerTag, hostTag)

        val gb = root["gboardBridgeSas"]!!.jsonObject
        assertEquals(
            gb["expectedSas4Digits"]!!.jsonPrimitive.content,
            SasAndQrCrypto.computeGboardBridgeSas4Digits(
                gb["clientNonceHex"]!!.jsonPrimitive.content.hexToBytes(),
                gb["hostNonceHex"]!!.jsonPrimitive.content.hexToBytes(),
                gb["covalCertSha256"]!!.jsonPrimitive.content
            )
        )

        val framing = root["binaryFraming"]!!.jsonObject
        val dc = framing["dataChunkHeader"]!!.jsonObject
        val chunk = DataChunkHeader(
            streamId = dc["streamId"]!!.jsonPrimitive.long.toUInt(),
            offset = dc["offset"]!!.jsonPrimitive.long.toULong(),
            priority = dc["priority"]!!.jsonPrimitive.int.toUShort(),
            flags = dc["flags"]!!.jsonPrimitive.int.toUShort(),
            payloadLen = dc["payloadLen"]!!.jsonPrimitive.long.toUInt()
        )
        val chunkBytes = chunk.encode()
        assertEquals(dc["expectedHeaderHex"]!!.jsonPrimitive.content, chunkBytes.toHexLower())
        assertEquals(chunk, DataChunkHeader.decode(chunkBytes))

        val mf = framing["mediaFragmentHeader"]!!.jsonObject
        val media = MediaFragmentHeader(
            streamEpoch = mf["streamEpoch"]!!.jsonPrimitive.int.toUByte(),
            frameId = mf["frameId"]!!.jsonPrimitive.long.toUInt(),
            fragIdx = mf["fragIdx"]!!.jsonPrimitive.int.toUShort(),
            fragTotal = mf["fragTotal"]!!.jsonPrimitive.int.toUShort(),
            flags = mf["flags"]!!.jsonPrimitive.int.toUByte(),
            captureMonoUs = mf["captureMonoUs"]!!.jsonPrimitive.long
        )
        val mediaBytes = media.encode()
        assertEquals(mf["expectedHeaderHex"]!!.jsonPrimitive.content, mediaBytes.toHexLower())
        assertEquals(media, MediaFragmentHeader.decode(mediaBytes))
    }
}
