package dev.coval.core.transport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

class Phase23GoldenVectorsTest {
    private fun locateGoldenVectors(): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (dir != null) {
            val candidate = File(dir, "spec/test-vectors/golden-vectors.json")
            if (candidate.isFile) return candidate
            dir = dir.parentFile
        }
        error("Could not locate spec/test-vectors/golden-vectors.json")
    }

    private fun String.hexToBytes(): ByteArray =
        chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(it) }

    @Test
    fun cvdtWireVectorsMatchExactly() {
        val root = Json.parseToJsonElement(locateGoldenVectors().readText()).jsonObject
        val cvdt = root["cvdtWire"]!!.jsonObject

        val fpA = cvdt["fpAHex"]!!.jsonPrimitive.content.hexToBytes()
        val fpB = cvdt["fpBHex"]!!.jsonPrimitive.content.hexToBytes()
        val salt = cvdt["sessionSalt"]!!.jsonPrimitive.content

        val creds = CvdtProtocol.deriveSessionCredentials(fpA, fpB, salt)
        val reversed = CvdtProtocol.deriveSessionCredentials(fpB, fpA, salt)
        assertEquals(cvdt["expectedSessionId16Hex"]!!.jsonPrimitive.content, creds.sessionId16.toHexLower())
        assertEquals(cvdt["expectedPoolToken32Hex"]!!.jsonPrimitive.content, creds.poolToken32.toHexLower())
        assertArrayEquals(creds.sessionId16, reversed.sessionId16)
        assertArrayEquals(creds.poolToken32, reversed.poolToken32)

        val handshake = CvdtProtocol.buildHandshake(creds)
        assertTrue(CvdtProtocol.isCvdtMagic(handshake))
        assertEquals(cvdt["expectedHandshakeHex"]!!.jsonPrimitive.content, handshake.toHexLower())

        val rr = cvdt["readReq"]!!.jsonObject
        val readBytes = CvdtProtocol.buildReadReq(
            streamId = rr["streamId"]!!.jsonPrimitive.int,
            priority = rr["priority"]!!.jsonPrimitive.int,
            offset = rr["offset"]!!.jsonPrimitive.long,
            length = rr["length"]!!.jsonPrimitive.int,
            posixPath = rr["posixPath"]!!.jsonPrimitive.content
        )
        assertEquals(rr["expectedHex"]!!.jsonPrimitive.content, readBytes.toHexLower())

        val cr = cvdt["cancelReq"]!!.jsonObject
        assertEquals(
            cr["expectedHex"]!!.jsonPrimitive.content,
            CvdtProtocol.buildCancelReq(cr["streamId"]!!.jsonPrimitive.int).toHexLower()
        )

        val wr = cvdt["writeReq"]!!.jsonObject
        val writeBytes = CvdtProtocol.buildWriteReq(
            streamId = wr["streamId"]!!.jsonPrimitive.int,
            flags = wr["flags"]!!.jsonPrimitive.int,
            offset = wr["offset"]!!.jsonPrimitive.long,
            posixPath = wr["posixPath"]!!.jsonPrimitive.content,
            data = wr["dataHex"]!!.jsonPrimitive.content.hexToBytes()
        )
        assertEquals(wr["expectedHex"]!!.jsonPrimitive.content, writeBytes.toHexLower())

        val tr = cvdt["truncateReq"]!!.jsonObject
        val truncBytes = CvdtProtocol.buildTruncateReq(
            streamId = tr["streamId"]!!.jsonPrimitive.int,
            newSize = tr["newSize"]!!.jsonPrimitive.long,
            posixPath = tr["posixPath"]!!.jsonPrimitive.content
        )
        assertEquals(tr["expectedHex"]!!.jsonPrimitive.content, truncBytes.toHexLower())

        val fc = cvdt["flushCloseReq"]!!.jsonObject
        val flushBytes = CvdtProtocol.buildFlushCloseReq(
            streamId = fc["streamId"]!!.jsonPrimitive.int,
            posixPath = fc["posixPath"]!!.jsonPrimitive.content
        )
        assertEquals(fc["expectedHex"]!!.jsonPrimitive.content, flushBytes.toHexLower())
    }

    @Test
    fun cvmdAndEdgeCryptoVectorsMatchExactly() {
        val root = Json.parseToJsonElement(locateGoldenVectors().readText()).jsonObject

        val cvmd = root["cvmdWire"]!!.jsonObject
        assertEquals("43564d44", cvmd["magicHex"]!!.jsonPrimitive.content)
        val vf = cvmd["videoFrame"]!!.jsonObject
        val payload = vf["payloadHex"]!!.jsonPrimitive.content.hexToBytes()
        val hdr = ByteBuffer.allocate(17).order(ByteOrder.BIG_ENDIAN)
            .putInt(payload.size)
            .put(vf["flags"]!!.jsonPrimitive.int.toByte())
            .putShort(vf["width"]!!.jsonPrimitive.int.toShort())
            .putShort(vf["height"]!!.jsonPrimitive.int.toShort())
            .putLong(vf["captureMonoUs"]!!.jsonPrimitive.long)
            .array()
        assertEquals(vf["expectedHeaderHex"]!!.jsonPrimitive.content, hdr.toHexLower())
        assertEquals(vf["expectedFrameHex"]!!.jsonPrimitive.content, (hdr + payload).toHexLower())

        val edge = root["edgeCrypto"]!!.jsonObject
        val pairKey = edge["pairKeyHex"]!!.jsonPrimitive.content.hexToBytes()
        val unixSec = edge["unixTimeSeconds"]!!.jsonPrimitive.long
        val bucket = EdgeSignalBoxClient.computeTimeBucket(unixSec)
        assertEquals(edge["expectedTimeBucket"]!!.jsonPrimitive.long, bucket)

        val rvId = EdgeSignalBoxClient.deriveRendezvousId(pairKey, bucket)
        assertEquals(edge["expectedRendezvousId"]!!.jsonPrimitive.content, rvId)

        val proof = EdgeDoorbellClient.computeCallerProofHex(
            callerAuthPubHashHex = edge["callerAuthPubHashHex"]!!.jsonPrimitive.content,
            targetDeviceIdHex = edge["targetDeviceIdHex"]!!.jsonPrimitive.content,
            timestampMs = edge["timestampMs"]!!.jsonPrimitive.long,
            nonceHex = edge["nonceHex"]!!.jsonPrimitive.content
        )
        assertEquals(edge["expectedCallerProofHex"]!!.jsonPrimitive.content, proof)

        val sb = edge["signalBox"]!!.jsonObject
        val role = sb["role"]!!.jsonPrimitive.content
        val expectedPlain = sb["plaintextJson"]!!.jsonPrimitive.content
        val decrypted = EdgeSignalBoxClient.decryptSignalBlobB64(
            pairKey32 = pairKey,
            blobB64 = sb["expectedBlobB64"]!!.jsonPrimitive.content,
            rendezvousId = rvId,
            role = role
        )
        assertEquals(expectedPlain, decrypted)

        val freshBlob = EdgeSignalBoxClient.encryptSignalBlobB64(pairKey, expectedPlain, rvId, role)
        assertEquals(expectedPlain, EdgeSignalBoxClient.decryptSignalBlobB64(pairKey, freshBlob, rvId, role))
    }

    @Test
    fun phase23ControlPayloadsSchemaFieldsMatchCanonicalVectors() {
        val root = Json.parseToJsonElement(locateGoldenVectors().readText()).jsonObject
        val p = root["phase23ControlPayloads"]!!.jsonObject

        assertEquals("hello coval", p["clipboardPush"]!!.jsonObject["text"]!!.jsonPrimitive.content)
        assertTrue(p["clipboardAck"]!!.jsonObject["applied"]!!.jsonPrimitive.boolean)
        assertEquals("posted", p["notificationEvent"]!!.jsonObject["action"]!!.jsonPrimitive.content)
        assertEquals("reply", p["notificationAction"]!!.jsonObject["action"]!!.jsonPrimitive.content)
        assertEquals("/DCIM", p["vfsListRequest"]!!.jsonObject["path"]!!.jsonPrimitive.content)
        assertEquals(1048576L, p["vfsStatResult"]!!.jsonObject["sizeBytes"]!!.jsonPrimitive.long)
        assertEquals("vcam_start", p["rtcSignal"]!!.jsonObject["kind"]!!.jsonPrimitive.content)
        assertEquals(99L, p["inputEvent"]!!.jsonObject["seq"]!!.jsonPrimitive.long)
        assertEquals("你好Coval", p["imeCommit"]!!.jsonObject["text"]!!.jsonPrimitive.content)
        assertEquals("ctrl", p["imeKey"]!!.jsonObject["mods"]!!.jsonArray[0].jsonPrimitive.content)
        assertEquals("paste", p["imeAction"]!!.jsonObject["action"]!!.jsonPrimitive.content)
        assertTrue(p["imeState"]!!.jsonObject["hideSoftInput"]!!.jsonPrimitive.boolean)
    }
}
