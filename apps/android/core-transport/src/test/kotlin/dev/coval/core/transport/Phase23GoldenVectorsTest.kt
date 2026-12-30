package dev.coval.core.transport

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.File
import java.security.GeneralSecurityException
import java.util.Base64

class Phase23GoldenVectorsTest {
    private val strictJson = Json { ignoreUnknownKeys = false }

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
    fun cvmdAndEdgeCryptoVectorsMatchProductionCodecs() {
        val root = Json.parseToJsonElement(locateGoldenVectors().readText()).jsonObject

        val cvmd = root["cvmdWire"]!!.jsonObject
        assertEquals(cvmd["magicHex"]!!.jsonPrimitive.content, CvmdWireCodec.MAGIC_BYTES.toHexLower())
        assertTrue(CvmdWireCodec.isCvmdMagic(CvmdWireCodec.MAGIC_BYTES))

        val vf = cvmd["videoFrame"]!!.jsonObject
        val flags = vf["flags"]!!.jsonPrimitive.int
        val width = vf["width"]!!.jsonPrimitive.int
        val height = vf["height"]!!.jsonPrimitive.int
        val captureUs = vf["captureMonoUs"]!!.jsonPrimitive.long
        val payload = vf["payloadHex"]!!.jsonPrimitive.content.hexToBytes()

        val encoded = CvmdWireCodec.encodeFrame(flags, width, height, captureUs, payload)
        assertEquals(
            vf["expectedHeaderHex"]!!.jsonPrimitive.content,
            encoded.copyOfRange(0, CvmdWireCodec.FRAME_HEADER_BYTES).toHexLower()
        )
        assertEquals(vf["expectedFrameHex"]!!.jsonPrimitive.content, encoded.toHexLower())

        val decoded = CvmdWireCodec.readFrame(DataInputStream(ByteArrayInputStream(encoded)))
        assertNotNull(decoded)
        assertEquals(flags, decoded!!.flags)
        assertEquals(width, decoded.width)
        assertEquals(height, decoded.height)
        assertEquals(captureUs, decoded.captureMonoUs)
        assertArrayEquals(payload, decoded.payload)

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
        val expectedBlob = sb["expectedBlobB64"]!!.jsonPrimitive.content
        val decrypted = EdgeSignalBoxClient.decryptSignalBlobB64(pairKey, expectedBlob, rvId, role)
        assertEquals(expectedPlain, decrypted)

        // Negative AAD and tampered ciphertext assertions
        assertThrows(GeneralSecurityException::class.java) {
            EdgeSignalBoxClient.decryptSignalBlobB64(pairKey, expectedBlob, rvId, "answer")
        }
        val tampered = Base64.getDecoder().decode(expectedBlob)
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0x01).toByte()
        assertThrows(GeneralSecurityException::class.java) {
            EdgeSignalBoxClient.decryptSignalBlobB64(pairKey, Base64.getEncoder().encodeToString(tampered), rvId, role)
        }

        val freshBlob = EdgeSignalBoxClient.encryptSignalBlobB64(pairKey, expectedPlain, rvId, role)
        assertEquals(expectedPlain, EdgeSignalBoxClient.decryptSignalBlobB64(pairKey, freshBlob, rvId, role))
    }

    @Test
    fun phase23ControlPayloadsDeserializeStrictProductionDtos() {
        val root = Json.parseToJsonElement(locateGoldenVectors().readText()).jsonObject
        val p = root["phase23ControlPayloads"]!!.jsonObject

        val clip = strictJson.decodeFromJsonElement<ClipboardPushPayload>(p["clipboardPush"]!!)
        assertEquals("hello coval", clip.text)
        assertEquals(7L, clip.clipSeq)
        assertEquals("peer-a", clip.sourcePeerId)

        val ack = strictJson.decodeFromJsonElement<ClipboardAckPayload>(p["clipboardAck"]!!)
        assertTrue(ack.applied)
        assertEquals(7L, ack.clipSeq)

        val notif = strictJson.decodeFromJsonElement<NotificationEventPayload>(p["notificationEvent"]!!)
        assertEquals("posted", notif.action)
        assertTrue(notif.canReply)

        val notifAct = strictJson.decodeFromJsonElement<NotificationActionPayload>(p["notificationAction"]!!)
        assertEquals("reply", notifAct.action)
        assertEquals("On my way", notifAct.replyText)

        val listReq = strictJson.decodeFromJsonElement<VfsListRequestPayload>(p["vfsListRequest"]!!)
        assertEquals("/DCIM", listReq.path)
        assertEquals(256, listReq.limit)

        val statRes = strictJson.decodeFromJsonElement<VfsStatResultPayload>(p["vfsStatResult"]!!)
        assertEquals(1048576L, statRes.sizeBytes)
        assertTrue(statRes.exists)

        val commit = strictJson.decodeFromJsonElement<ImeCommitPayload>(p["imeCommit"]!!)
        assertEquals("你好Coval", commit.text)

        val key = strictJson.decodeFromJsonElement<ImeKeyPayload>(p["imeKey"]!!)
        assertEquals("enter", key.key)
        assertEquals(listOf("ctrl"), key.mods)

        val action = strictJson.decodeFromJsonElement<ImeActionPayload>(p["imeAction"]!!)
        assertEquals("paste", action.action)
        assertEquals(7L, action.waitClipSeq)

        val state = strictJson.decodeFromJsonElement<ImeStatePayload>(p["imeState"]!!)
        assertTrue(state.focused)
        assertTrue(state.hideSoftInput)

        // Negative contract checks: missing required field and wrong field type must fail fast
        assertThrows(SerializationException::class.java) {
            strictJson.decodeFromString<ClipboardPushPayload>("""{"text":"x","isSensitive":false}""")
        }
        assertThrows(SerializationException::class.java) {
            strictJson.decodeFromString<ImeCommitPayload>("""{"castSessionId":"cast-42","inputSeq":"not-a-long","text":"hi"}""")
        }
    }
}
