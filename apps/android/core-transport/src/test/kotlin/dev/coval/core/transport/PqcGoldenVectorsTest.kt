package dev.coval.core.transport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class PqcGoldenVectorsTest {
    private fun locateVectors(): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (dir != null) {
            val candidate = File(dir, "spec/test-vectors/pqc-golden-vectors.json")
            if (candidate.isFile) return candidate
            dir = dir.parentFile
        }
        error("Could not locate spec/test-vectors/pqc-golden-vectors.json")
    }

    private fun String.hexToBytes(): ByteArray {
        require(length % 2 == 0) { "Hex string must have even length." }
        return if (isEmpty()) ByteArray(0) else chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    }

    private fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(it) }

    @Test
    fun hybridKemCombinerVectorsMatchExactly() {
        val root = Json.parseToJsonElement(locateVectors().readText()).jsonObject
        val vectors = root["hybridKemCombiner"]!!.jsonArray
        assertEquals(4, vectors.size)

        for (el in vectors) {
            val v = el.jsonObject
            val suite = v["suite"]!!.jsonPrimitive.content
            val classical = v["classicalSharedSecretHex"]!!.jsonPrimitive.content.hexToBytes()
            val pqc = v["pqcSharedSecretHex"]!!.jsonPrimitive.content.hexToBytes()
            val transcript = v["transcriptContextUtf8"]!!.jsonPrimitive.content.toByteArray(Charsets.UTF_8)
            val outLen = v["outputLength"]!!.jsonPrimitive.int

            val combined = HybridKemCombiner.combine(suite, classical, pqc, transcript, outLen)
            assertEquals(v["expectedCombinedHex"]!!.jsonPrimitive.content, combined.toHexLower())
        }
    }

    @Test
    fun hybridKemNegotiatorVectorsMatchExactly() {
        val root = Json.parseToJsonElement(locateVectors().readText()).jsonObject
        val vectors = root["hybridKemNegotiator"]!!.jsonArray
        assertEquals(4, vectors.size)

        for (el in vectors) {
            val v = el.jsonObject
            val local = v["localSupported"]!!.jsonArray.map { it.jsonPrimitive.content }
            val remote = v["remoteSupported"]!!.jsonArray.map { it.jsonPrimitive.content }
            val expectedEl = v["expected"]!!
            val expected = if (expectedEl is JsonNull) null else expectedEl.jsonPrimitive.content

            assertEquals(expected, HybridKemNegotiator.negotiate(local, remote))
        }
    }

    @Test
    fun identityRotationGoldenVectorMatchesExactly() {
        val root = Json.parseToJsonElement(locateVectors().readText()).jsonObject
        val v = root["identityRotation"]!!.jsonObject

        val oldSpki = v["oldSpkiHex"]!!.jsonPrimitive.content.hexToBytes()
        val newSpki = v["newSpkiHex"]!!.jsonPrimitive.content.hexToBytes()

        val oldId = IdentityRotationCodec.computeDeviceId(oldSpki)
        val newId = IdentityRotationCodec.computeDeviceId(newSpki)
        val newSpkiB64 = IdentityRotationCodec.encodeBase64Url(newSpki)

        assertEquals(v["expectedOldDeviceId"]!!.jsonPrimitive.content, oldId)
        assertEquals(v["expectedNewDeviceId"]!!.jsonPrimitive.content, newId)
        assertEquals(v["expectedNewSpkiBase64Url"]!!.jsonPrimitive.content, newSpkiB64)

        val oldAlg = v["oldAlg"]!!.jsonPrimitive.content
        val newAlg = v["newAlg"]!!.jsonPrimitive.content
        val issuedAtMs = v["issuedAtMs"]!!.jsonPrimitive.long
        val nonceHex = v["nonceHex"]!!.jsonPrimitive.content

        val canonical = IdentityRotationCodec.buildCanonicalMessage(
            oldId, newId, oldAlg, newAlg, newSpkiB64, issuedAtMs, nonceHex,
        )
        assertEquals(v["expectedCanonicalMessageHex"]!!.jsonPrimitive.content, canonical.toHexLower())

        val oldSigBytes = "old-sig".toByteArray(Charsets.UTF_8)
        val newSigBytes = "new-sig".toByteArray(Charsets.UTF_8)
        val pqcPayload = IdentityRotationPayload(
            oldDeviceId = oldId,
            newDeviceId = newId,
            oldAlg = IdentityRotationCodec.ALG_ML_DSA_65,
            newAlg = IdentityRotationCodec.ALG_ML_DSA_87,
            newSpkiBase64Url = newSpkiB64,
            issuedAtMs = issuedAtMs,
            nonceHex = nonceHex,
            endorsementSigBase64Url = IdentityRotationCodec.encodeBase64Url(oldSigBytes),
            newKeyPopSigBase64Url = IdentityRotationCodec.encodeBase64Url(newSigBytes),
        )

        val roundTripped = IdentityRotationCodec.fromJson(IdentityRotationCodec.toJson(pqcPayload))
        assertNotNull(roundTripped)

        val expectedPqcMsg = IdentityRotationCodec.buildCanonicalMessage(
            oldId, newId, IdentityRotationCodec.ALG_ML_DSA_65, IdentityRotationCodec.ALG_ML_DSA_87, newSpkiB64, issuedAtMs, nonceHex,
        )
        var verifyCalls = 0
        var sawOld = false
        var sawNew = false
        val res = IdentityRotationCodec.verify(
            payload = roundTripped!!,
            oldSpkiDer = oldSpki,
            nowMs = issuedAtMs + 5_000L,
            customVerifier = { alg, spki, msg, sig ->
                verifyCalls++
                assertArrayEquals(expectedPqcMsg, msg)
                when {
                    alg == IdentityRotationCodec.ALG_ML_DSA_65 && spki.contentEquals(oldSpki) && sig.contentEquals(oldSigBytes) -> {
                        sawOld = true
                        true
                    }
                    alg == IdentityRotationCodec.ALG_ML_DSA_87 && spki.contentEquals(newSpki) && sig.contentEquals(newSigBytes) -> {
                        sawNew = true
                        true
                    }
                    else -> false
                }
            },
        )

        assertTrue(res.isValid)
        assertEquals(2, verifyCalls)
        assertTrue(sawOld)
        assertTrue(sawNew)
        assertEquals(newId, res.newDeviceId)
        assertEquals(IdentityRotationCodec.ALG_ML_DSA_87, res.newAlg)
    }
}
