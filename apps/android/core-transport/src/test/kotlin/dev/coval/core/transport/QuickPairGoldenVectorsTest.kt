package dev.coval.core.transport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class QuickPairGoldenVectorsTest {
    private fun locateVectors(): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (dir != null) {
            val candidate = File(dir, "spec/test-vectors/quick-pair-golden-vectors.json")
            if (candidate.isFile) return candidate
            dir = dir.parentFile
        }
        error("Could not locate spec/test-vectors/quick-pair-golden-vectors.json")
    }

    private fun String.hexToBytes(): ByteArray =
        chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(it) }

    @Test
    fun classicalX25519VectorMatchesExactly() {
        val root = Json.parseToJsonElement(locateVectors().readText()).jsonObject
        val v = root["classicalX25519"]!!.jsonObject

        val input = QuickPairTranscriptInput(
            requestId = v["requestId"]!!.jsonPrimitive.content,
            callerDeviceId = v["callerDeviceId"]!!.jsonPrimitive.content,
            targetDeviceId = v["targetDeviceId"]!!.jsonPrimitive.content,
            alg = v["alg"]!!.jsonPrimitive.content,
            callerEphemeralPubKeyB64 = v["callerEphemeralPubKeyB64"]!!.jsonPrimitive.content,
            responderEphemeralPubKeyB64 = v["responderEphemeralPubKeyB64"]!!.jsonPrimitive.content,
            kemCiphertextB64 = null,
        )

        val transcript = QuickPairKeyDerivation.buildTranscriptBytes(input)
        assertEquals(v["expectedTranscriptHex"]!!.jsonPrimitive.content, transcript.toHexLower())

        val classical = v["classicalSharedSecretHex"]!!.jsonPrimitive.content.hexToBytes()
        val derivedHex = QuickPairKeyDerivation.derivePairSecretHex(input, classical)
        assertEquals(v["expectedPairSecretHex"]!!.jsonPrimitive.content, derivedHex)
    }

    @Test
    fun hybridX25519MlKem768VectorMatchesExactly() {
        val root = Json.parseToJsonElement(locateVectors().readText()).jsonObject
        val v = root["hybridX25519MlKem768"]!!.jsonObject

        val input = QuickPairTranscriptInput(
            requestId = v["requestId"]!!.jsonPrimitive.content,
            callerDeviceId = v["callerDeviceId"]!!.jsonPrimitive.content,
            targetDeviceId = v["targetDeviceId"]!!.jsonPrimitive.content,
            alg = v["alg"]!!.jsonPrimitive.content,
            callerEphemeralPubKeyB64 = v["callerEphemeralPubKeyB64"]!!.jsonPrimitive.content,
            responderEphemeralPubKeyB64 = v["responderEphemeralPubKeyB64"]!!.jsonPrimitive.content,
            kemCiphertextB64 = v["kemCiphertextB64"]!!.jsonPrimitive.content,
        )

        val transcript = QuickPairKeyDerivation.buildTranscriptBytes(input)
        assertEquals(v["expectedTranscriptHex"]!!.jsonPrimitive.content, transcript.toHexLower())

        val classical = v["classicalSharedSecretHex"]!!.jsonPrimitive.content.hexToBytes()
        val pqc = v["pqcSharedSecretHex"]!!.jsonPrimitive.content.hexToBytes()
        val derivedHex = QuickPairKeyDerivation.derivePairSecretHex(input, classical, pqc)
        assertEquals(v["expectedPairSecretHex"]!!.jsonPrimitive.content, derivedHex)
    }

    @Test
    fun algorithmPolicyGoldenCasesMatchExactly() {
        val root = Json.parseToJsonElement(locateVectors().readText()).jsonObject
        val cases = root["algorithmPolicyCases"]!!.jsonArray
        assertTrue(cases.isNotEmpty())
        for (elem in cases) {
            val c = elem.jsonObject
            val localSupportsPqc = c["localSupportsPqc"]!!.jsonPrimitive.boolean
            val requirePqc = c["requirePqc"]!!.jsonPrimitive.boolean
            val peerAlgs = c["peerSupportedAlgs"]!!.jsonArray.map { it.jsonPrimitive.content }

            val sel = QuickPairAlgorithmPolicy.selectAlgorithm(
                localSupportsPqc = localSupportsPqc,
                peerSupportedAlgs = peerAlgs,
                requirePqc = requirePqc,
            )

            assertEquals(c["expectedOk"]!!.jsonPrimitive.boolean, sel.ok)
            val expectedAlg = c.getValue("expectedAlg").takeUnless { it is JsonNull }?.jsonPrimitive?.content
            val expectedError = c.getValue("expectedError").takeUnless { it is JsonNull }?.jsonPrimitive?.content
            assertEquals(expectedAlg, sel.selectedAlg)
            assertEquals(expectedError, sel.error)
        }
    }
}
