package dev.coval.core.session

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

class SessionArbitratorGoldenTest {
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
    fun orthogonalArbitrationMatchesGoldenVectors() {
        val root = Json.parseToJsonElement(locateGoldenVectors().readText()).jsonObject
        for (elem in root["sessionArbitration"]!!.jsonArray) {
            val item = elem.jsonObject
            val ex = item["existing"]!!.jsonObject
            val inc = item["incoming"]!!.jsonObject
            val existing = ConnectionDescriptor(
                dialerId = ex["dialerId"]!!.jsonPrimitive.content,
                listenerId = ex["listenerId"]!!.jsonPrimitive.content,
                remoteBootId = ex["remoteBootId"]!!.jsonPrimitive.content,
                connSeq = ex["connSeq"]!!.jsonPrimitive.long.toULong()
            )
            val incoming = ConnectionDescriptor(
                dialerId = inc["dialerId"]!!.jsonPrimitive.content,
                listenerId = inc["listenerId"]!!.jsonPrimitive.content,
                remoteBootId = inc["remoteBootId"]!!.jsonPrimitive.content,
                connSeq = inc["connSeq"]!!.jsonPrimitive.long.toULong()
            )
            val expected = ArbitrationDecision.valueOf(item["expectedDecision"]!!.jsonPrimitive.content)
            assertEquals(item["name"]!!.jsonPrimitive.content, expected, SessionArbitrator.arbitrate(existing, incoming))
        }
    }
}
