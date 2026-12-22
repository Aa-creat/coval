package dev.coval.core.capabilities

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

class FileIdentityGoldenTest {
    private fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(it) }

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
    fun fileIdentityAndSanitizerMatchGoldenVectors() {
        val root = Json.parseToJsonElement(locateGoldenVectors().readText()).jsonObject
        val fi = root["fileIdentity"]!!.jsonObject
        val devId = fi["deviceId"]!!.jsonPrimitive.content
        val posixPath = fi["posixPath"]!!.jsonPrimitive.content

        val encoded = FileIdentityCodec.encode(devId, posixPath)
        assertEquals(fi["expectedBlobHex"]!!.jsonPrimitive.content, encoded.toHexLower())

        val decoded = FileIdentityCodec.decode(encoded)
        assertEquals(devId, decoded.deviceId)
        assertEquals(posixPath, decoded.posixPath)
        assertEquals(
            fi["expectedSanitizedDisplayName"]!!.jsonPrimitive.content,
            FileIdentityCodec.sanitizeNtfsDisplayName(fi["rawSegment"]!!.jsonPrimitive.content)
        )
    }
}
