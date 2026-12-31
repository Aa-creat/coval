package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class EdgeSignalBoxClientTest {
    @Test
    fun validateRendezvousIdRejectsPathTraversalAndNonHex() {
        val valid = "A".repeat(64)
        assertEquals("a".repeat(64), EdgeSignalBoxClient.validateRendezvousId(valid))

        assertThrows(IllegalArgumentException::class.java) {
            EdgeSignalBoxClient.validateRendezvousId("../wake")
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeSignalBoxClient.validateRendezvousId("a".repeat(63))
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeSignalBoxClient.validateRendezvousId("g".repeat(64))
        }
    }

    @Test
    fun structuredJsonEncodeAndParseHandlesExtraFieldsAndMalformedInput() {
        val encoded = EdgeSignalBoxClient.encodeSignalPostBody("offer", "abc+/=")
        assertEquals("""{"role":"offer","blob":"abc+/="}""", encoded)

        assertEquals(
            "abc+/=",
            EdgeSignalBoxClient.parseSignalBlobFromJson("""{"extra":123,"role":"offer","blob":"abc+/="}""")
        )
        assertNull(EdgeSignalBoxClient.parseSignalBlobFromJson("""{"role":"offer","blob":"   "}"""))
        assertNull(EdgeSignalBoxClient.parseSignalBlobFromJson("""{"role":"offer"}"""))
        assertNull(EdgeSignalBoxClient.parseSignalBlobFromJson("not-json"))
    }

    @Test
    fun encryptDecryptRejectsInvalidRendezvousIdAndWrongRole() {
        val pairKey = ByteArray(32) { (it + 7).toByte() }
        val rvId = EdgeSignalBoxClient.deriveRendezvousId(pairKey, 30_000_001L)
        val blob = EdgeSignalBoxClient.encryptSignalBlobB64(pairKey, """{"sdp":"v=0"}""", rvId, "offer")
        assertEquals("""{"sdp":"v=0"}""", EdgeSignalBoxClient.decryptSignalBlobB64(pairKey, blob, rvId, "offer"))

        assertThrows(IllegalArgumentException::class.java) {
            EdgeSignalBoxClient.encryptSignalBlobB64(pairKey, """{"sdp":"v=0"}""", "../evil", "offer")
        }
        assertThrows(Exception::class.java) {
            EdgeSignalBoxClient.decryptSignalBlobB64(pairKey, blob, rvId, "answer")
        }
    }

    @Test
    fun buildAuthHeadersUsesDevicePopAndVerifiesAgainstExactPathAndBody() {
        val kpg = java.security.KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }
        val kp = kpg.generateKeyPair()
        val spki = kp.public.encoded
        val nowMs = 1_735_600_000_000L
        val path = "/v1/signal/${"a".repeat(64)}"
        val body = """{"role":"offer","blob":"abc"}""".toByteArray(Charsets.UTF_8)

        val headers = EdgeSignalBoxClient.buildAuthHeaders(
            method = "POST",
            path = path,
            body = body,
            bearerToken = "ignored",
            popSigner = { m, p, b -> EdgeDeviceAuthSigner.signEs256(kp.private, spki, m, p, b, nowMs) }
        )
        assertEquals(5, headers.size)
        val parsed = EdgeDeviceRequestHeaders(
            deviceId = headers.getValue(EdgeDeviceRequestHeaders.HEADER_DEVICE_ID),
            alg = headers.getValue(EdgeDeviceRequestHeaders.HEADER_KEY_ALG),
            timestampMs = headers.getValue(EdgeDeviceRequestHeaders.HEADER_TIMESTAMP).toLong(),
            nonceHex = headers.getValue(EdgeDeviceRequestHeaders.HEADER_NONCE),
            signatureB64Url = headers.getValue(EdgeDeviceRequestHeaders.HEADER_SIGNATURE),
        )
        val verify = EdgeDeviceAuthSigner.verify(parsed, "POST", path, body, spki, nowMs)
        assertEquals(true, verify.isValid)

        val bearer = EdgeSignalBoxClient.buildAuthHeaders("GET", path, ByteArray(0), " tok_1 ", null)
        assertEquals(mapOf("Authorization" to "Bearer tok_1"), bearer)
    }
}
