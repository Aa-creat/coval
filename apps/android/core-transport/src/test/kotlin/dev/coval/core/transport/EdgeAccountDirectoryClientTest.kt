package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class EdgeAccountDirectoryClientTest {
    private val sampleDeviceId = "a".repeat(64)
    private val otherDeviceId = "b".repeat(64)

    @Test
    fun enrollSendsAccessJwtAndParsesCreatedResponse() {
        var capturedUrl = ""
        var capturedJwt = ""
        var capturedBody = ""

        val client = EdgeAccountDirectoryClient(
            transport = EdgeDirectoryHttpTransport { method, url, headers, bodyBytes ->
                assertEquals("POST", method)
                capturedUrl = url
                capturedJwt = headers[EdgeAccountDirectoryClient.ACCESS_JWT_HEADER].orEmpty()
                capturedBody = bodyBytes?.toString(Charsets.UTF_8).orEmpty()
                EdgeDirectoryHttpRawResponse(
                    201,
                    """{"ok":true,"deviceId":"$sampleDeviceId","alg":"ES256","enrolledAtMs":1735600000000}""",
                )
            },
        )

        val outcome = client.enroll(
            baseUrl = "https://edge.example.test/",
            accessJwt = "header.payload.sig",
            request = EdgeDirectoryEnrollRequest(
                deviceId = sampleDeviceId,
                alg = "ES256",
                devicePubKeyB64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtest",
                timestampMs = 1735600000000L,
                nonceHex = "0123456789abcdef0123456789abcdef",
                popSignatureB64Url = "popSigB64Url",
                label = "Pixel Phone",
            ),
        )

        assertTrue(outcome.ok)
        assertEquals(201, outcome.statusCode)
        assertEquals("https://edge.example.test/v1/enroll", capturedUrl)
        assertEquals("header.payload.sig", capturedJwt)
        assertTrue(capturedBody.contains("\"label\":\"Pixel Phone\""))
        assertEquals(sampleDeviceId, outcome.deviceId)
        assertEquals("ES256", outcome.alg)
    }

    @Test
    fun listDevicesVerifiesEs256PopSignatureAndParsesRecords() {
        val kp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val spki = kp.public.encoded
        var verifyResult: EdgeDeviceAuthVerifyResult? = null

        val signer: EdgeRequestPopSigner = { method, path, body ->
            EdgeDeviceAuthSigner.signEs256(kp.private, spki, method, path, body, 1735600000000L)
        }
        val client = EdgeAccountDirectoryClient(
            defaultPopSigner = signer,
            transport = EdgeDirectoryHttpTransport { method, url, headers, bodyBytes ->
                assertEquals("GET", method)
                assertEquals("https://edge.example.test/v1/devices", url)
                val pop = EdgeDeviceRequestHeaders(
                    deviceId = headers.getValue(EdgeDeviceRequestHeaders.HEADER_DEVICE_ID),
                    alg = headers.getValue(EdgeDeviceRequestHeaders.HEADER_KEY_ALG),
                    timestampMs = headers.getValue(EdgeDeviceRequestHeaders.HEADER_TIMESTAMP).toLong(),
                    nonceHex = headers.getValue(EdgeDeviceRequestHeaders.HEADER_NONCE),
                    signatureB64Url = headers.getValue(EdgeDeviceRequestHeaders.HEADER_SIGNATURE),
                )
                verifyResult = EdgeDeviceAuthSigner.verify(
                    pop, "GET", "/v1/devices", bodyBytes ?: ByteArray(0), spki, nowMs = pop.timestampMs,
                )
                EdgeDirectoryHttpRawResponse(
                    200,
                    """{"ok":true,"subject":"user@example.com","devices":[{"deviceId":"$sampleDeviceId","alg":"ES256","spkiBase64":"AAAA","subject":"user@example.com","enrolledAtMs":1735600000000,"label":"Desktop"}]}""",
                )
            },
        )

        val outcome = client.listDevices("https://edge.example.test")
        assertNotNull(verifyResult)
        assertTrue(verifyResult!!.isValid)
        assertTrue(outcome.ok)
        assertEquals("user@example.com", outcome.subject)
        assertEquals(1, outcome.devices.size)
        assertEquals("Desktop", outcome.devices[0].label)
        assertFalse(outcome.devices[0].isRevoked)
    }

    @Test
    fun revokeDeviceSignsExactBodyAndParsesRevokedRecord() {
        val kp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val spki = kp.public.encoded
        var verifyResult: EdgeDeviceAuthVerifyResult? = null
        var capturedBody = ""

        val signer: EdgeRequestPopSigner = { method, path, body ->
            EdgeDeviceAuthSigner.signEs256(kp.private, spki, method, path, body, 1735600000000L)
        }
        val client = EdgeAccountDirectoryClient(
            defaultPopSigner = signer,
            transport = EdgeDirectoryHttpTransport { method, url, headers, bodyBytes ->
                assertEquals("POST", method)
                assertEquals("https://edge.example.test/v1/devices/revoke", url)
                val bytes = bodyBytes ?: ByteArray(0)
                capturedBody = bytes.toString(Charsets.UTF_8)
                val pop = EdgeDeviceRequestHeaders(
                    deviceId = headers.getValue(EdgeDeviceRequestHeaders.HEADER_DEVICE_ID),
                    alg = headers.getValue(EdgeDeviceRequestHeaders.HEADER_KEY_ALG),
                    timestampMs = headers.getValue(EdgeDeviceRequestHeaders.HEADER_TIMESTAMP).toLong(),
                    nonceHex = headers.getValue(EdgeDeviceRequestHeaders.HEADER_NONCE),
                    signatureB64Url = headers.getValue(EdgeDeviceRequestHeaders.HEADER_SIGNATURE),
                )
                verifyResult = EdgeDeviceAuthSigner.verify(
                    pop, "POST", "/v1/devices/revoke", bytes, spki, nowMs = pop.timestampMs,
                )
                EdgeDirectoryHttpRawResponse(
                    200,
                    """{"ok":true,"record":{"deviceId":"$otherDeviceId","alg":"ES256","spkiBase64":"BBBB","subject":"user@example.com","enrolledAtMs":1735600000000,"revokedAtMs":1735600123000,"revokeReason":"replaced"}}""",
                )
            },
        )

        val outcome = client.revokeDevice("https://edge.example.test", otherDeviceId.uppercase(), "replaced")
        assertNotNull(verifyResult)
        assertTrue(verifyResult!!.isValid)
        assertTrue(outcome.ok)
        assertTrue(outcome.record!!.isRevoked)
        assertEquals("replaced", outcome.record!!.revokeReason)
        assertTrue(capturedBody.contains(otherDeviceId))
    }

    @Test
    fun rejectsNonHttpsNonOriginAndInvalidInputs() {
        val client = EdgeAccountDirectoryClient(
            transport = EdgeDirectoryHttpTransport { _, _, _, _ -> EdgeDirectoryHttpRawResponse(200, """{"ok":true}""") },
        )
        assertThrowsIllegalArgument { client.listDevices("http://edge.example.test", accessJwt = "a.b.c") }
        assertThrowsIllegalArgument { client.listDevices("https://user:pass@edge.example.test", accessJwt = "a.b.c") }
        assertThrowsIllegalArgument { client.listDevices("https://edge.example.test?a=1", accessJwt = "a.b.c") }
        assertThrowsIllegalArgument { client.listDevices("https://edge.example.test#frag", accessJwt = "a.b.c") }
        assertThrowsIllegalArgument { client.listDevices("https://edge.example.test/subpath", accessJwt = "a.b.c") }
        assertThrowsIllegalArgument { client.listDevices("https://edge.example.test") }
        assertThrowsIllegalArgument { client.revokeDevice("https://edge.example.test", "bad-id", accessJwt = "a.b.c") }
        assertThrowsIllegalArgument {
            client.revokeDevice("https://edge.example.test", sampleDeviceId, "a".repeat(129), accessJwt = "a.b.c")
        }
        assertThrowsIllegalArgument {
            client.revokeDevice("https://edge.example.test", sampleDeviceId, "bad\nreason", accessJwt = "a.b.c")
        }
        assertThrowsIllegalArgument {
            client.enroll(
                "https://edge.example.test",
                "a.b.c",
                EdgeDirectoryEnrollRequest("bad-id", "ES256", "pub", 1L, "0123456789abcdef0123456789abcdef", "sig"),
            )
        }
        assertThrowsIllegalArgument {
            client.enroll(
                "https://edge.example.test",
                "a.b.c",
                EdgeDirectoryEnrollRequest(sampleDeviceId, "RSA", "pub", 1L, "0123456789abcdef0123456789abcdef", "sig"),
            )
        }
        assertThrowsIllegalArgument {
            client.enroll(
                "https://edge.example.test",
                "a.b.c",
                EdgeDirectoryEnrollRequest(sampleDeviceId, "ES256", "pub", 1L, "short", "sig"),
            )
        }
        assertThrowsIllegalArgument {
            client.enroll(
                "https://edge.example.test",
                "a.b.c",
                EdgeDirectoryEnrollRequest(sampleDeviceId, "ES256", "pub", 1L, "0123456789abcdef0123456789abcdef", "sig", "bad\nlabel"),
            )
        }
        assertThrowsIllegalArgument {
            client.enroll(
                "https://edge.example.test",
                "bad\r\njwt",
                EdgeDirectoryEnrollRequest(sampleDeviceId, "ES256", "pub", 1L, "0123456789abcdef0123456789abcdef", "sig"),
            )
        }
    }

    @Test
    fun returnsInvalidJsonResponseOnMalformed2xxAndEnforcesBoundedRead() {
        val client = EdgeAccountDirectoryClient(
            transport = EdgeDirectoryHttpTransport { _, _, _, _ -> EdgeDirectoryHttpRawResponse(200, "<html>proxy</html>") },
        )
        val listOutcome = client.listDevices("https://edge.example.test", accessJwt = "a.b.c")
        assertFalse(listOutcome.ok)
        assertEquals(200, listOutcome.statusCode)
        assertEquals("invalid_json_response", listOutcome.error)

        val oversized = ByteArray(EdgeEnrollmentHttpClient.MAX_RESPONSE_BODY_BYTES + 16) { 'A'.code.toByte() }
        try {
            EdgeEnrollmentHttpClient.readBoundedUtf8(ByteArrayInputStream(oversized))
            fail("Expected IOException on oversized response body")
        } catch (_: IOException) {
            // expected
        }
    }

    private fun assertThrowsIllegalArgument(block: () -> Unit) {
        try {
            block()
            fail("Expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }
}
