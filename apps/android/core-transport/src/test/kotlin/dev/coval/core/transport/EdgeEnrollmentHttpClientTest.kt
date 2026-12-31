package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class EdgeEnrollmentHttpClientTest {
    private val httpsScheme = "https"
    private val httpScheme = "http"
    private val edgeOrigin = "$httpsScheme://localhost:8443"

    private fun generateP256KeyPair() = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    @Test
    fun validateBaseUrl_enforcesHttpsAndRejectsUnsafeInputs() {
        assertEquals("$edgeOrigin/", EdgeEnrollmentHttpClient.validateBaseUrl(edgeOrigin))
        assertEquals(
            "$httpScheme://127.0.0.1:8787/",
            EdgeEnrollmentHttpClient.validateBaseUrl("$httpScheme://127.0.0.1:8787", allowLoopbackHttp = true),
        )

        val invalid = listOf(
            "$httpScheme://localhost:8080",
            "$httpsScheme://user:pass@localhost:8443",
            "$edgeOrigin/api?x=1",
            "$edgeOrigin#frag",
            "$edgeOrigin\r\nX-Inject: 1",
            "$edgeOrigin\r\n",
        )
        for (url in invalid) {
            val threw = runCatching { EdgeEnrollmentHttpClient.validateBaseUrl(url) }.isFailure
            assertTrue("Expected rejection for $url", threw)
        }
    }

    @Test
    fun sendEnroll_attachesAccessJwtAndParsesCreatedResponse() {
        val kp = generateP256KeyPair()
        val nowMs = 1_750_000_000_000L
        val enrollReq = EdgeEnrollmentCodec.createEs256EnrollRequest(kp, nowMs, "a".repeat(32))

        var captured: PreparedEdgeHttpRequest? = null
        val outcome = EdgeEnrollmentHttpClient.sendEnroll(
            baseUrl = edgeOrigin,
            accessJwt = "eyJhbGciOiJFUzI1NiJ9.e30.sig",
            enrollRequest = enrollReq,
            label = "Pixel 9 Pro",
            transport = EdgeHttpTransport { req ->
                captured = req
                EdgeRawHttpResponse(
                    statusCode = 201,
                    body = """{"ok":true,"deviceId":"${enrollReq.deviceId}","alg":"ES256","enrolledAtMs":$nowMs}""",
                )
            },
        )

        assertTrue(outcome.isSuccess)
        assertEquals(201, outcome.statusCode)
        assertEquals(enrollReq.deviceId, outcome.deviceId)
        assertEquals("ES256", outcome.alg)
        assertEquals("$edgeOrigin/v1/enroll", captured?.url)
        assertEquals("eyJhbGciOiJFUzI1NiJ9.e30.sig", captured?.headers?.get(EdgeEnrollmentHttpClient.HEADER_ACCESS_JWT))
        assertTrue(captured!!.body.toString(Charsets.UTF_8).contains("\"label\":\"Pixel 9 Pro\""))
    }

    @Test
    fun buildSignedDeviceRequest_attachesAllPopHeadersAndVerifies() {
        val kp = generateP256KeyPair()
        val spki = kp.public.encoded
        val body = """{"target":"peer1"}""".toByteArray(Charsets.UTF_8)
        val nowMs = 1_750_000_000_000L

        val signed = EdgeDeviceAuthSigner.signEs256(
            kp.private, spki, "POST", "/v1/wake", body, nowMs, "b".repeat(32),
        )
        val req = EdgeEnrollmentHttpClient.buildSignedDeviceRequest(
            edgeOrigin, "POST", "/v1/wake", body, signed,
        )

        assertEquals("POST", req.method)
        assertEquals("$edgeOrigin/v1/wake", req.url)
        assertEquals(signed.deviceId, req.headers[EdgeDeviceRequestHeaders.HEADER_DEVICE_ID])
        assertEquals(signed.signatureB64Url, req.headers[EdgeDeviceRequestHeaders.HEADER_SIGNATURE])

        val verify = EdgeDeviceAuthSigner.verify(signed, "POST", "/v1/wake", body, spki, nowMs)
        assertTrue(verify.isValid)
    }

    @Test
    fun parseEnrollResponse_handlesErrorsAndRetryAfter() {
        val limited = EdgeEnrollmentHttpClient.parseEnrollResponse(
            429, """{"ok":false,"error":"rate_limited"}""", "45",
        )
        assertFalse(limited.isSuccess)
        assertEquals(429, limited.statusCode)
        assertEquals("rate_limited", limited.errorCode)
        assertEquals(45, limited.retryAfterSec)

        val pqcMissing = EdgeEnrollmentHttpClient.parseEnrollResponse(
            501, """{"ok":false,"error":"pqc_verifier_unavailable"}""",
        )
        assertFalse(pqcMissing.isSuccess)
        assertEquals("pqc_verifier_unavailable", pqcMissing.errorCode)

        val nonJson = EdgeEnrollmentHttpClient.parseEnrollResponse(403, "forbidden")
        assertFalse(nonJson.isSuccess)
        assertEquals("forbidden", nonJson.errorCode)

        val negRetry = EdgeEnrollmentHttpClient.parseEnrollResponse(
            429, """{"ok":false,"error":"rate_limited","retryAfterSec":-5}""", "12",
        )
        assertEquals(12, negRetry.retryAfterSec)
    }

    @Test
    fun rejectsTrailingControlCharsInJwtAndOversizedResponseBody() {
        val kp = generateP256KeyPair()
        val enrollReq = EdgeEnrollmentCodec.createEs256EnrollRequest(kp, 1_750_000_000_000L, "c".repeat(32))
        val jwtThrew = runCatching {
            EdgeEnrollmentHttpClient.buildEnrollRequest(edgeOrigin, "eyJhbGciOiJFUzI1NiJ9.e30.sig\r\n", enrollReq)
        }.isFailure
        assertTrue(jwtThrew)

        val exact = ByteArray(EdgeEnrollmentHttpClient.MAX_RESPONSE_BODY_BYTES) { 'a'.code.toByte() }
        assertEquals(
            EdgeEnrollmentHttpClient.MAX_RESPONSE_BODY_BYTES,
            EdgeEnrollmentHttpClient.readBoundedUtf8(ByteArrayInputStream(exact)).length,
        )

        val oversized = ByteArray(EdgeEnrollmentHttpClient.MAX_RESPONSE_BODY_BYTES + 1) { 'a'.code.toByte() }
        val res = runCatching { EdgeEnrollmentHttpClient.readBoundedUtf8(ByteArrayInputStream(oversized)) }
        assertTrue(res.exceptionOrNull() is IOException)
    }
}
