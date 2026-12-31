package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.URI
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class EdgeQuickPairClientTest {
    private val targetDeviceId = "b".repeat(64)
    private val sampleRequestId = "0123456789abcdef0123456789abcdef"
    private val samplePub = "A".repeat(43)
    private val sampleKemCt = "B".repeat(64)

    @Test
    fun endToEndQuickPairFlowWithEs256PopAndHybridKem() {
        val kp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val spki = kp.public.encoded
        val signer: EdgeRequestPopSigner = { method, path, body ->
            EdgeDeviceAuthSigner.signEs256(kp.private, spki, method, path, body, 1735600000000L)
        }

        val verifiedPaths = mutableListOf<String>()
        var capturedCreateBody = ""
        var capturedAcceptBody = ""

        val client = EdgeQuickPairClient(
            defaultPopSigner = signer,
            transport = EdgeQuickPairHttpTransport { method, url, headers, bodyBytes ->
                val uri = URI(url)
                val absPath = uri.path
                val bytes = bodyBytes ?: ByteArray(0)
                val pop = EdgeDeviceRequestHeaders(
                    deviceId = headers.getValue(EdgeDeviceRequestHeaders.HEADER_DEVICE_ID),
                    alg = headers.getValue(EdgeDeviceRequestHeaders.HEADER_KEY_ALG),
                    timestampMs = headers.getValue(EdgeDeviceRequestHeaders.HEADER_TIMESTAMP).toLong(),
                    nonceHex = headers.getValue(EdgeDeviceRequestHeaders.HEADER_NONCE),
                    signatureB64Url = headers.getValue(EdgeDeviceRequestHeaders.HEADER_SIGNATURE),
                )
                assertTrue(EdgeDeviceAuthSigner.verify(pop, method, absPath, bytes, spki, nowMs = pop.timestampMs).isValid)
                verifiedPaths += absPath

                when (absPath) {
                    EdgeQuickPairClient.REQUEST_PATH -> {
                        capturedCreateBody = bytes.toString(Charsets.UTF_8)
                        EdgeQuickPairHttpRawResponse(
                            201,
                            """{"ok":true,"request":{"requestId":"$sampleRequestId","callerDeviceId":"${"a".repeat(64)}","targetDeviceId":"$targetDeviceId","alg":"X25519MLKEM768","status":"pending","createdAtMs":1735600000000,"expiresAtMs":1735600180000,"callerLabel":"Pixel 9","callerEphemeralPubKeyB64":"$samplePub"}}""",
                        )
                    }
                    EdgeQuickPairClient.PENDING_PATH -> EdgeQuickPairHttpRawResponse(
                        200,
                        """{"ok":true,"requests":[{"requestId":"$sampleRequestId","callerDeviceId":"${"a".repeat(64)}","targetDeviceId":"$targetDeviceId","alg":"X25519MLKEM768","status":"pending","createdAtMs":1735600000000,"expiresAtMs":1735600180000,"callerLabel":"Pixel 9","callerEphemeralPubKeyB64":"$samplePub"}]}""",
                    )
                    EdgeQuickPairClient.ACCEPT_PATH -> {
                        capturedAcceptBody = bytes.toString(Charsets.UTF_8)
                        EdgeQuickPairHttpRawResponse(
                            200,
                            """{"ok":true,"status":"accepted","request":{"requestId":"$sampleRequestId","callerDeviceId":"${"a".repeat(64)}","targetDeviceId":"$targetDeviceId","alg":"X25519MLKEM768","status":"accepted","createdAtMs":1735600000000,"expiresAtMs":1735600180000,"responderEphemeralPubKeyB64":"$samplePub","kemCiphertextB64":"$sampleKemCt"}}""",
                        )
                    }
                    EdgeQuickPairClient.STATUS_PATH -> EdgeQuickPairHttpRawResponse(
                        200,
                        """{"ok":true,"status":"accepted","request":{"requestId":"$sampleRequestId","callerDeviceId":"${"a".repeat(64)}","targetDeviceId":"$targetDeviceId","alg":"X25519MLKEM768","status":"accepted","createdAtMs":1735600000000,"expiresAtMs":1735600180000,"responderEphemeralPubKeyB64":"$samplePub","kemCiphertextB64":"$sampleKemCt"}}""",
                    )
                    EdgeQuickPairClient.CANCEL_PATH -> EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"cancelled"}""")
                    EdgeQuickPairClient.REJECT_PATH -> EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"rejected"}""")
                    else -> EdgeQuickPairHttpRawResponse(404, """{"ok":false,"error":"not_found"}""")
                }
            },
        )

        val created = client.createRequest(
            "https://edge.example.test", sampleRequestId, targetDeviceId, samplePub,
            alg = EdgeQuickPairClient.ALG_X25519_MLKEM768, ttlMs = 120_000, callerLabel = "Pixel 9",
        )
        assertTrue(created.ok)
        assertEquals(sampleRequestId, created.requestId)
        assertTrue(capturedCreateBody.contains("\"callerEphemeralPubKeyB64\""))
        assertTrue(capturedCreateBody.contains("\"ttlMs\":120000"))
        assertTrue(capturedCreateBody.contains("\"callerLabel\":\"Pixel 9\""))

        val pending = client.listPending("https://edge.example.test")
        assertTrue(pending.ok)
        assertEquals(1, pending.requests.size)
        assertEquals("Pixel 9", pending.requests[0].callerLabel)

        val accepted = client.acceptRequest(
            "https://edge.example.test", sampleRequestId, samplePub,
            alg = EdgeQuickPairClient.ALG_X25519_MLKEM768, kemCiphertextB64 = sampleKemCt,
        )
        assertTrue(accepted.ok)
        assertEquals("accepted", accepted.status)
        assertTrue(capturedAcceptBody.contains(sampleKemCt))

        val status = client.getStatus("https://edge.example.test", sampleRequestId)
        assertTrue(status.ok)
        assertEquals(sampleKemCt, status.request?.kemCiphertextB64)

        val cancelled = client.rejectOrCancel("https://edge.example.test", sampleRequestId, "cancel")
        assertTrue(cancelled.ok)
        assertEquals("cancelled", cancelled.status)

        val rejected = client.rejectOrCancel("https://edge.example.test", sampleRequestId, "reject")
        assertTrue(rejected.ok)
        assertEquals("rejected", rejected.status)

        assertEquals(6, verifiedPaths.size)
        assertTrue(EdgeQuickPairClient.CANCEL_PATH in verifiedPaths)
        assertTrue(EdgeQuickPairClient.REJECT_PATH in verifiedPaths)
    }

    @Test
    fun rejectsInvalidInputsOriginKemMismatchAndMalformed2xx() {
        val kp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val signer: EdgeRequestPopSigner = { m, p, b ->
            EdgeDeviceAuthSigner.signEs256(kp.private, kp.public.encoded, m, p, b, 1735600000000L)
        }
        val client = EdgeQuickPairClient(
            defaultPopSigner = signer,
            transport = EdgeQuickPairHttpTransport { _, _, _, _ -> EdgeQuickPairHttpRawResponse(200, "<html>err</html>") },
        )

        assertThrowsIAE { client.listPending("http://edge.example.test") }
        assertThrowsIAE { client.listPending("https://user:pass@edge.example.test") }
        assertThrowsIAE { client.listPending("https://edge.example.test/prefix") }
        assertThrowsIAE { client.createRequest("https://edge.example.test", "not-hex-req-id", targetDeviceId, samplePub) }
        assertThrowsIAE { client.createRequest("https://edge.example.test", sampleRequestId, targetDeviceId, samplePub + "==") }
        assertThrowsIAE { client.createRequest("https://edge.example.test", sampleRequestId, targetDeviceId, samplePub, alg = "RSA") }
        assertThrowsIAE { client.createRequest("https://edge.example.test", sampleRequestId, targetDeviceId, samplePub, ttlMs = 9_999) }
        assertThrowsIAE {
            client.acceptRequest("https://edge.example.test", sampleRequestId, samplePub, alg = EdgeQuickPairClient.ALG_X25519, kemCiphertextB64 = sampleKemCt)
        }
        assertThrowsIAE { client.rejectOrCancel("https://edge.example.test", sampleRequestId, "delete") }

        val malformed = client.listPending("https://edge.example.test")
        assertFalse(malformed.ok)
        assertEquals("invalid_json_response", malformed.error)

        val oversized = ByteArray(EdgeEnrollmentHttpClient.MAX_RESPONSE_BODY_BYTES + 16) { 'A'.code.toByte() }
        try {
            EdgeEnrollmentHttpClient.readBoundedUtf8(ByteArrayInputStream(oversized))
            fail("Expected IOException")
        } catch (_: IOException) {
            // expected
        }
    }

    private fun assertThrowsIAE(block: () -> Unit) {
        try {
            block()
            fail("Expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }
}
