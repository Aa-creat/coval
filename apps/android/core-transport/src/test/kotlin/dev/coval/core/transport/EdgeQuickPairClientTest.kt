package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.net.URI
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class EdgeQuickPairClientTest {
    private val targetDeviceId = "b".repeat(64)
    private val fakePubKey = "A".repeat(43)
    private val fakeKemCt = "B".repeat(43)

    @Test
    fun quickPairFlowVerifiesEs256PopAndHybridPqcKem() {
        val kp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val spki = kp.public.encoded
        val signer: EdgeRequestPopSigner = { method, path, body ->
            EdgeDeviceAuthSigner.signEs256(kp.private, spki, method, path, body, 1735600000000L)
        }

        val verified = mutableListOf<String>()
        var capturedAcceptBody = ""

        val client = EdgeQuickPairClient(
            defaultPopSigner = signer,
            transport = EdgeQuickPairHttpTransport { method, url, headers, bodyBytes ->
                val uri = URI(url)
                val canonicalPath = uri.path
                val pop = EdgeDeviceRequestHeaders(
                    deviceId = headers.getValue(EdgeDeviceRequestHeaders.HEADER_DEVICE_ID),
                    alg = headers.getValue(EdgeDeviceRequestHeaders.HEADER_KEY_ALG),
                    timestampMs = headers.getValue(EdgeDeviceRequestHeaders.HEADER_TIMESTAMP).toLong(),
                    nonceHex = headers.getValue(EdgeDeviceRequestHeaders.HEADER_NONCE),
                    signatureB64Url = headers.getValue(EdgeDeviceRequestHeaders.HEADER_SIGNATURE),
                )
                val check = EdgeDeviceAuthSigner.verify(
                    pop, method, canonicalPath, bodyBytes ?: ByteArray(0), spki, nowMs = pop.timestampMs,
                )
                assertTrue(check.isValid)
                verified.add("$method ${uri.rawPath}${uri.rawQuery?.let { "?$it" }.orEmpty()}")

                when (canonicalPath) {
                    EdgeQuickPairClient.REQUEST_PATH -> EdgeQuickPairHttpRawResponse(
                        201,
                        """{"ok":true,"requestId":"req-12345678","expiresAtMs":1735600180000}""",
                    )
                    EdgeQuickPairClient.PENDING_PATH -> EdgeQuickPairHttpRawResponse(
                        200,
                        """{"ok":true,"requests":[{"requestId":"req-12345678","initiatorDeviceId":"${"a".repeat(64)}","targetDeviceId":"$targetDeviceId","alg":"X25519MLKEM768","status":"pending","createdAtMs":1735600000000,"expiresAtMs":1735600180000,"initiatorLabel":"Tablet"}]}""",
                    )
                    EdgeQuickPairClient.ACCEPT_PATH -> {
                        capturedAcceptBody = bodyBytes?.toString(Charsets.UTF_8).orEmpty()
                        EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"accepted"}""")
                    }
                    EdgeQuickPairClient.STATUS_PATH -> EdgeQuickPairHttpRawResponse(
                        200,
                        """{"ok":true,"status":"accepted","request":{"requestId":"req-12345678","initiatorDeviceId":"${"a".repeat(64)}","targetDeviceId":"$targetDeviceId","alg":"X25519MLKEM768","status":"accepted","createdAtMs":1735600000000,"expiresAtMs":1735600180000,"responderEphemeralPubKeyB64":"$fakePubKey","kemCiphertextB64":"$fakeKemCt"}}""",
                    )
                    EdgeQuickPairClient.REJECT_PATH -> EdgeQuickPairHttpRawResponse(
                        200,
                        """{"ok":true,"status":"cancelled"}""",
                    )
                    else -> EdgeQuickPairHttpRawResponse(404, """{"ok":false,"error":"not_found"}""")
                }
            },
        )

        val created = client.createRequest(
            baseUrl = "https://edge.example.test",
            targetDeviceId = targetDeviceId,
            ephemeralPubKeyB64 = fakePubKey,
            alg = EdgeQuickPairClient.ALG_X25519_MLKEM768,
            ttlSec = 120,
            initiatorLabel = "Tablet",
        )
        assertTrue(created.ok)
        assertEquals("req-12345678", created.requestId)

        val pending = client.listPending("https://edge.example.test")
        assertTrue(pending.ok)
        assertEquals(1, pending.requests.size)
        assertEquals(EdgeQuickPairClient.ALG_X25519_MLKEM768, pending.requests[0].alg)

        val accepted = client.acceptRequest(
            baseUrl = "https://edge.example.test",
            requestId = "req-12345678",
            responderEphemeralPubKeyB64 = fakePubKey,
            alg = EdgeQuickPairClient.ALG_X25519_MLKEM768,
            kemCiphertextB64 = fakeKemCt,
        )
        assertTrue(accepted.ok)
        assertEquals("accepted", accepted.status)
        assertTrue(capturedAcceptBody.contains("\"kemCiphertextB64\":"))

        val status = client.getStatus("https://edge.example.test", "req-12345678")
        assertTrue(status.ok)
        assertEquals("accepted", status.status)
        assertEquals(fakeKemCt, status.request?.kemCiphertextB64)

        val cancelled = client.rejectOrCancel("https://edge.example.test", "req-12345678", "cancel")
        assertTrue(cancelled.ok)
        assertEquals("cancelled", cancelled.status)
        assertTrue(verified.contains("GET /v1/pair/status?requestId=req-12345678"))
    }

    @Test
    fun rejectsInvalidInputsAndNonHttps() {
        val kp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val spki = kp.public.encoded
        val signer: EdgeRequestPopSigner = { method, path, body ->
            EdgeDeviceAuthSigner.signEs256(kp.private, spki, method, path, body, 1735600000000L)
        }
        val client = EdgeQuickPairClient(
            defaultPopSigner = signer,
            transport = EdgeQuickPairHttpTransport { _, _, _, _ -> EdgeQuickPairHttpRawResponse(200, """{"ok":true}""") },
        )

        assertThrowsIllegalArgument { client.listPending("http://edge.example.test") }
        assertThrowsIllegalArgument { client.createRequest("https://edge.example.test", targetDeviceId, fakePubKey, "RSA-2048") }
        assertThrowsIllegalArgument { client.createRequest("https://edge.example.test", targetDeviceId, fakePubKey, ttlSec = 999) }
        assertThrowsIllegalArgument { client.rejectOrCancel("https://edge.example.test", "req-12345678", "approve") }
        assertThrowsIllegalArgument { client.getStatus("https://edge.example.test", "../evil") }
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
