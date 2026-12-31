package dev.coval.core.transport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class EdgeEnrollmentCoordinatorTest {
    private val baseUrl = "https://coval-edge.example.com"
    private val fixedNowMs = 1798000000000L

    private fun generateEs256KeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"))
        return gen.generateKeyPair()
    }

    private data class CapturedCall(
        val method: String,
        val url: String,
        val headers: Map<String, String>,
        val bodyBytes: ByteArray?,
    )

    private class RecordingTransport(
        private val responder: (CapturedCall) -> EdgeDirectoryHttpRawResponse,
    ) : EdgeDirectoryHttpTransport {
        val calls = mutableListOf<CapturedCall>()

        override fun execute(
            method: String,
            url: String,
            headers: Map<String, String>,
            bodyBytes: ByteArray?,
        ): EdgeDirectoryHttpRawResponse {
            val call = CapturedCall(method, url, headers, bodyBytes)
            calls += call
            return responder(call)
        }
    }

    @Test
    fun enrollEs256_sendsValidPopTranscript_andTransientAccessJwt() {
        val kp = generateEs256KeyPair()
        val expectedDeviceId = EdgeEnrollmentCodec.computeDeviceIdFromSpki(kp.public.encoded)
        val transport = RecordingTransport {
            EdgeDirectoryHttpRawResponse(
                201,
                """{"ok":true,"deviceId":"$expectedDeviceId","alg":"ES256","enrolledAtMs":$fixedNowMs}""",
            )
        }
        val coordinator = EdgeEnrollmentCoordinator(
            directoryClient = EdgeAccountDirectoryClient(transport = transport),
            clockMs = { fixedNowMs },
        )

        val outcome = coordinator.enrollEs256(
            baseUrl = baseUrl,
            transientAccessJwt = "header.payload.sig",
            keyPair = kp,
            deviceLabel = "  Pixel-9-Pro  ",
        )

        assertTrue(outcome.ok)
        assertEquals(201, outcome.statusCode)
        assertEquals(expectedDeviceId, outcome.deviceId)
        assertEquals(1, transport.calls.size)
        val call = transport.calls.single()
        assertEquals("POST", call.method)
        assertTrue(call.url.endsWith("/v1/enroll"))
        assertEquals("header.payload.sig", call.headers[EdgeAccountDirectoryClient.ACCESS_JWT_HEADER])

        val bodyJson = Json.parseToJsonElement(call.bodyBytes!!.toString(Charsets.UTF_8)).jsonObject
        assertEquals("Pixel-9-Pro", bodyJson["label"]?.jsonPrimitive?.content)
        val enrollReq = EdgeEnrollmentRequest(
            deviceId = bodyJson["deviceId"]!!.jsonPrimitive.content,
            alg = bodyJson["alg"]!!.jsonPrimitive.content,
            devicePubKeyB64 = bodyJson["devicePubKeyB64"]!!.jsonPrimitive.content,
            timestampMs = bodyJson["timestampMs"]!!.jsonPrimitive.content.toLong(),
            nonceHex = bodyJson["nonceHex"]!!.jsonPrimitive.content,
            popSignatureB64Url = bodyJson["popSignatureB64Url"]!!.jsonPrimitive.content,
        )
        val verified = EdgeEnrollmentCodec.verifyEnrollRequest(enrollReq, nowMs = fixedNowMs)
        assertTrue(verified.isValid)
    }

    @Test
    fun syncDevices_usesPopWithoutAccessJwt_andVerifiesSignature() {
        val kp = generateEs256KeyPair()
        val expectedDeviceId = EdgeEnrollmentCodec.computeDeviceIdFromSpki(kp.public.encoded)
        val transport = RecordingTransport {
            EdgeDirectoryHttpRawResponse(
                200,
                """{"ok":true,"subject":"user@example.com","devices":[{"deviceId":"$expectedDeviceId","alg":"ES256","spkiBase64":"AAAA","subject":"user@example.com","enrolledAtMs":$fixedNowMs}]}""",
            )
        }
        val coordinator = EdgeEnrollmentCoordinator(
            directoryClient = EdgeAccountDirectoryClient(transport = transport),
            clockMs = { fixedNowMs },
        )

        val outcome = coordinator.syncDevices(baseUrl, kp)
        assertTrue(outcome.ok)
        assertEquals(1, outcome.devices.size)
        val call = transport.calls.single()
        assertEquals("GET", call.method)
        assertTrue(call.url.endsWith(EdgeAccountDirectoryClient.DEVICES_PATH))
        assertFalse(call.headers.containsKey(EdgeAccountDirectoryClient.ACCESS_JWT_HEADER))

        val popHeaders = EdgeDeviceRequestHeaders(
            deviceId = call.headers.getValue(EdgeDeviceRequestHeaders.HEADER_DEVICE_ID),
            alg = call.headers.getValue(EdgeDeviceRequestHeaders.HEADER_KEY_ALG),
            timestampMs = call.headers.getValue(EdgeDeviceRequestHeaders.HEADER_TIMESTAMP).toLong(),
            nonceHex = call.headers.getValue(EdgeDeviceRequestHeaders.HEADER_NONCE),
            signatureB64Url = call.headers.getValue(EdgeDeviceRequestHeaders.HEADER_SIGNATURE),
        )
        val verifyResult = EdgeDeviceAuthSigner.verify(
            headers = popHeaders,
            method = "GET",
            path = EdgeAccountDirectoryClient.DEVICES_PATH,
            body = ByteArray(0),
            expectedSpkiBytes = kp.public.encoded,
            nowMs = fixedNowMs,
        )
        assertTrue(verifyResult.isValid)
    }

    @Test
    fun revokeDevice_verifiesPopSignature_normalizesCallbackId_andGatesOnServerOk() {
        val kp = generateEs256KeyPair()
        val targetId = "b".repeat(64)
        val upperTargetId = "  ${"B".repeat(64)}  "
        var callIdx = 0
        val transport = RecordingTransport {
            callIdx++
            if (callIdx == 1) {
                EdgeDirectoryHttpRawResponse(
                    200,
                    """{"ok":true,"record":{"deviceId":"$upperTargetId","alg":"ES256","spkiBase64":"AAAA","subject":"user@example.com","enrolledAtMs":1,"revokedAtMs":$fixedNowMs,"revokeReason":"lost"}}""",
                )
            } else {
                EdgeDirectoryHttpRawResponse(404, """{"ok":false,"error":"device_not_found"}""")
            }
        }
        val coordinator = EdgeEnrollmentCoordinator(
            directoryClient = EdgeAccountDirectoryClient(transport = transport),
            clockMs = { fixedNowMs },
        )

        var revokedId: String? = null
        val okOutcome = coordinator.revokeDevice(
            baseUrl = baseUrl,
            keyPair = kp,
            targetDeviceId = targetId,
            reason = "lost",
            onLocalRevoked = { revokedId = it },
        )
        assertTrue(okOutcome.ok)
        assertEquals(targetId, revokedId)

        val firstCall = transport.calls[0]
        assertEquals("POST", firstCall.method)
        assertTrue(firstCall.url.endsWith(EdgeAccountDirectoryClient.REVOKE_PATH))
        assertFalse(firstCall.headers.containsKey(EdgeAccountDirectoryClient.ACCESS_JWT_HEADER))
        val bodyBytes = firstCall.bodyBytes!!
        val bodyJson = Json.parseToJsonElement(bodyBytes.toString(Charsets.UTF_8)).jsonObject
        assertEquals(targetId, bodyJson["deviceId"]?.jsonPrimitive?.content)
        assertEquals("lost", bodyJson["reason"]?.jsonPrimitive?.content)

        val popHeaders = EdgeDeviceRequestHeaders(
            deviceId = firstCall.headers.getValue(EdgeDeviceRequestHeaders.HEADER_DEVICE_ID),
            alg = firstCall.headers.getValue(EdgeDeviceRequestHeaders.HEADER_KEY_ALG),
            timestampMs = firstCall.headers.getValue(EdgeDeviceRequestHeaders.HEADER_TIMESTAMP).toLong(),
            nonceHex = firstCall.headers.getValue(EdgeDeviceRequestHeaders.HEADER_NONCE),
            signatureB64Url = firstCall.headers.getValue(EdgeDeviceRequestHeaders.HEADER_SIGNATURE),
        )
        val verifyResult = EdgeDeviceAuthSigner.verify(
            headers = popHeaders,
            method = "POST",
            path = EdgeAccountDirectoryClient.REVOKE_PATH,
            body = bodyBytes,
            expectedSpkiBytes = kp.public.encoded,
            nowMs = fixedNowMs,
        )
        assertTrue(verifyResult.isValid)

        var secondCallbackId: String? = null
        val failOutcome = coordinator.revokeDevice(
            baseUrl = baseUrl,
            keyPair = kp,
            targetDeviceId = targetId,
            reason = "lost",
            onLocalRevoked = { secondCallbackId = it },
        )
        assertFalse(failOutcome.ok)
        assertEquals(404, failOutcome.statusCode)
        assertNull(secondCallbackId)
    }
}
