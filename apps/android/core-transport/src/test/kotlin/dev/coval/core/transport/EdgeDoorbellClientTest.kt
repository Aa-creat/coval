package dev.coval.core.transport

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class EdgeDoorbellClientTest {
    @Test
    fun callerProofIsDeterministicAndLowercaseHex() {
        val callerHash = "b".repeat(64)
        val targetId = "a".repeat(64)
        val nonce = "1".repeat(32)
        val p1 = EdgeDoorbellClient.computeCallerProofHex(callerHash, targetId, 1_700_000_000_000L, nonce)
        val p2 = EdgeDoorbellClient.computeCallerProofHex(callerHash, targetId.uppercase(), 1_700_000_000_000L, nonce.uppercase())
        assertEquals(64, p1.length)
        assertEquals(p1, p2)
    }

    @Test
    fun rejectsNonHttpsBaseUrl() {
        assertThrows(IllegalArgumentException::class.java) {
            EdgeDoorbellClient.requireHttpsBaseUrl("http://insecure.example.com")
        }
        assertEquals(
            "https://edge.example.com/",
            EdgeDoorbellClient.requireHttpsBaseUrl("https://edge.example.com")
        )
    }

    @Test
    fun rejectsWakeWhenFcmDispatchedIsFalse() {
        assertFalse(
            EdgeDoorbellClient.isWakeAccepted(
                202,
                """{"status":"accepted","fcmDispatched":false,"cooldownSec":900}"""
            )
        )
        assertTrue(
            EdgeDoorbellClient.isWakeAccepted(
                200,
                """{"status":"dispatched","fcmDispatched":true,"cooldownSec":900}"""
            )
        )
        assertTrue(EdgeDoorbellClient.isWakeAccepted(200, null))
        assertFalse(EdgeDoorbellClient.isWakeAccepted(429, """{"error":"wake_cooldown_active"}"""))
    }

    @Test
    fun parsesTurnIceUrlsAndComputesSafeTtl() {
        val (urls, ttlSec) = EdgeDoorbellClient.parseTurnResponse(
            """{"ttlSec": 1800, "extra": "ignored", "iceUrls": ["turn:a.example.com:3478", "turns:b.example.com:5349"]}"""
        )
        assertArrayEquals(arrayOf("turn:a.example.com:3478", "turns:b.example.com:5349"), urls)
        assertEquals(1800, ttlSec)

        assertEquals(0L, EdgeDoorbellClient.computeTurnCacheTtlSec(60))
        assertEquals(0L, EdgeDoorbellClient.computeTurnCacheTtlSec(600))
        assertEquals(50L, EdgeDoorbellClient.computeTurnCacheTtlSec(650))
        assertEquals(3000L, EdgeDoorbellClient.computeTurnCacheTtlSec(86400))
    }

    @Test
    fun turnCacheKeyIncorporatesClientCertIdentity() {
        val f1 = File.createTempFile("coval-cert-a-", ".pfx").apply { writeText("cert-a"); deleteOnExit() }
        val f2 = File.createTempFile("coval-cert-b-", ".pfx").apply { writeText("cert-b"); deleteOnExit() }
        val k1 = EdgeDoorbellClient.buildTurnCacheKey("https://edge.example.com/", "tok", f1)
        val k2 = EdgeDoorbellClient.buildTurnCacheKey("https://edge.example.com/", "tok", f2)
        val kNone = EdgeDoorbellClient.buildTurnCacheKey("https://edge.example.com/", "tok", null)
        assertNotEquals(k1, k2)
        assertNotEquals(k1, kNone)

        val dummyHeaders = EdgeDeviceRequestHeaders("a".repeat(64), EdgeEnrollmentCodec.ALG_ES256, 1L, "b".repeat(32), "sig")
        val signerA: EdgeRequestPopSigner = { _, _, _ -> dummyHeaders }
        val signerB: EdgeRequestPopSigner = { _, _, _ -> dummyHeaders }
        val kPopA = EdgeDoorbellClient.buildTurnCacheKey("https://edge.example.com/", null, null, popSigner = signerA)
        val kPopB = EdgeDoorbellClient.buildTurnCacheKey("https://edge.example.com/", null, null, popSigner = signerB)
        val kPopDev1a = EdgeDoorbellClient.buildTurnCacheKey("https://edge.example.com/", null, null, popSigner = signerA, popCacheIdentity = "dev-1")
        val kPopDev1b = EdgeDoorbellClient.buildTurnCacheKey("https://edge.example.com/", null, null, popSigner = signerB, popCacheIdentity = "dev-1")
        val kPopDev2 = EdgeDoorbellClient.buildTurnCacheKey("https://edge.example.com/", null, null, popSigner = signerA, popCacheIdentity = "dev-2")
        val kAnon = EdgeDoorbellClient.buildTurnCacheKey("https://edge.example.com/", null, null)
        assertNotEquals(kPopA, kAnon)
        assertNotEquals(kPopA, kPopB)
        assertEquals(kPopDev1a, kPopDev1b)
        assertNotEquals(kPopDev1a, kPopDev2)
    }

    @Test
    fun buildAuthHeadersUsesDevicePopWhenSignerProvidedAndFallsBackToBearer() {
        val kpg = java.security.KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }
        val kp = kpg.generateKeyPair()
        val spki = kp.public.encoded
        val nowMs = 1_735_600_000_000L
        val body = """{"targetDeviceId":"${"a".repeat(64)}"}""".toByteArray(Charsets.UTF_8)

        val popHeaders = EdgeDoorbellClient.buildAuthHeaders(
            method = "POST",
            path = "/v1/wake",
            body = body,
            bearerToken = "ignored_bearer",
            popSigner = { m, p, b -> EdgeDeviceAuthSigner.signEs256(kp.private, spki, m, p, b, nowMs) }
        )
        assertFalse(popHeaders.containsKey("Authorization"))
        assertEquals(5, popHeaders.size)

        val parsed = EdgeDeviceRequestHeaders(
            deviceId = popHeaders.getValue(EdgeDeviceRequestHeaders.HEADER_DEVICE_ID),
            alg = popHeaders.getValue(EdgeDeviceRequestHeaders.HEADER_KEY_ALG),
            timestampMs = popHeaders.getValue(EdgeDeviceRequestHeaders.HEADER_TIMESTAMP).toLong(),
            nonceHex = popHeaders.getValue(EdgeDeviceRequestHeaders.HEADER_NONCE),
            signatureB64Url = popHeaders.getValue(EdgeDeviceRequestHeaders.HEADER_SIGNATURE),
        )
        val verify = EdgeDeviceAuthSigner.verify(parsed, "POST", "/v1/wake", body, spki, nowMs)
        assertTrue(verify.errorCode ?: "ok", verify.isValid)

        val bearerHeaders = EdgeDoorbellClient.buildAuthHeaders(
            method = "GET",
            path = "/health",
            body = ByteArray(0),
            bearerToken = " secret_tok ",
            popSigner = null
        )
        assertEquals(mapOf("Authorization" to "Bearer secret_tok"), bearerHeaders)
    }
}
