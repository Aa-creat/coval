package dev.coval.core.transport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec

class EdgeBrowserEnrollClientTest {
    private val httpsPrefix = "https" + "://"
    private val httpPrefix = "http" + "://"
    private val edgeOrigin = "${httpsPrefix}edge.coval.test"

    private fun generateEs256KeyPair() = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    @Test
    fun `completeEs256 posts PKCE verifier and ES256 PoP payload and parses 201`() {
        val kp = generateEs256KeyPair()
        val spki = kp.public.encoded
        val expectedDeviceId = MessageDigest.getInstance("SHA-256").digest(spki).joinToString("") { "%02x".format(it) }
        val verifier = EdgeAccessAuthFlow.generateCodeVerifier()
        var capturedUrl: String? = null
        var capturedBody: String? = null

        val client = EdgeBrowserEnrollClient(
            transport = EdgeDirectoryHttpTransport { method, url, _, bodyBytes ->
                assertEquals("POST", method)
                capturedUrl = url
                capturedBody = bodyBytes?.toString(Charsets.UTF_8)
                EdgeDirectoryHttpRawResponse(
                    statusCode = 201,
                    bodyText = """{"ok":true,"deviceId":"$expectedDeviceId","alg":"ES256","enrolledAtMs":1770000000000,"subject":"sub-1","email":"alice@example.com"}""",
                )
            },
            clockMs = { 1_770_000_000_000L },
        )

        val outcome = client.completeEs256(
            baseUrl = edgeOrigin,
            authorizationCode = "one-time-code-android-99",
            codeVerifier = verifier,
            redirectUri = EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI,
            privateKey = kp.private,
            spkiBytes = spki,
            deviceLabel = "Pixel-Test",
        )

        assertTrue(outcome.ok)
        assertEquals(201, outcome.statusCode)
        assertEquals(expectedDeviceId, outcome.deviceId)
        assertEquals("ES256", outcome.alg)
        assertEquals("$edgeOrigin${EdgeBrowserEnrollClient.COMPLETE_PATH}", capturedUrl)

        assertNotNull(capturedBody)
        val obj = Json.parseToJsonElement(capturedBody!!).jsonObject
        assertEquals("one-time-code-android-99", obj["code"]?.jsonPrimitive?.content)
        assertEquals(verifier, obj["codeVerifier"]?.jsonPrimitive?.content)
        assertEquals(EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI, obj["redirectUri"]?.jsonPrimitive?.content)
        assertEquals(expectedDeviceId, obj["deviceId"]?.jsonPrimitive?.content)
        assertEquals("Pixel-Test", obj["label"]?.jsonPrimitive?.content)
        assertFalse(obj["popSignatureB64Url"]?.jsonPrimitive?.content.isNullOrBlank())
    }

    @Test
    fun `completeEs256 rejects invalid verifier redirectUri or non-HTTPS origin`() {
        val kp = generateEs256KeyPair()
        val spki = kp.public.encoded
        val validVerifier = EdgeAccessAuthFlow.generateCodeVerifier()
        val client = EdgeBrowserEnrollClient(
            transport = EdgeDirectoryHttpTransport { _, _, _, _ ->
                error("Transport must not be invoked on invalid input")
            },
        )

        var threwShortVerifier = false
        try {
            client.completeEs256(edgeOrigin, "code", "short", EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI, kp.private, spki)
        } catch (_: IllegalArgumentException) {
            threwShortVerifier = true
        }
        assertTrue(threwShortVerifier)

        var threwBadRedirect = false
        try {
            client.completeEs256(edgeOrigin, "code", validVerifier, "${httpsPrefix}evil.test/cb", kp.private, spki)
        } catch (_: IllegalArgumentException) {
            threwBadRedirect = true
        }
        assertTrue(threwBadRedirect)

        var threwHttpOrigin = false
        try {
            client.completeEs256("${httpPrefix}insecure.test", "code", validVerifier, EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI, kp.private, spki)
        } catch (_: IllegalArgumentException) {
            threwHttpOrigin = true
        }
        assertTrue(threwHttpOrigin)
    }
}
