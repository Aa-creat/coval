package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

class EdgeAccessAuthFlowTest {

    @Test
    fun computeCodeChallengeS256_matchesRfc7636TestVector() {
        val verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        val expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        assertEquals(expected, EdgeAccessAuthFlow.computeCodeChallengeS256(verifier))
    }

    @Test
    fun buildWindowsLoopbackRedirectUri_validatesPortRange() {
        assertEquals("http://127.0.0.1:43821/cb", EdgeAccessAuthFlow.buildWindowsLoopbackRedirectUri(43821))
        assertTrue(runCatching { EdgeAccessAuthFlow.buildWindowsLoopbackRedirectUri(0) }.isFailure)
        assertTrue(runCatching { EdgeAccessAuthFlow.buildWindowsLoopbackRedirectUri(65536) }.isFailure)
    }

    @Test
    fun buildAuthorizeUrl_rejectsNonHttpsOrUntrustedRedirect() {
        val verifier = EdgeAccessAuthFlow.generateCodeVerifier()
        val challenge = EdgeAccessAuthFlow.computeCodeChallengeS256(verifier)

        assertTrue(
            runCatching {
                EdgeAccessAuthFlow.buildAuthorizeUrl(
                    "http://edge.example.com",
                    EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI,
                    "s1",
                    challenge,
                )
            }.isFailure
        )
        assertTrue(
            runCatching {
                EdgeAccessAuthFlow.buildAuthorizeUrl(
                    "https://user:pass@edge.example.com",
                    EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI,
                    "s1",
                    challenge,
                )
            }.isFailure
        )
        assertTrue(
            runCatching {
                EdgeAccessAuthFlow.buildAuthorizeUrl(
                    "https://edge.example.com",
                    "https://evil.example.com/cb",
                    "s1",
                    challenge,
                )
            }.isFailure
        )
    }

    @Test
    fun createSession_andValidateCallback_succeedsOnceAndBlocksReplay() {
        val session = EdgeAccessAuthFlow.createSession(
            edgeBaseUrl = "https://coval-edge.example.workers.dev/",
            redirectUri = EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI,
            nowMonoMs = 1_000L,
            ttlMs = 60_000L,
            deviceId = "android-device-01",
        )
        assertTrue(EdgeAccessAuthFlow.isValidCodeVerifier(session.codeVerifier))
        assertTrue(session.authorizeUrl.contains("code_challenge_method=S256"))
        assertTrue(session.authorizeUrl.contains("device_id=android-device-01"))

        val encodedState = URLEncoder.encode(session.state, StandardCharsets.UTF_8.name())
        val callback = "${EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI}?state=$encodedState&code=auth-code-999"

        val first = session.validateAndConsumeCallback(callback, nowMonoMs = 10_000L)
        assertTrue(first.isSuccess)
        assertEquals("auth-code-999", first.authorizationCode)
        assertEquals(session.codeVerifier, first.codeVerifier)
        assertEquals(EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI, first.redirectUri)
        assertTrue(session.isConsumed)

        val replay = session.validateAndConsumeCallback(callback, nowMonoMs = 10_001L)
        assertEquals(EdgeAccessCallbackStatus.REPLAY_DETECTED, replay.status)
    }

    @Test
    fun validateCallback_rejectsWrongStateWithoutAbortingLegitimateCallback() {
        val session = EdgeAccessAuthFlow.createSession(
            edgeBaseUrl = "https://coval-edge.example.workers.dev",
            redirectUri = EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI,
            nowMonoMs = 5_000L,
            ttlMs = 60_000L,
        )

        val forged = session.validateAndConsumeCallback(
            "coval://edge-enroll?state=wrong-state&code=evil-code",
            nowMonoMs = 6_000L,
        )
        assertEquals(EdgeAccessCallbackStatus.STATE_MISMATCH, forged.status)
        assertFalse(session.isConsumed)

        val encodedState = URLEncoder.encode(session.state, StandardCharsets.UTF_8.name())
        val legit = session.validateAndConsumeCallback(
            "coval://edge-enroll?state=$encodedState&code=real-code",
            nowMonoMs = 7_000L,
        )
        assertTrue(legit.isSuccess)
        assertEquals("real-code", legit.authorizationCode)
    }

    @Test
    fun validateCallback_rejectsExpiredWrongRedirectAndProviderError() {
        val expiredSession = EdgeAccessAuthFlow.createSession(
            edgeBaseUrl = "https://coval-edge.example.workers.dev",
            redirectUri = EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI,
            nowMonoMs = 1_000L,
            ttlMs = 5_000L,
        )
        val exp = expiredSession.validateAndConsumeCallback(
            "coval://edge-enroll?state=${expiredSession.state}&code=abc",
            nowMonoMs = 6_001L,
        )
        assertEquals(EdgeAccessCallbackStatus.EXPIRED, exp.status)

        val errSession = EdgeAccessAuthFlow.createSession(
            edgeBaseUrl = "https://coval-edge.example.workers.dev",
            redirectUri = EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI,
            nowMonoMs = 1_000L,
            ttlMs = 60_000L,
        )
        val wrongRedirect = errSession.validateAndConsumeCallback(
            "http://127.0.0.1:8080/cb?state=${errSession.state}&code=abc",
            nowMonoMs = 2_000L,
        )
        assertEquals(EdgeAccessCallbackStatus.INVALID_REDIRECT_URI, wrongRedirect.status)

        val providerErr = errSession.validateAndConsumeCallback(
            "coval://edge-enroll?state=${errSession.state}&error=access_denied&error_description=User+cancelled",
            nowMonoMs = 2_500L,
        )
        assertEquals(EdgeAccessCallbackStatus.PROVIDER_ERROR, providerErr.status)
        assertEquals("access_denied", providerErr.errorCode)
        assertEquals("User cancelled", providerErr.errorDescription)
        assertTrue(errSession.isConsumed)
    }
}
