package dev.coval.app

import dev.coval.core.transport.EdgeAccountDirectoryClient
import dev.coval.core.transport.EdgeDeviceAuthSigner
import dev.coval.core.transport.EdgeDeviceRequestHeaders
import dev.coval.core.transport.EdgeDirectoryHttpRawResponse
import dev.coval.core.transport.EdgeDirectoryHttpTransport
import dev.coval.core.transport.EdgeEnrollmentCoordinator
import dev.coval.core.transport.EdgeQuickPairClient
import dev.coval.core.transport.EdgeQuickPairHttpRawResponse
import dev.coval.core.transport.EdgeQuickPairHttpTransport
import dev.coval.core.transport.PqcRuntimeProviderRegistry
import dev.coval.core.transport.QuickPairConsentSession
import dev.coval.core.transport.QuickPairDeviceAction
import dev.coval.core.transport.QuickPairIncomingPrompt
import dev.coval.core.transport.QuickPairKeyDerivation
import dev.coval.core.transport.QuickPairOrchestrationResult
import dev.coval.core.transport.QuickPairOrchestrationState
import dev.coval.core.transport.QuickPairOrchestrator
import dev.coval.core.transport.QuickPairTrustStore
import dev.coval.core.transport.QuickPairTrustStoreBridge
import dev.coval.core.transport.QuickPairTrustStorePersistence
import dev.coval.core.transport.QuickPairUiPresenter
import dev.coval.core.transport.SameAccountDirectorySyncService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class AndroidQuickPairE2ETest {

    private fun generateEcKeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        return kpg.generateKeyPair()
    }

    private fun deriveDeviceId(spki: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(spki).joinToString("") { "%02x".format(it) }

    @Test
    fun enrollWithTransientAccessJwt_andVerifyPopOnRelayRoute() {
        val kp = generateEcKeyPair()
        val spki = kp.public.encoded
        val devId = deriveDeviceId(spki)
        val seenHeaders = ConcurrentHashMap<String, String>()

        val dirTransport = EdgeDirectoryHttpTransport { method, url, headers, bodyBytes ->
            val jwt = headers[EdgeAccountDirectoryClient.ACCESS_JWT_HEADER].orEmpty()
            val body = bodyBytes?.toString(StandardCharsets.UTF_8).orEmpty()
            assertEquals("POST", method)
            assertTrue(url.endsWith("/v1/enroll"))
            assertEquals("transient-cf-jwt-123", jwt)
            assertTrue(body.contains("\"alg\":\"ES256\""))
            seenHeaders["enroll_jwt"] = jwt
            EdgeDirectoryHttpRawResponse(
                200,
                """{"ok":true,"deviceId":"$devId","alg":"ES256","enrolledAtMs":1700000000000}""",
            )
        }

        val baseUrl = "https://edge.coval.example"
        val coordinator = EdgeEnrollmentCoordinator(EdgeAccountDirectoryClient(transport = dirTransport))
        val enroll = coordinator.enrollEs256(
            baseUrl = baseUrl,
            transientAccessJwt = "transient-cf-jwt-123",
            privateKey = kp.private,
            spkiBytes = spki,
            deviceLabel = "Pixel 9 Pro",
        )
        assertTrue("Expected enroll ok, got $enroll", enroll.ok)
        assertEquals("transient-cf-jwt-123", seenHeaders["enroll_jwt"])

        val popSigner = coordinator.createEs256PopSigner(kp.private, spki)
        val roomPath = "/v1/relay/${"a".repeat(64)}"
        val popHeaders = popSigner("GET", roomPath, ByteArray(0))
        assertEquals(devId, popHeaders.deviceId)
        val verify = EdgeDeviceAuthSigner.verify(
            headers = popHeaders,
            method = "GET",
            path = roomPath,
            body = ByteArray(0),
            expectedSpkiBytes = spki,
            nowMs = popHeaders.timestampMs,
        )
        assertTrue("Expected valid ES256 PoP signature, got ${verify.errorCode}", verify.isValid)
    }

    @Test
    fun quickPairConsent_zeroAutoPair_consent_unilateralRevoke_andRemoteRePairE2E() {
        val kpA = generateEcKeyPair()
        val kpB = generateEcKeyPair()
        val devA = deriveDeviceId(kpA.public.encoded)
        val devB = deriveDeviceId(kpB.public.encoded)
        val baseUrl = "https://edge.coval.example"
        val requests = ConcurrentHashMap<String, MutableMap<String, String>>()

        val dirTransport = EdgeDirectoryHttpTransport { _, url, _, _ ->
            if (url.contains("/v1/devices")) {
                EdgeDirectoryHttpRawResponse(
                    200,
                    """
                    {
                      "ok": true,
                      "subject": "owner@example.com",
                      "devices": [
                        {"deviceId":"$devA","alg":"ES256","spkiBase64":"AAAA","subject":"owner@example.com","enrolledAtMs":1700000000000,"label":"Android Phone"},
                        {"deviceId":"$devB","alg":"ES256","spkiBase64":"BBBB","subject":"owner@example.com","enrolledAtMs":1700000000001,"label":"Windows PC"}
                      ]
                    }
                    """.trimIndent(),
                )
            } else {
                EdgeDirectoryHttpRawResponse(404, """{"ok":false}""")
            }
        }

        val qpTransport = EdgeQuickPairHttpTransport { _, url, headers, bodyBytes ->
            val caller = headers[EdgeDeviceRequestHeaders.HEADER_DEVICE_ID].orEmpty()
            val body = bodyBytes?.toString(StandardCharsets.UTF_8).orEmpty()
            val now = System.currentTimeMillis()
            when {
                url.contains("/v1/pair/request") -> {
                    val reqId = extractJsonString(body, "requestId")
                    requests[reqId] = mutableMapOf(
                        "requestId" to reqId,
                        "callerDeviceId" to caller,
                        "targetDeviceId" to extractJsonString(body, "targetDeviceId"),
                        "alg" to extractJsonString(body, "alg").ifEmpty { EdgeQuickPairClient.ALG_X25519 },
                        "status" to "pending",
                        "createdAtMs" to now.toString(),
                        "expiresAtMs" to (now + 180_000L).toString(),
                        "callerLabel" to extractJsonString(body, "callerLabel"),
                        "callerEphemeralPubKeyB64" to extractJsonString(body, "callerEphemeralPubKeyB64"),
                    )
                    EdgeQuickPairHttpRawResponse(200, """{"ok":true,"requestId":"$reqId","expiresAtMs":${now + 180_000L}}""")
                }
                url.contains("/v1/pair/pending") -> {
                    val pending = requests.values.filter {
                        it["targetDeviceId"] == caller && it["status"] == "pending"
                    }
                    val items = pending.joinToString(",") { serializeItem(it) }
                    EdgeQuickPairHttpRawResponse(200, """{"ok":true,"requests":[$items]}""")
                }
                url.contains("/v1/pair/accept") -> {
                    val reqId = extractJsonString(body, "requestId")
                    val rec = requests[reqId]!!
                    rec["status"] = "accepted"
                    rec["responderEphemeralPubKeyB64"] = extractJsonString(body, "responderEphemeralPubKeyB64")
                    val kem = extractJsonString(body, "kemCiphertextB64")
                    if (kem.isNotEmpty()) rec["kemCiphertextB64"] = kem
                    EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"accepted","request":${serializeItem(rec)}}""")
                }
                url.contains("/v1/pair/status") -> {
                    val reqId = url.substringAfter("requestId=").substringBefore("&")
                    val rec = requests[reqId]!!
                    EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"${rec["status"]}","request":${serializeItem(rec)}}""")
                }
                else -> EdgeQuickPairHttpRawResponse(404, """{"ok":false}""")
            }
        }

        val pqc = PqcRuntimeProviderRegistry().createQuickPairKeyExchange()
        val dirClient = EdgeAccountDirectoryClient(transport = dirTransport)
        val qpClient = EdgeQuickPairClient(transport = qpTransport)
        val sync = SameAccountDirectorySyncService(dirClient, qpClient)
        val orch = QuickPairOrchestrator(qpClient, pqc)

        val storeA = QuickPairTrustStore()
        val storeB = QuickPairTrustStore()
        val noopPersist = object : QuickPairTrustStorePersistence {
            override fun saveTrusted(serializedTrusted: String) {}
            override fun saveRevoked(serializedRevoked: String) {}
        }
        val sessionA = QuickPairConsentSession(sync, QuickPairTrustStoreBridge(sync, storeA, noopPersist), storeA, orch)
        val sessionB = QuickPairConsentSession(sync, QuickPairTrustStoreBridge(sync, storeB, noopPersist), storeB, orch)

        // 1. Discovery must NOT auto-pair
        val initSnap = sessionA.refresh(baseUrl, devA, kpA.private, kpA.public.encoded)
        val initModel = QuickPairUiPresenter.project(initSnap.consentSnapshot!!)
        assertEquals(0, initModel.pairedCards.size)
        assertEquals(1, initModel.candidateCards.size)
        assertEquals(QuickPairDeviceAction.INITIATE_QUICK_PAIR, initModel.candidateCards[0].primaryAction)
        assertFalse(storeA.isTrusted(devB))

        // 2. Initiator & Responder single-step consent
        val pool = Executors.newFixedThreadPool(2)
        try {
            val futA = pool.submit<QuickPairOrchestrationResult> {
                sessionA.initiateQuickPair(
                    baseUrl = baseUrl,
                    localDeviceId = devA,
                    privateKey = kpA.private,
                    spkiBytes = kpA.public.encoded,
                    targetDeviceId = devB,
                    targetDisplayName = "Windows PC",
                    localSupportsPqc = false,
                    peerSupportedAlgs = listOf(QuickPairKeyDerivation.ALG_X25519),
                    callerLabel = "Android Phone",
                    pollIntervalMs = 15L,
                    maxPollAttempts = 40,
                )
            }
            var prompt = waitForPrompt(sessionB, baseUrl, devB, kpB)
            val resB = sessionB.approveIncoming(baseUrl, devB, kpB.private, kpB.public.encoded, prompt, false, false)
            val resA = futA.get(15, TimeUnit.SECONDS)

            assertEquals(QuickPairOrchestrationState.ACCEPTED, resA.state)
            assertEquals(QuickPairOrchestrationState.ACCEPTED, resB.state)
            val secret1 = storeA.getPairSecretHex(devB)
            assertNotNull(secret1)
            assertEquals(64, secret1!!.length)
            assertEquals(secret1, storeB.getPairSecretHex(devA))

            // 3. Unilateral local revoke on A
            storeA.revoke(devB)
            val afterRevoke = sessionA.refresh(baseUrl, devA, kpA.private, kpA.public.encoded)
            val revokeModel = QuickPairUiPresenter.project(afterRevoke.consentSnapshot!!)
            assertEquals(QuickPairDeviceAction.RE_PAIR_AFTER_UNPAIR, revokeModel.candidateCards.first().primaryAction)

            // 4. Remote re-pair produces brand-new secret
            val futA2 = pool.submit<QuickPairOrchestrationResult> {
                sessionA.initiateQuickPair(
                    baseUrl = baseUrl,
                    localDeviceId = devA,
                    privateKey = kpA.private,
                    spkiBytes = kpA.public.encoded,
                    targetDeviceId = devB,
                    targetDisplayName = "Windows PC",
                    localSupportsPqc = false,
                    peerSupportedAlgs = listOf(QuickPairKeyDerivation.ALG_X25519),
                    callerLabel = "Android Phone",
                    allowRePairPreviouslyRevoked = true,
                    pollIntervalMs = 15L,
                    maxPollAttempts = 40,
                )
            }
            prompt = waitForPrompt(sessionB, baseUrl, devB, kpB)
            val resB2 = sessionB.approveIncoming(baseUrl, devB, kpB.private, kpB.public.encoded, prompt, false, false)
            val resA2 = futA2.get(15, TimeUnit.SECONDS)
            assertEquals(QuickPairOrchestrationState.ACCEPTED, resA2.state)
            assertEquals(QuickPairOrchestrationState.ACCEPTED, resB2.state)
            val secret2 = storeA.getPairSecretHex(devB)
            assertNotNull(secret2)
            assertEquals(secret2, storeB.getPairSecretHex(devA))
            assertNotEquals("Re-pair must rotate pairSecretHex", secret1, secret2)
        } finally {
            pool.shutdownNow()
        }
    }

    private fun serializeItem(r: Map<String, String>): String {
        val respPub = r["responderEphemeralPubKeyB64"]?.let { "\"$it\"" } ?: "null"
        val kem = r["kemCiphertextB64"]?.let { "\"$it\"" } ?: "null"
        return """{"requestId":"${r["requestId"]}","callerDeviceId":"${r["callerDeviceId"]}","targetDeviceId":"${r["targetDeviceId"]}","alg":"${r["alg"]}","status":"${r["status"]}","createdAtMs":${r["createdAtMs"]},"expiresAtMs":${r["expiresAtMs"]},"callerLabel":"${r["callerLabel"]}","callerEphemeralPubKeyB64":"${r["callerEphemeralPubKeyB64"]}","responderEphemeralPubKeyB64":$respPub,"kemCiphertextB64":$kem}"""
    }

    private fun waitForPrompt(
        session: QuickPairConsentSession,
        baseUrl: String,
        devId: String,
        kp: KeyPair,
    ): QuickPairIncomingPrompt {
        val deadline = System.currentTimeMillis() + 5_000L
        while (System.currentTimeMillis() < deadline) {
            val snap = session.refresh(baseUrl, devId, kp.private, kp.public.encoded)
            val prompt = snap.consentSnapshot?.incomingPrompts?.firstOrNull()
            if (prompt != null) return prompt
            Thread.sleep(30)
        }
        throw AssertionError("Timed out waiting for incoming quick-pair prompt")
    }

    private fun extractJsonString(json: String, key: String): String {
        val regex = Regex("\"$key\"\\s*:\\s*\"([^\"]*)\"")
        return regex.find(json)?.groupValues?.getOrNull(1).orEmpty()
    }
}
