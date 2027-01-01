package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class SameAccountQuickPairServiceTest {

    private val baseUrl = "https://coval-edge.example.com"
    private val localId = "a".repeat(64)
    private val activeUnpairedId = "b".repeat(64)
    private val activeTrustedId = "c".repeat(64)
    private val revokedTrustedId = "d".repeat(64)
    private val sampleReqId = "0123456789abcdef0123456789abcdef"
    private val dummySpkiB64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="

    private fun generateEs256KeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        return kpg.generateKeyPair()
    }

    @Test
    fun refreshDirectoryAndReconcilePurgesRevokedAndNeverAutoPairs() {
        val keyPair = generateEs256KeyPair()
        val directoryClient = EdgeAccountDirectoryClient(
            transport = EdgeDirectoryHttpTransport { method, url, headers, _ ->
                assertEquals("GET", method)
                assertEquals("$baseUrl/v1/devices", url)
                assertTrue(headers.containsKey(EdgeDeviceRequestHeaders.HEADER_SIGNATURE))
                EdgeDirectoryHttpRawResponse(
                    200,
                    """{
                        "ok": true,
                        "subject": "acct-user-1",
                        "devices": [
                            {"deviceId": "$localId", "alg": "ES256", "spkiBase64": "$dummySpkiB64", "subject": "acct-user-1", "enrolledAtMs": 1700000000000, "label": "This Pixel"},
                            {"deviceId": "$activeUnpairedId", "alg": "ES256", "spkiBase64": "$dummySpkiB64", "subject": "acct-user-1", "enrolledAtMs": 1700000001000, "label": "Win11 Laptop"},
                            {"deviceId": "$activeTrustedId", "alg": "ES256", "spkiBase64": "$dummySpkiB64", "subject": "acct-user-1", "enrolledAtMs": 1700000002000, "label": "Tablet"},
                            {"deviceId": "$revokedTrustedId", "alg": "ES256", "spkiBase64": "$dummySpkiB64", "subject": "acct-user-1", "enrolledAtMs": 1700000003000, "revokedAtMs": 1700000004000, "label": "Old Phone"}
                        ]
                    }""".trimIndent(),
                )
            },
        )
        val enrollment = EdgeEnrollmentCoordinator(directoryClient, clockMs = { 1_798_000_000_000L })
        val quickPairClient = EdgeQuickPairClient(
            transport = EdgeQuickPairHttpTransport { _, _, _, _ -> EdgeQuickPairHttpRawResponse(200, "{}") },
        )
        val orchestrator = QuickPairOrchestrator(
            client = quickPairClient,
            keyExchange = X25519QuickPairKeyExchange(),
            sleepMs = {},
        )
        val service = SameAccountQuickPairService(enrollment, orchestrator)

        val purged = mutableListOf<String>()
        val snapshot = service.refreshDirectoryAndReconcile(
            baseUrl = baseUrl,
            localDeviceId = localId,
            keyPair = keyPair,
            localTrustedDeviceIds = listOf(activeTrustedId, revokedTrustedId),
            onPurgeLocalTrust = { purged.add(it) },
        )

        assertTrue(snapshot.ok)
        assertEquals(200, snapshot.statusCode)
        assertEquals("acct-user-1", snapshot.subject)
        val rec = snapshot.reconciliation
        assertNotNull(rec)
        assertEquals(listOf(revokedTrustedId), purged)
        assertEquals(listOf(revokedTrustedId), rec!!.deviceIdsToPurgeFromLocalTrust)
        val unpairedEntry = rec.devices.first { it.deviceId == activeUnpairedId }
        assertEquals(AccountDeviceTrustState.UNPAIRED_SAME_ACCOUNT, unpairedEntry.state)
        assertTrue(unpairedEntry.canInitiateQuickPair)
        assertFalse(purged.contains(activeUnpairedId))
    }

    @Test
    fun refreshDirectoryAndReconcileValidatesLocalDeviceIdAndPropagatesHttpFailureAndRetryAfter() {
        val keyPair = generateEs256KeyPair()
        var transportCalled = false
        var mode = 0
        val directoryClient = EdgeAccountDirectoryClient(
            transport = EdgeDirectoryHttpTransport { _, _, _, _ ->
                transportCalled = true
                when (mode) {
                    0 -> EdgeDirectoryHttpRawResponse(503, """{"ok":false,"error":"directory_unavailable"}""")
                    1 -> EdgeDirectoryHttpRawResponse(429, """{"ok":false,"error":"rate_limited","retryAfterSec":45}""")
                    else -> EdgeDirectoryHttpRawResponse(429, """{"ok":false,"error":"rate_limited"}""", retryAfterSec = 30)
                }
            },
        )
        val enrollment = EdgeEnrollmentCoordinator(directoryClient, clockMs = { 1_798_000_000_000L })
        val quickPairClient = EdgeQuickPairClient(
            transport = EdgeQuickPairHttpTransport { _, _, _, _ -> EdgeQuickPairHttpRawResponse(200, "{}") },
        )
        val service = SameAccountQuickPairService(
            enrollment = enrollment,
            orchestrator = QuickPairOrchestrator(quickPairClient, X25519QuickPairKeyExchange(), sleepMs = {}),
        )

        var threw = false
        try {
            service.refreshDirectoryAndReconcile(baseUrl, "not-hex-64", keyPair, emptyList())
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)
        assertFalse(transportCalled)

        val failed = service.refreshDirectoryAndReconcile(baseUrl, localId, keyPair, emptyList())
        assertFalse(failed.ok)
        assertEquals(503, failed.statusCode)
        assertNull(failed.reconciliation)
        assertEquals("directory_unavailable", failed.error)
        assertNull(failed.retryAfterSec)

        mode = 1
        val throttledBody = service.refreshDirectoryAndReconcile(
            baseUrl = baseUrl,
            localDeviceId = localId.uppercase(),
            privateKey = keyPair.private,
            spkiBytes = keyPair.public.encoded,
            localTrustedDeviceIds = emptyList(),
        )
        assertFalse(throttledBody.ok)
        assertEquals(429, throttledBody.statusCode)
        assertEquals(45, throttledBody.retryAfterSec)

        mode = 2
        val throttledHeader = service.refreshDirectoryAndReconcile(baseUrl, localId, keyPair, emptyList())
        assertFalse(throttledHeader.ok)
        assertEquals(429, throttledHeader.statusCode)
        assertEquals(30, throttledHeader.retryAfterSec)
    }

    @Test
    fun startListAndApproveQuickPairDerivesMatchingSecretsEndToEnd() {
        val aliceKey = generateEs256KeyPair()
        val bobKey = generateEs256KeyPair()

        var storedOfferPub: String? = null
        var storedResponderPub: String? = null
        var accepted = false

        val sharedTransport = EdgeQuickPairHttpTransport { method, url, headers, bodyBytes ->
            assertTrue(headers.containsKey(EdgeDeviceRequestHeaders.HEADER_SIGNATURE))
            val body = bodyBytes?.toString(Charsets.UTF_8).orEmpty()
            when {
                method == "POST" && url.endsWith("/v1/pair/request") -> {
                    val match = Regex(""""callerEphemeralPubKeyB64":"([^"]+)""").find(body)
                    storedOfferPub = match?.groupValues?.get(1)
                    EdgeQuickPairHttpRawResponse(
                        201,
                        """{"ok":true,"requestId":"$sampleReqId","expiresAtMs":1798000180000}""",
                    )
                }
                method == "GET" && url.endsWith("/v1/pair/pending") -> {
                    EdgeQuickPairHttpRawResponse(
                        200,
                        """{
                            "ok": true,
                            "requests": [{
                                "requestId": "$sampleReqId",
                                "callerDeviceId": "$localId",
                                "targetDeviceId": "$activeUnpairedId",
                                "alg": "X25519",
                                "callerEphemeralPubKeyB64": "$storedOfferPub",
                                "status": "pending",
                                "createdAtMs": 1798000000000,
                                "expiresAtMs": 1798000180000,
                                "callerLabel": "Alice Pixel"
                            }]
                        }""".trimIndent(),
                    )
                }
                method == "POST" && url.endsWith("/v1/pair/accept") -> {
                    val match = Regex(""""responderEphemeralPubKeyB64":"([^"]+)""").find(body)
                    storedResponderPub = match?.groupValues?.get(1)
                    accepted = true
                    EdgeQuickPairHttpRawResponse(
                        200,
                        """{"ok":true,"status":"accepted"}""",
                    )
                }
                method == "GET" && url.contains("/v1/pair/status") -> {
                    if (accepted) {
                        EdgeQuickPairHttpRawResponse(
                            200,
                            """{
                                "ok": true,
                                "status": "accepted",
                                "request": {
                                    "requestId": "$sampleReqId",
                                    "callerDeviceId": "$localId",
                                    "targetDeviceId": "$activeUnpairedId",
                                    "alg": "X25519",
                                    "status": "accepted",
                                    "createdAtMs": 1798000000000,
                                    "expiresAtMs": 1798000180000,
                                    "callerEphemeralPubKeyB64": "$storedOfferPub",
                                    "responderEphemeralPubKeyB64": "$storedResponderPub"
                                }
                            }""".trimIndent(),
                        )
                    } else {
                        EdgeQuickPairHttpRawResponse(
                            200,
                            """{
                                "ok": true,
                                "status": "pending",
                                "request": {
                                    "requestId": "$sampleReqId",
                                    "callerDeviceId": "$localId",
                                    "targetDeviceId": "$activeUnpairedId",
                                    "alg": "X25519",
                                    "status": "pending",
                                    "createdAtMs": 1798000000000,
                                    "expiresAtMs": 1798000180000
                                }
                            }""".trimIndent(),
                        )
                    }
                }
                else -> EdgeQuickPairHttpRawResponse(404, """{"ok":false,"error":"not_found"}""")
            }
        }

        val dummyDirectory = EdgeAccountDirectoryClient(
            transport = EdgeDirectoryHttpTransport { _, _, _, _ -> EdgeDirectoryHttpRawResponse(200, "{}") },
        )
        val enrollment = EdgeEnrollmentCoordinator(dummyDirectory, clockMs = { 1_798_000_000_000L })

        val bobService = SameAccountQuickPairService(
            enrollment = enrollment,
            orchestrator = QuickPairOrchestrator(
                client = EdgeQuickPairClient(transport = sharedTransport),
                keyExchange = X25519QuickPairKeyExchange(),
                sleepMs = {},
            ),
        )

        var bobSecret: String? = null
        var bobApproved = false
        val aliceService = SameAccountQuickPairService(
            enrollment = enrollment,
            orchestrator = QuickPairOrchestrator(
                client = EdgeQuickPairClient(transport = sharedTransport),
                keyExchange = X25519QuickPairKeyExchange(),
                sleepMs = {
                    if (!bobApproved) {
                        bobApproved = true
                        val pending = bobService.listIncomingRequests(baseUrl, bobKey)
                        assertTrue(pending.ok)
                        assertEquals(1, pending.requests.size)
                        val bobResult = bobService.approveIncomingRequest(
                            baseUrl = baseUrl,
                            localDeviceId = activeUnpairedId,
                            keyPair = bobKey,
                            pendingItem = pending.requests.first(),
                            onTrustEstablished = { peerId, secretHex, _ ->
                                assertEquals(localId, peerId)
                                bobSecret = secretHex
                            },
                        )
                        assertEquals(QuickPairOrchestrationState.ACCEPTED, bobResult.state)
                    }
                },
                requestIdGenerator = { sampleReqId },
            ),
        )

        var aliceSecret: String? = null
        val aliceResult = aliceService.startQuickPair(
            baseUrl = baseUrl,
            localDeviceId = localId,
            keyPair = aliceKey,
            targetDeviceId = activeUnpairedId,
            pollIntervalMs = 1L,
            maxPollAttempts = 5,
            callerLabel = "Alice Pixel",
            onTrustEstablished = { peerId, secretHex, _ ->
                assertEquals(activeUnpairedId, peerId)
                aliceSecret = secretHex
            },
        )

        assertEquals(QuickPairOrchestrationState.ACCEPTED, aliceResult.state)
        assertNotNull(aliceSecret)
        assertEquals(64, aliceSecret!!.length)
        assertEquals(bobSecret, aliceSecret)
    }

    @Test
    fun rejectIncomingRequestAndRevokeDeviceHandleSuccessFailureAndUppercaseNormalization() {
        val keyPair = generateEs256KeyPair()
        var revokeStatus = 200
        val directoryClient = EdgeAccountDirectoryClient(
            transport = EdgeDirectoryHttpTransport { method, url, _, _ ->
                assertEquals("POST", method)
                assertEquals("$baseUrl/v1/devices/revoke", url)
                if (revokeStatus == 200) {
                    EdgeDirectoryHttpRawResponse(
                        200,
                        """{"ok":true,"record":{"deviceId":"${activeTrustedId.uppercase()}","alg":"ES256","spkiBase64":"$dummySpkiB64","subject":"acct-user-1","enrolledAtMs":1700000000000,"revokedAtMs":1700000004000}}""",
                    )
                } else {
                    EdgeDirectoryHttpRawResponse(403, """{"ok":false,"error":"forbidden"}""")
                }
            },
        )
        var capturedRejectBody = ""
        val quickPairClient = EdgeQuickPairClient(
            transport = EdgeQuickPairHttpTransport { method, url, _, bodyBytes ->
                assertEquals("POST", method)
                assertEquals("$baseUrl/v1/pair/reject", url)
                capturedRejectBody = bodyBytes?.toString(Charsets.UTF_8).orEmpty()
                EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"rejected"}""")
            },
        )
        val service = SameAccountQuickPairService(
            enrollment = EdgeEnrollmentCoordinator(directoryClient, clockMs = { 1_798_000_000_000L }),
            orchestrator = QuickPairOrchestrator(quickPairClient, X25519QuickPairKeyExchange(), sleepMs = {}),
        )

        val rejected = service.rejectIncomingRequest(baseUrl, keyPair.private, keyPair.public.encoded, sampleReqId)
        assertTrue(rejected.ok)
        assertTrue(capturedRejectBody.contains(sampleReqId))

        val purged = mutableListOf<String>()
        val revokedOk = service.revokeDeviceAndPurgeLocalTrust(
            baseUrl = baseUrl,
            privateKey = keyPair.private,
            spkiBytes = keyPair.public.encoded,
            targetDeviceId = activeTrustedId.uppercase(),
            reason = "lost_device",
            onPurgeLocalTrust = { purged.add(it) },
        )
        assertTrue(revokedOk.ok)
        assertEquals(listOf(activeTrustedId), purged)

        revokeStatus = 403
        val purgedOnFail = mutableListOf<String>()
        val revokedFail = service.revokeDeviceAndPurgeLocalTrust(
            baseUrl = baseUrl,
            keyPair = keyPair,
            targetDeviceId = activeTrustedId,
            onPurgeLocalTrust = { purgedOnFail.add(it) },
        )
        assertFalse(revokedFail.ok)
        assertTrue(purgedOnFail.isEmpty())
    }
}
