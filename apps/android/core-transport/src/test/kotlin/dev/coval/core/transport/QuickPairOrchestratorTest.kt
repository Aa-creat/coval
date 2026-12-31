package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.ArrayDeque

class QuickPairOrchestratorTest {
    private val baseUrl = "https://coval-edge.example.com"
    private val localId = "a".repeat(64)
    private val peerId = "b".repeat(64)
    private val reqId = "0123456789abcdef0123456789abcdef"
    private val callerPub = "A".repeat(43)
    private val responderPub = "B".repeat(43)
    private val kemCt = "C".repeat(64)
    private val derivedSecret = "9".repeat(64)

    private val stubSigner: EdgeRequestPopSigner = { _, _, _ ->
        EdgeDeviceRequestHeaders(
            deviceId = localId,
            alg = "ES256",
            timestampMs = 1798000000000L,
            nonceHex = "00112233445566778899aabbccddeeff",
            signatureB64Url = "stubsig",
        )
    }

    private class FakeKeyExchange(
        private val callerPub: String,
        private val responderPub: String,
        private val kemCt: String,
        private val secret: String,
    ) : QuickPairKeyExchange {
        var lastResponderPub: String? = null
        var lastKemCt: String? = null

        override fun createOffer(alg: String) = QuickPairInitiatorOffer(callerPub)

        override fun completeInitiator(
            requestId: String,
            alg: String,
            localDeviceId: String,
            peerDeviceId: String,
            responderEphemeralPubKeyB64: String,
            kemCiphertextB64: String?,
        ): String {
            lastResponderPub = responderEphemeralPubKeyB64
            lastKemCt = kemCiphertextB64
            return secret
        }

        override fun respond(
            requestId: String,
            alg: String,
            callerDeviceId: String,
            localDeviceId: String,
            callerEphemeralPubKeyB64: String,
        ) = QuickPairResponderAnswer(
            responderEphemeralPubKeyB64 = responderPub,
            kemCiphertextB64 = if (alg == EdgeQuickPairClient.ALG_X25519_MLKEM768) kemCt else null,
            pairSecretHex = secret,
        )
    }

    private class QueueTransport(vararg responses: EdgeQuickPairHttpRawResponse) : EdgeQuickPairHttpTransport {
        private val queue = ArrayDeque(responses.toList())
        val seenCalls = mutableListOf<String>()

        override fun execute(
            method: String,
            url: String,
            headers: Map<String, String>,
            bodyBytes: ByteArray?,
        ): EdgeQuickPairHttpRawResponse {
            seenCalls += "$method $url"
            return queue.removeFirst()
        }
    }

    @Test
    fun initiateAndPoll_transitionsPendingToAccepted_withHybridKemAndPersistsTrust() {
        val transport = QueueTransport(
            EdgeQuickPairHttpRawResponse(201, """{"ok":true,"requestId":"$reqId","expiresAtMs":1798000180000}"""),
            EdgeQuickPairHttpRawResponse(
                200,
                """{"ok":true,"status":"pending","request":{"requestId":"$reqId","callerDeviceId":"$localId","targetDeviceId":"$peerId","alg":"X25519MLKEM768","status":"pending","createdAtMs":1,"expiresAtMs":2}}""",
            ),
            EdgeQuickPairHttpRawResponse(
                200,
                """{"ok":true,"status":"accepted","request":{"requestId":"$reqId","callerDeviceId":"$localId","targetDeviceId":"$peerId","alg":"X25519MLKEM768","status":"accepted","responderEphemeralPubKeyB64":"$responderPub","kemCiphertextB64":"$kemCt","createdAtMs":1,"expiresAtMs":2}}""",
            ),
        )
        val client = EdgeQuickPairClient(defaultPopSigner = stubSigner, transport = transport)
        val kex = FakeKeyExchange(callerPub, responderPub, kemCt, derivedSecret)
        val orch = QuickPairOrchestrator(client, kex, sleepMs = {}, requestIdGenerator = { reqId })

        var trusted: Triple<String, String, String>? = null
        val res = orch.initiateAndPoll(
            baseUrl = baseUrl,
            localDeviceId = localId,
            targetDeviceId = peerId,
            alg = EdgeQuickPairClient.ALG_X25519_MLKEM768,
            pollIntervalMs = 0L,
            maxPollAttempts = 5,
            onTrustEstablished = { p, s, a -> trusted = Triple(p, s, a) },
        )

        assertEquals(QuickPairOrchestrationState.ACCEPTED, res.state)
        assertEquals(derivedSecret, res.pairSecretHex)
        assertEquals(responderPub, kex.lastResponderPub)
        assertEquals(kemCt, kex.lastKemCt)
        assertEquals(Triple(peerId, derivedSecret, EdgeQuickPairClient.ALG_X25519_MLKEM768), trusted)
    }

    @Test
    fun initiateAndPoll_rejectedOrExpired_neverPersistsTrust() {
        val rejectTransport = QueueTransport(
            EdgeQuickPairHttpRawResponse(201, """{"ok":true,"requestId":"$reqId"}"""),
            EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"rejected"}"""),
        )
        val orch1 = QuickPairOrchestrator(
            EdgeQuickPairClient(defaultPopSigner = stubSigner, transport = rejectTransport),
            FakeKeyExchange(callerPub, responderPub, kemCt, derivedSecret),
            sleepMs = {},
            requestIdGenerator = { reqId },
        )
        var trustedCalled = false
        val res1 = orch1.initiateAndPoll(
            baseUrl, localId, peerId, pollIntervalMs = 0L, onTrustEstablished = { _, _, _ -> trustedCalled = true },
        )
        assertEquals(QuickPairOrchestrationState.REJECTED, res1.state)
        assertFalse(trustedCalled)

        val expireTransport = QueueTransport(
            EdgeQuickPairHttpRawResponse(201, """{"ok":true,"requestId":"$reqId"}"""),
            EdgeQuickPairHttpRawResponse(404, """{"ok":false,"error":"pair_request_not_found"}"""),
        )
        val orch2 = QuickPairOrchestrator(
            EdgeQuickPairClient(defaultPopSigner = stubSigner, transport = expireTransport),
            FakeKeyExchange(callerPub, responderPub, kemCt, derivedSecret),
            sleepMs = {},
            requestIdGenerator = { reqId },
        )
        val res2 = orch2.initiateAndPoll(
            baseUrl, localId, peerId, pollIntervalMs = 0L, onTrustEstablished = { _, _, _ -> trustedCalled = true },
        )
        assertEquals(QuickPairOrchestrationState.EXPIRED, res2.state)
        assertFalse(trustedCalled)
    }

    @Test
    fun initiateAndPoll_cancellationSendsBestEffortCancel_andNeverPersistsTrust() {
        val transport = QueueTransport(
            EdgeQuickPairHttpRawResponse(201, """{"ok":true,"requestId":"$reqId"}"""),
            EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"pending"}"""),
            EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"cancelled"}"""),
        )
        var cancelled = false
        val orch = QuickPairOrchestrator(
            EdgeQuickPairClient(defaultPopSigner = stubSigner, transport = transport),
            FakeKeyExchange(callerPub, responderPub, kemCt, derivedSecret),
            sleepMs = { cancelled = true },
            requestIdGenerator = { reqId },
        )
        var trustedCalled = false
        val res = orch.initiateAndPoll(
            baseUrl,
            localId,
            peerId,
            pollIntervalMs = 0L,
            isCancelled = { cancelled },
            onTrustEstablished = { _, _, _ -> trustedCalled = true },
        )
        assertEquals(QuickPairOrchestrationState.CANCELLED, res.state)
        assertFalse(trustedCalled)
        assertTrue(transport.seenCalls.any { it.startsWith("POST ") && it.endsWith("/v1/pair/cancel") })
    }

    @Test
    fun acceptPending_persistsTrustOnlyOnServerOk_andRejectsSelfPair() {
        val item = EdgeQuickPairItem(
            requestId = reqId,
            callerDeviceId = peerId,
            targetDeviceId = localId,
            alg = EdgeQuickPairClient.ALG_X25519_MLKEM768,
            status = "pending",
            createdAtMs = 1L,
            expiresAtMs = 2L,
            callerEphemeralPubKeyB64 = callerPub,
        )
        val transport = QueueTransport(
            EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"accepted"}"""),
            EdgeQuickPairHttpRawResponse(409, """{"ok":false,"error":"pair_request_not_pending"}"""),
        )
        val orch = QuickPairOrchestrator(
            EdgeQuickPairClient(defaultPopSigner = stubSigner, transport = transport),
            FakeKeyExchange(callerPub, responderPub, kemCt, derivedSecret),
        )
        var trustCount = 0
        val ok = orch.acceptPending(baseUrl, localId, item, onTrustEstablished = { _, _, _ -> trustCount++ })
        assertEquals(QuickPairOrchestrationState.ACCEPTED, ok.state)
        assertEquals(1, trustCount)

        val conflict = orch.acceptPending(baseUrl, localId, item, onTrustEstablished = { _, _, _ -> trustCount++ })
        assertEquals(QuickPairOrchestrationState.FAILED, conflict.state)
        assertEquals(1, trustCount)

        var selfPairRejected = false
        try {
            orch.initiateAndPoll(baseUrl, localId, localId)
        } catch (_: IllegalArgumentException) {
            selfPairRejected = true
        }
        assertTrue(selfPairRejected)
    }

    @Test
    fun initiateAndPoll_pollExhaustion_expiredStatus_algMismatch_andMissingKey_neverPersistTrust() {
        var trustedCalled = false

        val timeoutTransport = QueueTransport(
            EdgeQuickPairHttpRawResponse(201, """{"ok":true,"requestId":"$reqId"}"""),
            EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"pending"}"""),
            EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"pending"}"""),
            EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"cancelled"}"""),
        )
        val orchTimeout = QuickPairOrchestrator(
            EdgeQuickPairClient(defaultPopSigner = stubSigner, transport = timeoutTransport),
            FakeKeyExchange(callerPub, responderPub, kemCt, derivedSecret),
            sleepMs = {},
            requestIdGenerator = { reqId },
        )
        val exhausted = orchTimeout.initiateAndPoll(
            baseUrl, localId, peerId, pollIntervalMs = 0L, maxPollAttempts = 2,
            onTrustEstablished = { _, _, _ -> trustedCalled = true },
        )
        assertEquals(QuickPairOrchestrationState.EXPIRED, exhausted.state)
        assertEquals("poll_timeout", exhausted.error)
        assertTrue(timeoutTransport.seenCalls.any { it.startsWith("POST ") && it.endsWith("/v1/pair/cancel") })
        assertFalse(trustedCalled)

        val expiredTransport = QueueTransport(
            EdgeQuickPairHttpRawResponse(201, """{"ok":true,"requestId":"$reqId"}"""),
            EdgeQuickPairHttpRawResponse(200, """{"ok":true,"status":"expired"}"""),
        )
        val orchExpired = QuickPairOrchestrator(
            EdgeQuickPairClient(defaultPopSigner = stubSigner, transport = expiredTransport),
            FakeKeyExchange(callerPub, responderPub, kemCt, derivedSecret),
            sleepMs = {},
            requestIdGenerator = { reqId },
        )
        val expiredRes = orchExpired.initiateAndPoll(
            baseUrl, localId, peerId, pollIntervalMs = 0L,
            onTrustEstablished = { _, _, _ -> trustedCalled = true },
        )
        assertEquals(QuickPairOrchestrationState.EXPIRED, expiredRes.state)
        assertFalse(trustedCalled)

        val missingKeyTransport = QueueTransport(
            EdgeQuickPairHttpRawResponse(201, """{"ok":true,"requestId":"$reqId"}"""),
            EdgeQuickPairHttpRawResponse(
                200,
                """{"ok":true,"status":"accepted","request":{"requestId":"$reqId","callerDeviceId":"$localId","targetDeviceId":"$peerId","alg":"X25519","status":"accepted","createdAtMs":1,"expiresAtMs":2}}""",
            ),
        )
        val orchMissing = QuickPairOrchestrator(
            EdgeQuickPairClient(defaultPopSigner = stubSigner, transport = missingKeyTransport),
            FakeKeyExchange(callerPub, responderPub, kemCt, derivedSecret),
            sleepMs = {},
            requestIdGenerator = { reqId },
        )
        val missingRes = orchMissing.initiateAndPoll(
            baseUrl, localId, peerId, pollIntervalMs = 0L,
            onTrustEstablished = { _, _, _ -> trustedCalled = true },
        )
        assertEquals(QuickPairOrchestrationState.FAILED, missingRes.state)
        assertEquals("missing_responder_ephemeral_key", missingRes.error)
        assertFalse(trustedCalled)

        val mismatchTransport = QueueTransport(
            EdgeQuickPairHttpRawResponse(201, """{"ok":true,"requestId":"$reqId"}"""),
            EdgeQuickPairHttpRawResponse(
                200,
                """{"ok":true,"status":"accepted","request":{"requestId":"$reqId","callerDeviceId":"$localId","targetDeviceId":"$peerId","alg":"X25519","status":"accepted","responderEphemeralPubKeyB64":"$responderPub","createdAtMs":1,"expiresAtMs":2}}""",
            ),
        )
        val orchMismatch = QuickPairOrchestrator(
            EdgeQuickPairClient(defaultPopSigner = stubSigner, transport = mismatchTransport),
            FakeKeyExchange(callerPub, responderPub, kemCt, derivedSecret),
            sleepMs = {},
            requestIdGenerator = { reqId },
        )
        val mismatchRes = orchMismatch.initiateAndPoll(
            baseUrl, localId, peerId, alg = EdgeQuickPairClient.ALG_X25519_MLKEM768, pollIntervalMs = 0L,
            onTrustEstablished = { _, _, _ -> trustedCalled = true },
        )
        assertEquals(QuickPairOrchestrationState.FAILED, mismatchRes.state)
        assertEquals("alg_mismatch", mismatchRes.error)
        assertFalse(trustedCalled)
    }

    @Test
    fun acceptPending_rejectsSelfPairAndWrongTarget() {
        val orch = QuickPairOrchestrator(
            EdgeQuickPairClient(defaultPopSigner = stubSigner, transport = QueueTransport()),
            FakeKeyExchange(callerPub, responderPub, kemCt, derivedSecret),
        )
        val selfItem = EdgeQuickPairItem(
            requestId = reqId,
            callerDeviceId = localId,
            targetDeviceId = localId,
            alg = EdgeQuickPairClient.ALG_X25519,
            status = "pending",
            createdAtMs = 1L,
            expiresAtMs = 2L,
            callerEphemeralPubKeyB64 = callerPub,
        )
        var selfRejected = false
        try {
            orch.acceptPending(baseUrl, localId, selfItem)
        } catch (_: IllegalArgumentException) {
            selfRejected = true
        }
        assertTrue(selfRejected)

        val wrongTargetItem = EdgeQuickPairItem(
            requestId = reqId,
            callerDeviceId = peerId,
            targetDeviceId = "c".repeat(64),
            alg = EdgeQuickPairClient.ALG_X25519,
            status = "pending",
            createdAtMs = 1L,
            expiresAtMs = 2L,
            callerEphemeralPubKeyB64 = callerPub,
        )
        var wrongTargetRejected = false
        try {
            orch.acceptPending(baseUrl, localId, wrongTargetItem)
        } catch (_: IllegalArgumentException) {
            wrongTargetRejected = true
        }
        assertTrue(wrongTargetRejected)
    }
}
