package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class QuickPairConsentSessionTest {
    private val baseUrl = "https://coval-edge.example.com"
    private val localId = "a".repeat(64)
    private val peerId = "b".repeat(64)
    private val otherId = "c".repeat(64)
    private val revokedId = "d".repeat(64)
    private val reqId = "0123456789abcdef0123456789abcdef"
    private val callerPub = "A".repeat(43)
    private val responderPub = "B".repeat(43)
    private val kemCt = "C".repeat(64)
    private val derivedSecret = "7".repeat(64)

    private fun generateEcKeyPair() = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    private class FakeKeyExchange(
        private val callerPub: String,
        private val responderPub: String,
        private val kemCt: String?,
        private val secret: String,
    ) : QuickPairKeyExchange {
        var lastOfferAlg: String? = null

        override fun createOffer(alg: String): QuickPairInitiatorOffer {
            lastOfferAlg = alg
            return QuickPairInitiatorOffer(callerPub)
        }

        override fun completeInitiator(
            requestId: String,
            alg: String,
            localDeviceId: String,
            peerDeviceId: String,
            responderEphemeralPubKeyB64: String,
            kemCiphertextB64: String?,
        ): String = secret

        override fun respond(
            requestId: String,
            alg: String,
            callerDeviceId: String,
            localDeviceId: String,
            callerEphemeralPubKeyB64: String,
        ): QuickPairResponderAnswer = QuickPairResponderAnswer(responderPub, kemCt, secret)
    }

    @Test
    fun refresh_projectsDirectoryAndPendingPromptsIntoConsentSnapshot() {
        val kp = generateEcKeyPair()
        val dirClient = EdgeAccountDirectoryClient(
            transport = EdgeDirectoryHttpTransport { _, _, _, _ ->
                EdgeDirectoryHttpRawResponse(
                    200,
                    """{"ok":true,"subject":"user@example.com","devices":[""" +
                        """{"deviceId":"$localId","alg":"ES256","spkiBase64":"k1","label":"This Phone","subject":"user@example.com","enrolledAtMs":1,"revokedAtMs":null},""" +
                        """{"deviceId":"$peerId","alg":"ES256","spkiBase64":"k2","label":"Desktop","subject":"user@example.com","enrolledAtMs":2,"revokedAtMs":null},""" +
                        """{"deviceId":"$revokedId","alg":"ES256","spkiBase64":"k3","label":"Old Tablet","subject":"user@example.com","enrolledAtMs":3,"revokedAtMs":99}""" +
                        """]}""",
                )
            },
        )
        val qpClient = EdgeQuickPairClient(
            transport = EdgeQuickPairHttpTransport { _, _, _, _ ->
                EdgeQuickPairHttpRawResponse(
                    200,
                    """{"ok":true,"requests":[{"requestId":"$reqId","callerDeviceId":"$peerId","targetDeviceId":"$localId",""" +
                        """"alg":"X25519MLKEM768","status":"pending","createdAtMs":100,"expiresAtMs":60000,""" +
                        """"callerLabel":"Desktop","callerEphemeralPubKeyB64":"$callerPub"}]}""",
                )
            },
        )
        val store = QuickPairTrustStore()
        val service = SameAccountDirectorySyncService(dirClient, qpClient, clockMs = { 1_798_000_000_000L })
        val bridge = QuickPairTrustStoreBridge(service, store)
        val orchestrator = QuickPairOrchestrator(qpClient, FakeKeyExchange(callerPub, responderPub, kemCt, derivedSecret), sleepMs = {})
        val session = QuickPairConsentSession(service, bridge, store, orchestrator, clockMs = { 1_000L })

        val result = session.refresh(baseUrl, localId, kp)
        assertTrue(result.directory.ok)
        assertNotNull(result.consentSnapshot)
        val snap = result.consentSnapshot!!
        assertEquals(0, snap.pairedDevices.size)
        assertEquals(1, snap.quickPairCandidates.size)
        assertEquals(peerId, snap.quickPairCandidates[0].deviceId)
        assertEquals(1, snap.revokedDevices.size)
        assertEquals(1, snap.incomingPrompts.size)
        assertTrue(snap.incomingPrompts[0].isHybridPqc)
    }

    @Test
    fun refresh_returnsNullConsentSnapshotWhenPendingFetchFails() {
        val kp = generateEcKeyPair()
        val dirClient = EdgeAccountDirectoryClient(
            transport = EdgeDirectoryHttpTransport { _, _, _, _ ->
                EdgeDirectoryHttpRawResponse(
                    200,
                    """{"ok":true,"subject":"user@example.com","devices":[""" +
                        """{"deviceId":"$localId","alg":"ES256","spkiBase64":"k1","label":"This Phone","subject":"user@example.com","enrolledAtMs":1,"revokedAtMs":null}""" +
                        """]}""",
                )
            },
        )
        val qpClient = EdgeQuickPairClient(
            transport = EdgeQuickPairHttpTransport { _, _, _, _ ->
                EdgeQuickPairHttpRawResponse(503, """{"error":"service_unavailable"}""")
            },
        )
        val store = QuickPairTrustStore()
        val service = SameAccountDirectorySyncService(dirClient, qpClient, clockMs = { 1_798_000_000_000L })
        val bridge = QuickPairTrustStoreBridge(service, store)
        val orchestrator = QuickPairOrchestrator(qpClient, FakeKeyExchange(callerPub, responderPub, null, derivedSecret), sleepMs = {})
        val session = QuickPairConsentSession(service, bridge, store, orchestrator)

        val result = session.refresh(baseUrl, localId, kp)
        assertTrue(result.directory.ok)
        assertNotNull(result.pending)
        assertFalse(result.pending!!.ok)
        assertNull(result.consentSnapshot)
    }

    @Test
    fun initiateQuickPair_negotiatesHybridPqc_andFailsClosedOnPolicyOrLocalRevocation() {
        val kp = generateEcKeyPair()
        var requestCalls = 0
        val dirClient = EdgeAccountDirectoryClient(
            transport = EdgeDirectoryHttpTransport { _, _, _, _ -> error("Unexpected directory call") },
        )
        val qpClient = EdgeQuickPairClient(
            transport = EdgeQuickPairHttpTransport { method, url, _, _ ->
                requestCalls++
                when {
                    method == "POST" && url.endsWith("/v1/pair/request") ->
                        EdgeQuickPairHttpRawResponse(201, """{"ok":true,"requestId":"$reqId","status":"pending"}""")
                    method == "GET" && url.contains("/v1/pair/status") ->
                        EdgeQuickPairHttpRawResponse(
                            200,
                            """{"ok":true,"status":"accepted","request":{"requestId":"$reqId","callerDeviceId":"$localId",""" +
                                """"targetDeviceId":"$peerId","alg":"X25519MLKEM768","status":"accepted","createdAtMs":10,"expiresAtMs":999999,""" +
                                """"callerEphemeralPubKeyB64":"$callerPub","responderEphemeralPubKeyB64":"$responderPub","kemCiphertextB64":"$kemCt"}}""",
                        )
                    else -> error("Unexpected: $method $url")
                }
            },
        )
        val kex = FakeKeyExchange(callerPub, responderPub, kemCt, derivedSecret)
        val store = QuickPairTrustStore()
        store.revoke(revokedId)
        val service = SameAccountDirectorySyncService(dirClient, qpClient, clockMs = { 1_798_000_000_000L })
        val bridge = QuickPairTrustStoreBridge(service, store, monoNowMs = { 500L })
        val orchestrator = QuickPairOrchestrator(qpClient, kex, sleepMs = {}, requestIdGenerator = { reqId })
        val session = QuickPairConsentSession(service, bridge, store, orchestrator)

        var threwPqc = false
        try {
            session.initiateQuickPair(
                baseUrl = baseUrl,
                localDeviceId = localId,
                keyPair = kp,
                targetDeviceId = peerId,
                localSupportsPqc = true,
                peerSupportedAlgs = listOf(QuickPairKeyDerivation.ALG_X25519),
                requirePqc = true,
            )
        } catch (_: IllegalStateException) {
            threwPqc = true
        }
        assertTrue(threwPqc)
        assertEquals(0, requestCalls)

        var threwRevoked = false
        try {
            session.initiateQuickPair(
                baseUrl = baseUrl,
                localDeviceId = localId,
                keyPair = kp,
                targetDeviceId = revokedId,
                allowRePairPreviouslyRevoked = false,
            )
        } catch (_: IllegalStateException) {
            threwRevoked = true
        }
        assertTrue(threwRevoked)
        assertEquals(0, requestCalls)

        val outcome = session.initiateQuickPair(
            baseUrl = baseUrl,
            localDeviceId = localId,
            keyPair = kp,
            targetDeviceId = peerId,
            targetDisplayName = "Desktop",
            localSupportsPqc = true,
            peerSupportedAlgs = listOf(QuickPairKeyDerivation.ALG_X25519, QuickPairKeyDerivation.ALG_X25519_ML_KEM_768),
            pollIntervalMs = 0L,
            maxPollAttempts = 2,
        )
        assertEquals(QuickPairOrchestrationState.ACCEPTED, outcome.state)
        assertEquals(QuickPairKeyDerivation.ALG_X25519_ML_KEM_768, kex.lastOfferAlg)
        assertTrue(store.isTrusted(peerId))
    }

    @Test
    fun approveRejectAndRevoke_enforcePolicyConsistencyAndLocalRevocationBeforeNetwork() {
        val kp = generateEcKeyPair()
        var acceptCalls = 0
        val dirClient = EdgeAccountDirectoryClient(
            transport = EdgeDirectoryHttpTransport { _, _, _, _ ->
                EdgeDirectoryHttpRawResponse(200, """{"ok":true,"deviceId":"$peerId","revokedAtMs":9999}""")
            },
        )
        val qpClient = EdgeQuickPairClient(
            transport = EdgeQuickPairHttpTransport { method, url, _, _ ->
                when {
                    method == "POST" && url.endsWith("/v1/pair/accept") -> {
                        acceptCalls++
                        EdgeQuickPairHttpRawResponse(200, """{"ok":true,"requestId":"$reqId","status":"accepted"}""")
                    }
                    method == "POST" && url.endsWith("/v1/pair/reject") ->
                        EdgeQuickPairHttpRawResponse(200, """{"ok":true,"requestId":"$reqId","status":"rejected"}""")
                    else -> error("Unexpected: $method $url")
                }
            },
        )
        val store = QuickPairTrustStore()
        store.revoke(peerId)
        val service = SameAccountDirectorySyncService(dirClient, qpClient, clockMs = { 1_798_000_000_000L })
        val bridge = QuickPairTrustStoreBridge(service, store, monoNowMs = { 900L })
        val orchestrator = QuickPairOrchestrator(qpClient, FakeKeyExchange(callerPub, responderPub, null, derivedSecret), sleepMs = {})
        val session = QuickPairConsentSession(service, bridge, store, orchestrator)

        val prompt = QuickPairIncomingPrompt(
            requestId = reqId,
            callerDeviceId = peerId,
            callerDisplayName = "Desktop",
            alg = EdgeQuickPairClient.ALG_X25519,
            isHybridPqc = false,
            remainingMs = 30_000L,
            requiresRePairConfirmation = true,
            rawItem = EdgeQuickPairItem(
                requestId = reqId,
                callerDeviceId = peerId,
                targetDeviceId = localId,
                alg = EdgeQuickPairClient.ALG_X25519,
                status = "pending",
                createdAtMs = 10L,
                expiresAtMs = 60_000L,
                callerLabel = "Desktop",
                callerEphemeralPubKeyB64 = callerPub,
            ),
        )

        // 1. Mismatched prompt.callerDeviceId vs rawItem.callerDeviceId fails closed before network.
        var mismatched = false
        try {
            session.approveIncoming(baseUrl, localId, kp, prompt.copy(callerDeviceId = otherId), allowRePairPreviouslyRevoked = true)
        } catch (_: IllegalArgumentException) {
            mismatched = true
        }
        assertTrue(mismatched)
        assertEquals(0, acceptCalls)

        // 2. Inbound PQC policy violation (requirePqc=true against classical X25519) fails closed before network.
        var pqcRejected = false
        try {
            session.approveIncoming(
                baseUrl = baseUrl,
                localDeviceId = localId,
                keyPair = kp,
                prompt = prompt,
                allowRePairPreviouslyRevoked = true,
                localSupportsPqc = true,
                requirePqc = true,
            )
        } catch (_: IllegalStateException) {
            pqcRejected = true
        }
        assertTrue(pqcRejected)
        assertEquals(0, acceptCalls)

        // 3. Local revocation gate fails closed before network.
        var blocked = false
        try {
            session.approveIncoming(baseUrl, localId, kp, prompt, allowRePairPreviouslyRevoked = false)
        } catch (_: IllegalStateException) {
            blocked = true
        }
        assertTrue(blocked)
        assertEquals(0, acceptCalls)

        // 4. Explicit re-pair succeeds and invokes /v1/pair/accept once.
        val rePaired = session.approveIncoming(baseUrl, localId, kp, prompt, allowRePairPreviouslyRevoked = true)
        assertEquals(QuickPairOrchestrationState.ACCEPTED, rePaired.state)
        assertEquals(1, acceptCalls)
        assertTrue(store.isTrusted(peerId))
        assertFalse(store.isRevoked(peerId))

        val rejected = session.rejectIncoming(baseUrl, kp, reqId)
        assertTrue(rejected.ok)

        val revoked = session.revokeDevice(baseUrl, kp, peerId, "lost")
        assertTrue(revoked.ok)
        assertFalse(store.isTrusted(peerId))
        assertTrue(store.isRevoked(peerId))
    }
}
