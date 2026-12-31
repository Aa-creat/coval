package dev.coval.core.transport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

class X25519QuickPairKeyExchangeTest {
    private val baseUrl = "https://coval-edge.example.com"
    private val callerId = "a".repeat(64)
    private val responderId = "b".repeat(64)
    private val requestId = "0123456789abcdef0123456789abcdef"

    private val stubSigner: EdgeRequestPopSigner = { _, _, _ ->
        EdgeDeviceRequestHeaders(
            deviceId = callerId,
            alg = "ES256",
            timestampMs = 1_798_000_000_000L,
            nonceHex = "00112233445566778899aabbccddeeff",
            signatureB64Url = "stubsig",
        )
    }

    private class StubPqcKem : QuickPairPqcKemProvider {
        override fun generateKeyPair(): QuickPairPqcKeyPair {
            val priv = ByteArray(32) { (it + 11).toByte() }
            val pub = MessageDigest.getInstance("SHA-256").digest(priv)
            return QuickPairPqcKeyPair(publicKey = pub, privateKey = priv)
        }

        override fun encapsulate(peerPublicKey: ByteArray): QuickPairPqcEncapsulation {
            val ct = ByteArray(32) { (it + 41).toByte() }
            val ss = MessageDigest.getInstance("SHA-256").digest(peerPublicKey + ct)
            return QuickPairPqcEncapsulation(ciphertext = ct, sharedSecret = ss)
        }

        override fun decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray {
            val pub = MessageDigest.getInstance("SHA-256").digest(privateKey)
            return MessageDigest.getInstance("SHA-256").digest(pub + ciphertext)
        }
    }

    @Test
    fun classicalX25519_orchestratorEndToEnd_derivesIdenticalPairSecret() {
        var storedCallerPub: String? = null
        var storedResponderPub: String? = null
        var storedStatus = "pending"

        val transport = EdgeQuickPairHttpTransport { method, url, _, body ->
            when {
                method == "POST" && url.endsWith("/v1/pair/request") -> {
                    val obj = Json.parseToJsonElement(body!!.toString(Charsets.UTF_8)).jsonObject
                    storedCallerPub = obj["callerEphemeralPubKeyB64"]!!.jsonPrimitive.content
                    EdgeQuickPairHttpRawResponse(201, """{"ok":true,"requestId":"$requestId","status":"pending"}""")
                }
                method == "POST" && url.endsWith("/v1/pair/accept") -> {
                    val obj = Json.parseToJsonElement(body!!.toString(Charsets.UTF_8)).jsonObject
                    storedResponderPub = obj["responderEphemeralPubKeyB64"]!!.jsonPrimitive.content
                    storedStatus = "accepted"
                    EdgeQuickPairHttpRawResponse(200, """{"ok":true,"requestId":"$requestId","status":"accepted"}""")
                }
                method == "GET" && url.contains("/v1/pair/status") -> {
                    EdgeQuickPairHttpRawResponse(
                        200,
                        """{"ok":true,"status":"$storedStatus","request":{""" +
                            """"requestId":"$requestId","callerDeviceId":"$callerId","targetDeviceId":"$responderId",""" +
                            """"alg":"X25519","status":"$storedStatus","createdAtMs":10,"expiresAtMs":999999,""" +
                            """"callerEphemeralPubKeyB64":"$storedCallerPub","responderEphemeralPubKeyB64":"$storedResponderPub"}}""",
                    )
                }
                else -> error("Unexpected request: $method $url")
            }
        }

        X25519QuickPairKeyExchange().use { initiatorKex ->
            X25519QuickPairKeyExchange().use { responderKex ->
                val client = EdgeQuickPairClient(defaultPopSigner = stubSigner, transport = transport)
                val responderOrch = QuickPairOrchestrator(client, responderKex, sleepMs = {})

                var responderSecret: String? = null

                // Intercept status poll to let responder accept before initiator completes.
                val acceptingClient = EdgeQuickPairClient(
                    defaultPopSigner = stubSigner,
                    transport = EdgeQuickPairHttpTransport { method, url, headers, body ->
                        if (method == "GET" && url.contains("/v1/pair/status") && storedStatus == "pending") {
                            val pendingItem = EdgeQuickPairItem(
                                requestId = requestId,
                                callerDeviceId = callerId,
                                targetDeviceId = responderId,
                                alg = EdgeQuickPairClient.ALG_X25519,
                                status = "pending",
                                createdAtMs = 10L,
                                expiresAtMs = 999_999L,
                                callerLabel = "Phone",
                                callerEphemeralPubKeyB64 = storedCallerPub,
                            )
                            val respResult = responderOrch.acceptPending(baseUrl, responderId, pendingItem)
                            assertEquals(QuickPairOrchestrationState.ACCEPTED, respResult.state)
                            responderSecret = respResult.pairSecretHex
                        }
                        transport.execute(method, url, headers, body)
                    },
                )

                val initiatorResult = QuickPairOrchestrator(
                    client = acceptingClient,
                    keyExchange = initiatorKex,
                    sleepMs = {},
                    requestIdGenerator = { requestId },
                ).initiateAndPoll(
                    baseUrl = baseUrl,
                    localDeviceId = callerId,
                    targetDeviceId = responderId,
                    alg = EdgeQuickPairClient.ALG_X25519,
                    pollIntervalMs = 0L,
                    maxPollAttempts = 3,
                )

                assertEquals(QuickPairOrchestrationState.ACCEPTED, initiatorResult.state)
                assertNotNull(initiatorResult.pairSecretHex)
                assertEquals(responderSecret, initiatorResult.pairSecretHex)
                assertTrue(QuickPairTrustStoreCodec.isLowerHex64(initiatorResult.pairSecretHex!!))
            }
        }
    }

    @Test
    fun hybridX25519MlKem768_derivesIdenticalPairSecret_andFailsClosedWithoutPqcProvider() {
        var hybridOfferPub: String
        X25519QuickPairKeyExchange(pqcKem = StubPqcKem()).use { initiator ->
            X25519QuickPairKeyExchange(pqcKem = StubPqcKem()).use { responder ->
                val offer = initiator.createOffer(QuickPairKeyDerivation.ALG_X25519_ML_KEM_768)
                hybridOfferPub = offer.callerEphemeralPubKeyB64
                val answer = responder.respond(
                    requestId = requestId,
                    alg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
                    callerDeviceId = callerId,
                    localDeviceId = responderId,
                    callerEphemeralPubKeyB64 = offer.callerEphemeralPubKeyB64,
                )
                assertNotNull(answer.kemCiphertextB64)
                val initiatorSecret = initiator.completeInitiator(
                    requestId = requestId,
                    alg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
                    localDeviceId = callerId,
                    peerDeviceId = responderId,
                    responderEphemeralPubKeyB64 = answer.responderEphemeralPubKeyB64,
                    kemCiphertextB64 = answer.kemCiphertextB64,
                )
                assertEquals(answer.pairSecretHex, initiatorSecret)
                assertTrue(QuickPairTrustStoreCodec.isLowerHex64(initiatorSecret))
            }
        }

        X25519QuickPairKeyExchange(pqcKem = null).use { noPqc ->
            var threwOffer = false
            try {
                noPqc.createOffer(QuickPairKeyDerivation.ALG_X25519_ML_KEM_768)
            } catch (_: UnsupportedOperationException) {
                threwOffer = true
            }
            assertTrue(threwOffer)

            var threwRespond = false
            try {
                noPqc.respond(
                    requestId = requestId,
                    alg = QuickPairKeyDerivation.ALG_X25519_ML_KEM_768,
                    callerDeviceId = callerId,
                    localDeviceId = responderId,
                    callerEphemeralPubKeyB64 = hybridOfferPub,
                )
            } catch (_: UnsupportedOperationException) {
                threwRespond = true
            }
            assertTrue(threwRespond)

            val classicalOffer = noPqc.createOffer(QuickPairKeyDerivation.ALG_X25519)
            val answer = noPqc.respond(
                requestId = requestId,
                alg = QuickPairKeyDerivation.ALG_X25519,
                callerDeviceId = callerId,
                localDeviceId = responderId,
                callerEphemeralPubKeyB64 = classicalOffer.callerEphemeralPubKeyB64,
            )
            assertNull(answer.kemCiphertextB64)
        }
    }

    @Test
    fun close_preventsSubsequentOperations() {
        val kex = X25519QuickPairKeyExchange()
        val offer = kex.createOffer(QuickPairKeyDerivation.ALG_X25519)
        kex.close()

        var threwOffer = false
        try {
            kex.createOffer(QuickPairKeyDerivation.ALG_X25519)
        } catch (_: IllegalStateException) {
            threwOffer = true
        }
        assertTrue(threwOffer)

        var threwRespond = false
        try {
            kex.respond(
                requestId = requestId,
                alg = QuickPairKeyDerivation.ALG_X25519,
                callerDeviceId = callerId,
                localDeviceId = responderId,
                callerEphemeralPubKeyB64 = offer.callerEphemeralPubKeyB64,
            )
        } catch (_: IllegalStateException) {
            threwRespond = true
        }
        assertTrue(threwRespond)

        var threwComplete = false
        try {
            kex.completeInitiator(
                requestId = requestId,
                alg = QuickPairKeyDerivation.ALG_X25519,
                localDeviceId = callerId,
                peerDeviceId = responderId,
                responderEphemeralPubKeyB64 = offer.callerEphemeralPubKeyB64,
                kemCiphertextB64 = null,
            )
        } catch (_: IllegalStateException) {
            threwComplete = true
        }
        assertTrue(threwComplete)
    }
}
