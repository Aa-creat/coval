package dev.coval.core.transport

import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class PeerIdentityRotationBroadcastTest {
    private val testBaseUrl = "https" + "://edge.coval.test"
    private val json = Json { ignoreUnknownKeys = true }

    private fun generateEcP256(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    @Test
    fun rotateEs256_Success_SignsPeerIdentityRotatePayload_AndMigratesRemotePeerTrustStore() {
        val oldKp = generateEcP256()
        val oldSpki = oldKp.public.encoded
        val oldDeviceId = IdentityKeyAlgorithm.computeDeviceId(oldSpki)
        val fixedNowMs = 1_780_000_000_000L
        var newDeviceId: String? = null

        val transport = EdgeDirectoryHttpTransport { _, _, _, bodyBytes ->
            val req = json.decodeFromString(EdgeRotateDeviceRequest.serializer(), bodyBytes!!.toString(Charsets.UTF_8))
            newDeviceId = req.newDeviceId
            EdgeDirectoryHttpRawResponse(
                200,
                """{"ok":true,"oldDeviceId":"${req.oldDeviceId}","newDeviceId":"${req.newDeviceId}","alg":"${req.newAlg}"}""",
            )
        }
        val orchestrator = EdgeDeviceKeyRotationOrchestrator(EdgeAccountDirectoryClient(transport = transport), clockMs = { fixedNowMs })

        var committed = false
        var callbackSawCommitted = false
        var emitted: IdentityRotationPayload? = null

        val outcome = orchestrator.rotateEs256(
            baseUrl = testBaseUrl,
            oldPrivateKey = oldKp.private,
            oldSpkiBytes = oldSpki,
            stageNewKey = {
                val next = generateEcP256()
                next.private to next.public.encoded
            },
            commitStagedKey = { committed = true },
            rollbackStagedKey = {},
            onPeerRotationSigned = { payload ->
                callbackSawCommitted = committed
                emitted = payload
            },
        )

        assertTrue(outcome.ok)
        assertTrue(callbackSawCommitted)
        assertNotNull(emitted)
        assertEquals(oldDeviceId, emitted!!.oldDeviceId)
        assertEquals(newDeviceId, emitted!!.newDeviceId)

        val remoteTrust = QuickPairTrustStore()
        val pairSecret = "e".repeat(64)
        remoteTrust.trust(oldDeviceId, "AndroidPeer", 100L, pairSecret)
        val peerHandler = PeerCryptoControlHandler(remoteTrust)
        val peerOutcome = peerHandler.handleIdentityRotateJson(
            payloadJson = IdentityRotationCodec.toJson(emitted!!),
            authenticatedPeerDeviceId = oldDeviceId,
            peerCurrentSpkiDer = oldSpki,
            nowUnixMs = fixedNowMs + 500L,
            nowMonoMs = 250L,
        )

        assertTrue(peerOutcome.result.applied)
        assertTrue(peerOutcome.result.preservedPairSecret)
        assertFalse(remoteTrust.isTrusted(oldDeviceId))
        assertTrue(remoteTrust.isTrusted(newDeviceId!!))
        assertEquals(pairSecret, remoteTrust.getPairSecretHex(newDeviceId!!))
    }

    @Test
    fun rotateEs256_PeerSigningOrBroadcastThrows_StillCommitsLocalKey() {
        val oldKp = generateEcP256()
        val transport = EdgeDirectoryHttpTransport { _, _, _, bodyBytes ->
            val req = json.decodeFromString(EdgeRotateDeviceRequest.serializer(), bodyBytes!!.toString(Charsets.UTF_8))
            EdgeDirectoryHttpRawResponse(
                200,
                """{"ok":true,"oldDeviceId":"${req.oldDeviceId}","newDeviceId":"${req.newDeviceId}","alg":"${req.newAlg}"}""",
            )
        }

        // Case 1: peer rotation signing throws after Edge accepts -> still commits local key, skips callback.
        var clockCalls = 0
        val signingFailOrchestrator = EdgeDeviceKeyRotationOrchestrator(
            EdgeAccountDirectoryClient(transport = transport),
            clockMs = {
                if (++clockCalls >= 3) throw IllegalStateException("simulated peer signing failure")
                1_780_000_000_000L
            },
        )
        var signingFailCommitted = false
        var signingFailCallbackCount = 0
        val signingFailOutcome = signingFailOrchestrator.rotateEs256(
            baseUrl = testBaseUrl,
            oldPrivateKey = oldKp.private,
            oldSpkiBytes = oldKp.public.encoded,
            stageNewKey = {
                val next = generateEcP256()
                next.private to next.public.encoded
            },
            commitStagedKey = { signingFailCommitted = true },
            rollbackStagedKey = {},
            onPeerRotationSigned = { signingFailCallbackCount++ },
        )
        assertTrue(signingFailOutcome.ok)
        assertTrue(signingFailCommitted)
        assertEquals(0, signingFailCallbackCount)

        // Case 2: broadcast callback throws after local commit -> still returns Ok.
        val orchestrator = EdgeDeviceKeyRotationOrchestrator(EdgeAccountDirectoryClient(transport = transport))
        var committed = false
        var callbackInvoked = false
        val outcome = orchestrator.rotateEs256(
            baseUrl = testBaseUrl,
            oldPrivateKey = oldKp.private,
            oldSpkiBytes = oldKp.public.encoded,
            stageNewKey = {
                val next = generateEcP256()
                next.private to next.public.encoded
            },
            commitStagedKey = { committed = true },
            rollbackStagedKey = {},
            onPeerRotationSigned = {
                callbackInvoked = true
                throw IllegalStateException("simulated broadcast failure")
            },
        )

        assertTrue(outcome.ok)
        assertTrue(committed)
        assertTrue(callbackInvoked)
    }

    @Test
    fun rotateEs256_EdgeRejectOrCommitThrow_NeverInvokesPeerRotationCallback() {
        val oldKp = generateEcP256()
        var callbackCount = 0

        val rejectTransport = EdgeDirectoryHttpTransport { _, _, _, _ ->
            EdgeDirectoryHttpRawResponse(401, """{"error":"unauthorized"}""")
        }
        val rejectOrchestrator = EdgeDeviceKeyRotationOrchestrator(EdgeAccountDirectoryClient(transport = rejectTransport))
        val rejected = rejectOrchestrator.rotateEs256(
            baseUrl = testBaseUrl,
            oldPrivateKey = oldKp.private,
            oldSpkiBytes = oldKp.public.encoded,
            stageNewKey = {
                val next = generateEcP256()
                next.private to next.public.encoded
            },
            commitStagedKey = {},
            rollbackStagedKey = {},
            onPeerRotationSigned = { callbackCount++ },
        )
        assertFalse(rejected.ok)
        assertEquals(0, callbackCount)

        val okTransport = EdgeDirectoryHttpTransport { _, _, _, bodyBytes ->
            val req = json.decodeFromString(EdgeRotateDeviceRequest.serializer(), bodyBytes!!.toString(Charsets.UTF_8))
            EdgeDirectoryHttpRawResponse(
                200,
                """{"ok":true,"oldDeviceId":"${req.oldDeviceId}","newDeviceId":"${req.newDeviceId}","alg":"${req.newAlg}"}""",
            )
        }
        val okOrchestrator = EdgeDeviceKeyRotationOrchestrator(EdgeAccountDirectoryClient(transport = okTransport))
        try {
            okOrchestrator.rotateEs256(
                baseUrl = testBaseUrl,
                oldPrivateKey = oldKp.private,
                oldSpkiBytes = oldKp.public.encoded,
                stageNewKey = {
                    val next = generateEcP256()
                    next.private to next.public.encoded
                },
                commitStagedKey = { throw IOException("simulated keystore failure") },
                rollbackStagedKey = {},
                onPeerRotationSigned = { callbackCount++ },
            )
            fail("Expected IOException from commitStagedKey")
        } catch (_: IOException) {
            // expected
        }
        assertEquals(0, callbackCount)
    }
}
