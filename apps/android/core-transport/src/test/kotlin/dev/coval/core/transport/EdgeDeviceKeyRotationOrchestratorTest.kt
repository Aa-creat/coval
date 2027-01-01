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
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class EdgeDeviceKeyRotationOrchestratorTest {
    private val testBaseUrl = "https" + "://edge.coval.test"
    private val json = Json { ignoreUnknownKeys = true }

    private fun generateEcP256(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    @Test
    fun privateKeyIdentityProvider_SignsAndVerifiesIeeeP1363() {
        val kp = generateEcP256()
        val provider = PrivateKeyEs256IdentityKeyProvider(kp.private, kp.public.encoded)
        val payload = "coval-private-key-provider-test".toByteArray(Charsets.UTF_8)
        val sig = provider.signData(payload)
        assertEquals(64, sig.size)
        assertTrue(provider.verifyData(payload, sig))
        assertFalse(provider.verifyData("tampered".toByteArray(Charsets.UTF_8), sig))
    }

    @Test
    fun rotateEs256_Success_SignsDualProof_SubmitsOuterOldPop_AndCommitsLocally() {
        val oldKp = generateEcP256()
        val oldDeviceId = IdentityKeyAlgorithm.computeDeviceId(oldKp.public.encoded)
        var capturedOuterDeviceId: String? = null
        var capturedReq: EdgeRotateDeviceRequest? = null

        val transport = EdgeDirectoryHttpTransport { method, url, headers, bodyBytes ->
            assertEquals("POST", method)
            assertEquals("$testBaseUrl/v1/devices/rotate", url)
            capturedOuterDeviceId = headers["X-Coval-Device-Id"]
            val req = json.decodeFromString(EdgeRotateDeviceRequest.serializer(), bodyBytes!!.toString(Charsets.UTF_8))
            capturedReq = req
            assertTrue(EdgeDeviceRotationCodec.verifyDualProof(req, oldKp.public.encoded, IdentityKeyAlgorithm.ES256.wireName))
            EdgeDirectoryHttpRawResponse(
                statusCode = 200,
                bodyText = """{"ok":true,"oldDeviceId":"${req.oldDeviceId}","newDeviceId":"${req.newDeviceId}","alg":"${req.newAlg}","rotatedAtMs":1770000000000}""",
            )
        }
        val client = EdgeAccountDirectoryClient(transport = transport)
        val orchestrator = EdgeDeviceKeyRotationOrchestrator(client, clockMs = { 1_770_000_000_000L })

        var commits = 0
        var rollbacks = 0
        val outcome = orchestrator.rotateEs256(
            baseUrl = testBaseUrl,
            oldPrivateKey = oldKp.private,
            oldSpkiBytes = oldKp.public.encoded,
            stageNewKey = {
                val next = generateEcP256()
                next.private to next.public.encoded
            },
            commitStagedKey = { commits++ },
            rollbackStagedKey = { rollbacks++ },
            label = "PIXEL-TEST",
            reason = "user_requested_rotation",
        )

        assertTrue(outcome.ok)
        assertEquals(200, outcome.statusCode)
        assertEquals(oldDeviceId, capturedOuterDeviceId)
        assertEquals(oldDeviceId, outcome.oldDeviceId)
        assertNotNull(capturedReq)
        assertEquals(capturedReq!!.newDeviceId, outcome.newDeviceId)
        assertEquals(1, commits)
        assertEquals(0, rollbacks)
    }

    @Test
    fun rotateEs256_RemoteFailure_RollsBackCandidateKey_AndDoesNotCommit() {
        val oldKp = generateEcP256()
        val transport = EdgeDirectoryHttpTransport { _, _, _, _ ->
            EdgeDirectoryHttpRawResponse(403, """{"ok":false,"error":"device_revoked"}""")
        }
        val orchestrator = EdgeDeviceKeyRotationOrchestrator(EdgeAccountDirectoryClient(transport = transport))

        var commits = 0
        var rollbacks = 0
        val outcome = orchestrator.rotateEs256(
            baseUrl = testBaseUrl,
            oldPrivateKey = oldKp.private,
            oldSpkiBytes = oldKp.public.encoded,
            stageNewKey = {
                val next = generateEcP256()
                next.private to next.public.encoded
            },
            commitStagedKey = { commits++ },
            rollbackStagedKey = { rollbacks++ },
        )

        assertFalse(outcome.ok)
        assertEquals(403, outcome.statusCode)
        assertEquals("device_revoked", outcome.error)
        assertEquals(0, commits)
        assertEquals(1, rollbacks)
    }

    @Test
    fun rotateEs256_TransportException_RollsBackCandidateKey_AndRethrows() {
        val oldKp = generateEcP256()
        val transport = EdgeDirectoryHttpTransport { _, _, _, _ ->
            throw IOException("simulated timeout")
        }
        val orchestrator = EdgeDeviceKeyRotationOrchestrator(EdgeAccountDirectoryClient(transport = transport))

        var commits = 0
        var rollbacks = 0
        try {
            orchestrator.rotateEs256(
                baseUrl = testBaseUrl,
                oldPrivateKey = oldKp.private,
                oldSpkiBytes = oldKp.public.encoded,
                stageNewKey = {
                    val next = generateEcP256()
                    next.private to next.public.encoded
                },
                commitStagedKey = { commits++ },
                rollbackStagedKey = { rollbacks++ },
            )
            fail("Expected IOException")
        } catch (_: IOException) {
            // expected
        }
        assertEquals(0, commits)
        assertEquals(1, rollbacks)
    }

    @Test
    fun rotateEs256_CommitFailure_DoesNotRollbackRemoteAcceptedKey() {
        val oldKp = generateEcP256()
        val transport = EdgeDirectoryHttpTransport { _, _, _, bodyBytes ->
            val req = json.decodeFromString(EdgeRotateDeviceRequest.serializer(), bodyBytes!!.toString(Charsets.UTF_8))
            EdgeDirectoryHttpRawResponse(
                200,
                """{"ok":true,"oldDeviceId":"${req.oldDeviceId}","newDeviceId":"${req.newDeviceId}","alg":"${req.newAlg}"}""",
            )
        }
        val orchestrator = EdgeDeviceKeyRotationOrchestrator(EdgeAccountDirectoryClient(transport = transport))

        var rollbacks = 0
        try {
            orchestrator.rotateEs256(
                baseUrl = testBaseUrl,
                oldPrivateKey = oldKp.private,
                oldSpkiBytes = oldKp.public.encoded,
                stageNewKey = {
                    val next = generateEcP256()
                    next.private to next.public.encoded
                },
                commitStagedKey = { throw IllegalStateException("prefs commit failed") },
                rollbackStagedKey = { rollbacks++ },
            )
            fail("Expected IllegalStateException")
        } catch (_: IllegalStateException) {
            // expected
        }
        assertEquals(0, rollbacks)
    }

    @Test
    fun rotateEs256_ConcurrentCall_Returns409RotationInProgress() {
        val oldKp = generateEcP256()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val transport = EdgeDirectoryHttpTransport { _, _, _, bodyBytes ->
            entered.countDown()
            assertTrue(release.await(5, TimeUnit.SECONDS))
            val req = json.decodeFromString(EdgeRotateDeviceRequest.serializer(), bodyBytes!!.toString(Charsets.UTF_8))
            EdgeDirectoryHttpRawResponse(
                200,
                """{"ok":true,"oldDeviceId":"${req.oldDeviceId}","newDeviceId":"${req.newDeviceId}","alg":"${req.newAlg}"}""",
            )
        }
        val orchestrator = EdgeDeviceKeyRotationOrchestrator(EdgeAccountDirectoryClient(transport = transport))

        var firstOutcome: EdgeRotateDeviceOutcome? = null
        val t = Thread {
            firstOutcome = orchestrator.rotateEs256(
                baseUrl = testBaseUrl,
                oldPrivateKey = oldKp.private,
                oldSpkiBytes = oldKp.public.encoded,
                stageNewKey = {
                    val next = generateEcP256()
                    next.private to next.public.encoded
                },
                commitStagedKey = {},
                rollbackStagedKey = {},
            )
        }
        t.start()
        assertTrue(entered.await(5, TimeUnit.SECONDS))

        val second = orchestrator.rotateEs256(
            baseUrl = testBaseUrl,
            oldPrivateKey = oldKp.private,
            oldSpkiBytes = oldKp.public.encoded,
            stageNewKey = {
                val next = generateEcP256()
                next.private to next.public.encoded
            },
            commitStagedKey = {},
            rollbackStagedKey = {},
        )
        assertFalse(second.ok)
        assertEquals(409, second.statusCode)
        assertEquals("rotation_in_progress", second.error)

        release.countDown()
        t.join(5_000)
        assertTrue(firstOutcome?.ok == true)
    }
}
