package dev.coval.core.transport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class EdgePqcAlgorithmAgileClientTest {
    private val fixedNowMs = 1_800_000_000_000L
    private val edgeBaseUrl = "https://edge.coval.example"

    private class SyntheticPqcIdentityProvider(
        override val algorithm: IdentityKeyAlgorithm,
        seed: String,
    ) : IdentityKeyProvider {
        private val spki = "synthetic-spki|${algorithm.wireName}|$seed".toByteArray(Charsets.UTF_8)
        override val deviceId: String = IdentityKeyAlgorithm.computeDeviceId(spki)

        override fun exportSubjectPublicKeyInfo(): ByteArray = spki.copyOf()

        override fun signData(data: ByteArray): ByteArray = computeTag(wireAlgorithm, spki, data)

        override fun verifyData(data: ByteArray, signature: ByteArray): Boolean =
            MessageDigest.isEqual(computeTag(wireAlgorithm, spki, data), signature)

        companion object {
            fun verify(alg: String, spki: ByteArray, msg: ByteArray, sig: ByteArray): Boolean =
                MessageDigest.isEqual(computeTag(alg, spki, msg), sig)

            private fun computeTag(alg: String, spki: ByteArray, msg: ByteArray): ByteArray {
                val keyMaterial = alg.toByteArray(Charsets.UTF_8) + spki
                val key = MessageDigest.getInstance("SHA-256").digest(keyMaterial)
                val mac = Mac.getInstance("HmacSHA256")
                mac.init(SecretKeySpec(key, "HmacSHA256"))
                return mac.doFinal(msg)
            }
        }
    }

    private class MismatchedDeviceIdProvider(
        private val inner: IdentityKeyProvider,
    ) : IdentityKeyProvider {
        override val algorithm: IdentityKeyAlgorithm get() = inner.algorithm
        override val deviceId: String get() = "0".repeat(64)
        override fun exportSubjectPublicKeyInfo(): ByteArray = inner.exportSubjectPublicKeyInfo()
        override fun signData(data: ByteArray): ByteArray = inner.signData(data)
        override fun verifyData(data: ByteArray, signature: ByteArray): Boolean = inner.verifyData(data, signature)
    }

    private class EmptySignatureProvider(
        private val inner: IdentityKeyProvider,
    ) : IdentityKeyProvider {
        override val algorithm: IdentityKeyAlgorithm get() = inner.algorithm
        override val deviceId: String get() = inner.deviceId
        override fun exportSubjectPublicKeyInfo(): ByteArray = inner.exportSubjectPublicKeyInfo()
        override fun signData(data: ByteArray): ByteArray = ByteArray(0)
        override fun verifyData(data: ByteArray, signature: ByteArray): Boolean = false
    }

    @Test
    fun `EdgeEnrollmentCodec createEnrollRequest supports ML-DSA-65 and ML-DSA-87 and rejects mismatched deviceId`() {
        val ml65 = SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.ML_DSA_65, "ml65-enroll")
        val ml87 = SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.ML_DSA_87, "ml87-enroll")

        val req65 = EdgeEnrollmentCodec.createEnrollRequest(ml65, fixedNowMs)
        val req87 = EdgeEnrollmentCodec.createEnrollRequest(ml87, fixedNowMs)

        assertEquals("ML-DSA-65", req65.alg)
        assertEquals(ml65.deviceId, req65.deviceId)
        assertEquals("ML-DSA-87", req87.alg)
        assertEquals(ml87.deviceId, req87.deviceId)

        assertTrue(
            EdgeEnrollmentCodec.verifyEnrollRequest(
                req65, fixedNowMs, customVerifier = SyntheticPqcIdentityProvider::verify,
            ).isValid,
        )
        assertTrue(
            EdgeEnrollmentCodec.verifyEnrollRequest(
                req87, fixedNowMs, customVerifier = SyntheticPqcIdentityProvider::verify,
            ).isValid,
        )

        assertThrows(IllegalArgumentException::class.java) {
            EdgeEnrollmentCodec.createEnrollRequest(MismatchedDeviceIdProvider(ml65), fixedNowMs)
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeEnrollmentCodec.createEnrollRequest(EmptySignatureProvider(ml65), fixedNowMs)
        }
    }

    @Test
    fun `EdgeDeviceAuthSigner sign supports PQC and rejects tampered body or mismatched deviceId`() {
        val ml65 = SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.ML_DSA_65, "ml65-pop")
        val body = """{"target":"abc"}""".toByteArray(Charsets.UTF_8)

        val headers = EdgeDeviceAuthSigner.sign(ml65, "POST", "/v1/devices/rotate", body, fixedNowMs)
        assertEquals("ML-DSA-65", headers.alg)
        assertEquals(ml65.deviceId, headers.deviceId)

        val ok = EdgeDeviceAuthSigner.verify(
            headers = headers,
            method = "POST",
            path = "/v1/devices/rotate",
            body = body,
            expectedSpkiBytes = ml65.exportSubjectPublicKeyInfo(),
            nowMs = fixedNowMs,
            pqcVerifier = SyntheticPqcIdentityProvider::verify,
        )
        assertTrue(ok.isValid)

        val tampered = EdgeDeviceAuthSigner.verify(
            headers = headers,
            method = "POST",
            path = "/v1/devices/rotate",
            body = """{"target":"xyz"}""".toByteArray(Charsets.UTF_8),
            expectedSpkiBytes = ml65.exportSubjectPublicKeyInfo(),
            nowMs = fixedNowMs,
            pqcVerifier = SyntheticPqcIdentityProvider::verify,
        )
        assertFalse(tampered.isValid)
        assertEquals("invalid_signature", tampered.errorCode)

        assertThrows(IllegalArgumentException::class.java) {
            EdgeDeviceAuthSigner.sign(
                MismatchedDeviceIdProvider(ml65), "GET", "/v1/devices", ByteArray(0), fixedNowMs,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeDeviceAuthSigner.sign(
                EmptySignatureProvider(ml65), "GET", "/v1/devices", ByteArray(0), fixedNowMs,
            )
        }
    }

    @Test
    fun `EdgeBrowserEnrollClient complete enrolls ML-DSA-65 with verified PoP`() {
        val ml65 = SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.ML_DSA_65, "ml65-browser")
        var capturedBody: String? = null
        val transport = EdgeDirectoryHttpTransport { method, url, _, bodyBytes ->
            assertEquals("POST", method)
            assertTrue(url.endsWith("/v1/auth/enroll/complete"))
            capturedBody = bodyBytes?.toString(Charsets.UTF_8)
            EdgeDirectoryHttpRawResponse(
                statusCode = 200,
                bodyText = """{"ok":true,"deviceId":"${ml65.deviceId}","alg":"ML-DSA-65","enrolledAtMs":$fixedNowMs}""",
            )
        }

        val client = EdgeBrowserEnrollClient(transport = transport, clockMs = { fixedNowMs })
        val outcome = client.complete(
            baseUrl = edgeBaseUrl,
            authorizationCode = "code-pqc-456",
            codeVerifier = "v".repeat(43),
            redirectUri = "coval://edge-enroll",
            identity = ml65,
            deviceLabel = "Android-PQC",
        )

        assertTrue(outcome.ok)
        assertEquals("ML-DSA-65", outcome.alg)
        assertEquals(ml65.deviceId, outcome.deviceId)
        assertNotNull(capturedBody)

        val root = Json.parseToJsonElement(capturedBody!!).jsonObject
        assertEquals("ML-DSA-65", root["alg"]!!.jsonPrimitive.content)
        assertEquals("Android-PQC", root["label"]!!.jsonPrimitive.content)

        val enrollReq = EdgeEnrollmentRequest(
            deviceId = root["deviceId"]!!.jsonPrimitive.content,
            alg = root["alg"]!!.jsonPrimitive.content,
            devicePubKeyB64 = root["devicePubKeyB64"]!!.jsonPrimitive.content,
            timestampMs = root["timestampMs"]!!.jsonPrimitive.long,
            nonceHex = root["nonceHex"]!!.jsonPrimitive.content,
            popSignatureB64Url = root["popSignatureB64Url"]!!.jsonPrimitive.content,
        )
        assertTrue(
            EdgeEnrollmentCodec.verifyEnrollRequest(
                enrollReq, fixedNowMs, customVerifier = SyntheticPqcIdentityProvider::verify,
            ).isValid,
        )
    }

    @Test
    fun `EdgeDeviceKeyRotationOrchestrator rotate supports ES256 to ML-DSA-65 and ML-DSA-65 to ML-DSA-87`() {
        val es256 = EcdsaP256IdentityKeyProvider.createEphemeral()
        val ml65 = SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.ML_DSA_65, "rot-ml65")
        val ml87 = SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.ML_DSA_87, "rot-ml87")

        var capturedPopAlg: String? = null
        val transport = EdgeDirectoryHttpTransport { _, _, headers, bodyBytes ->
            capturedPopAlg = headers[EdgeDeviceRequestHeaders.HEADER_KEY_ALG]
            val root = Json.parseToJsonElement(bodyBytes!!.toString(Charsets.UTF_8)).jsonObject
            val oldId = root["oldDeviceId"]!!.jsonPrimitive.content
            val newId = root["newDeviceId"]!!.jsonPrimitive.content
            val newAlg = root["newAlg"]!!.jsonPrimitive.content
            EdgeDirectoryHttpRawResponse(
                statusCode = 200,
                bodyText = """{"ok":true,"oldDeviceId":"$oldId","newDeviceId":"$newId","alg":"$newAlg","rotatedAtMs":$fixedNowMs}""",
            )
        }

        val dirClient = EdgeAccountDirectoryClient(transport = transport)
        val orchestrator = EdgeDeviceKeyRotationOrchestrator(dirClient, clockMs = { fixedNowMs })

        // Step 1: ES256 -> ML-DSA-65
        var committed1 = false
        var broadcast1: IdentityRotationPayload? = null
        val out1 = orchestrator.rotate(
            baseUrl = edgeBaseUrl,
            oldKey = es256,
            stageNewKey = { ml65 },
            commitStagedKey = { committed1 = true },
            rollbackStagedKey = { error("Should not rollback") },
            label = "Android-PQC",
            reason = "pqc_upgrade",
            onPeerRotationSigned = { broadcast1 = it },
        )

        assertTrue(out1.ok)
        assertTrue(committed1)
        assertEquals("ES256", capturedPopAlg)
        assertEquals("ML-DSA-65", out1.alg)
        val verified1 = requireNotNull(broadcast1)
        assertEquals("ML-DSA-65", verified1.newAlg)
        assertTrue(
            IdentityRotationCodec.verify(
                payload = verified1,
                oldSpkiDer = es256.exportSubjectPublicKeyInfo(),
                nowMs = fixedNowMs,
                customVerifier = SyntheticPqcIdentityProvider::verify,
            ).isValid,
        )

        // Step 2: ML-DSA-65 -> ML-DSA-87 (outer PoP signed with ML-DSA-65!)
        var committed2 = false
        var broadcast2: IdentityRotationPayload? = null
        val out2 = orchestrator.rotate(
            baseUrl = edgeBaseUrl,
            oldKey = ml65,
            stageNewKey = { ml87 },
            commitStagedKey = { committed2 = true },
            rollbackStagedKey = { error("Should not rollback") },
            label = "Android-PQC-L5",
            reason = "pqc_level_upgrade",
            onPeerRotationSigned = { broadcast2 = it },
        )

        assertTrue(out2.ok)
        assertTrue(committed2)
        assertEquals("ML-DSA-65", capturedPopAlg)
        assertEquals("ML-DSA-87", out2.alg)
        val verified2 = requireNotNull(broadcast2)
        assertEquals(ml65.deviceId, verified2.oldDeviceId)
        assertEquals(ml87.deviceId, verified2.newDeviceId)
        assertEquals("ML-DSA-87", verified2.newAlg)
    }

    @Test
    fun `EdgeDeviceKeyRotationOrchestrator rotate rolls back and suppresses broadcast on Edge reject`() {
        val ml65 = SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.ML_DSA_65, "old-ml65")
        val ml87 = SyntheticPqcIdentityProvider(IdentityKeyAlgorithm.ML_DSA_87, "new-ml87")

        val transport = EdgeDirectoryHttpTransport { _, _, _, _ ->
            EdgeDirectoryHttpRawResponse(
                statusCode = 403,
                bodyText = """{"ok":false,"error":"device_revoked"}""",
            )
        }

        val dirClient = EdgeAccountDirectoryClient(transport = transport)
        val orchestrator = EdgeDeviceKeyRotationOrchestrator(dirClient, clockMs = { fixedNowMs })

        var rolledBack = false
        var committed = false
        var broadcastCalled = false

        val outcome = orchestrator.rotate(
            baseUrl = edgeBaseUrl,
            oldKey = ml65,
            stageNewKey = { ml87 },
            commitStagedKey = { committed = true },
            rollbackStagedKey = { rolledBack = true },
            onPeerRotationSigned = { broadcastCalled = true },
        )

        assertFalse(outcome.ok)
        assertEquals(403, outcome.statusCode)
        assertTrue(rolledBack)
        assertFalse(committed)
        assertFalse(broadcastCalled)
    }
}
