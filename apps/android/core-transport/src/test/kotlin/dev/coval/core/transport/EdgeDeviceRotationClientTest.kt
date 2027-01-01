package dev.coval.core.transport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class EdgeDeviceRotationClientTest {
    private val baseUrl = "https://coval-edge.example.com"

    private class FakePqcIdentityKeyProvider(
        override val algorithm: IdentityKeyAlgorithm,
        private val spkiDer: ByteArray,
    ) : IdentityKeyProvider {
        override val deviceId: String = IdentityKeyAlgorithm.computeDeviceId(spkiDer)
        override fun exportSubjectPublicKeyInfo(): ByteArray = spkiDer.copyOf()

        override fun signData(data: ByteArray): ByteArray {
            val sig = ByteArray(algorithm.maxSignatureBytes)
            val digest = MessageDigest.getInstance("SHA-256").digest(data)
            System.arraycopy(digest, 0, sig, 0, digest.size)
            System.arraycopy(spkiDer, 0, sig, 32, minOf(32, spkiDer.size))
            return sig
        }

        override fun verifyData(data: ByteArray, signature: ByteArray): Boolean =
            signData(data).contentEquals(signature)
    }

    @Test
    fun goldenVectorsMatchCanonicalTranscriptAndSha256() {
        val vectorFile = locateRepoFile("spec/test-vectors/edge-device-rotation-vectors.json")
        val root = Json.parseToJsonElement(vectorFile.readText(Charsets.UTF_8)).jsonObject
        val vectors = root["vectors"]!!.jsonArray
        assertEquals(3, vectors.size)

        for (item in vectors) {
            val obj = item.jsonObject
            val oldId = obj["oldDeviceId"]!!.jsonPrimitive.content
            val newId = obj["newDeviceId"]!!.jsonPrimitive.content
            val newAlg = obj["newAlg"]!!.jsonPrimitive.content
            val ts = obj["timestampMs"]!!.jsonPrimitive.long
            val nonce = obj["nonceHex"]!!.jsonPrimitive.content
            val expectedTranscript = obj["expectedTranscript"]!!.jsonPrimitive.content
            val expectedHash = obj["expectedTranscriptSha256Hex"]!!.jsonPrimitive.content

            val actual = EdgeDeviceRotationCodec.buildTranscript(oldId, newId, newAlg, ts, nonce)
            assertEquals(expectedTranscript, actual)
            val digest = MessageDigest.getInstance("SHA-256").digest(actual.toByteArray(Charsets.UTF_8))
            val actualHash = digest.joinToString("") { "%02x".format(it) }
            assertEquals(expectedHash, actualHash)
        }
    }

    @Test
    fun rotateDeviceKeyEs256ToEs256SendsVerifiedOuterPopAndDualProof() {
        val oldKp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val oldKey = EcdsaP256IdentityKeyProvider(oldKp)
        val oldSpki = oldKey.exportSubjectPublicKeyInfo()
        val newKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val nowMs = 1_767_225_600_000L

        val req = EdgeDeviceRotationCodec.createSignedRequest(
            oldKey = oldKey,
            newKey = newKey,
            timestampMs = nowMs,
            nonceHex = "0123456789abcdef0123456789abcdef",
            label = "Pixel Phone",
            reason = "routine_rotation",
        )
        assertTrue(EdgeDeviceRotationCodec.verifyDualProof(req, oldSpki, "ES256"))

        val outerSigner: EdgeRequestPopSigner = { method, path, body ->
            EdgeDeviceAuthSigner.signEs256(oldKp.private, oldSpki, method, path, body, nowMs)
        }

        var capturedUrl: String? = null
        var outerVerified = false
        var innerVerified = false

        val transport = EdgeDirectoryHttpTransport { method, url, headers, bodyBytes ->
            assertEquals("POST", method)
            capturedUrl = url
            assertFalse(headers.containsKey(EdgeAccountDirectoryClient.ACCESS_JWT_HEADER))
            val body = requireNotNull(bodyBytes)
            val pop = EdgeDeviceRequestHeaders(
                deviceId = headers.getValue(EdgeDeviceRequestHeaders.HEADER_DEVICE_ID),
                alg = headers.getValue(EdgeDeviceRequestHeaders.HEADER_KEY_ALG),
                timestampMs = headers.getValue(EdgeDeviceRequestHeaders.HEADER_TIMESTAMP).toLong(),
                nonceHex = headers.getValue(EdgeDeviceRequestHeaders.HEADER_NONCE),
                signatureB64Url = headers.getValue(EdgeDeviceRequestHeaders.HEADER_SIGNATURE),
            )
            outerVerified = EdgeDeviceAuthSigner.verify(
                pop,
                "POST",
                EdgeAccountDirectoryClient.ROTATE_PATH,
                body,
                oldSpki,
                nowMs = pop.timestampMs,
            ).isValid

            val wireReq = Json.decodeFromString(EdgeRotateDeviceRequest.serializer(), body.toString(Charsets.UTF_8))
            innerVerified = EdgeDeviceRotationCodec.verifyDualProof(wireReq, oldSpki, "ES256")

            val respJson = """
                {
                  "ok": true,
                  "oldDeviceId": "${oldKey.deviceId}",
                  "newDeviceId": "${newKey.deviceId}",
                  "alg": "ES256",
                  "rotatedAtMs": $nowMs,
                  "record": {
                    "deviceId": "${newKey.deviceId}",
                    "alg": "ES256",
                    "spkiBase64": "${req.newDevicePubKeyB64}",
                    "subject": "user@example.com",
                    "enrolledAtMs": $nowMs,
                    "label": "Pixel Phone"
                  }
                }
            """.trimIndent()
            EdgeDirectoryHttpRawResponse(200, respJson)
        }

        val client = EdgeAccountDirectoryClient(defaultPopSigner = outerSigner, transport = transport)
        val outcome = client.rotateDeviceKey(baseUrl, req)

        assertEquals("$baseUrl/v1/devices/rotate", capturedUrl)
        assertTrue(outerVerified)
        assertTrue(innerVerified)
        assertTrue(outcome.ok)
        assertEquals(200, outcome.statusCode)
        assertEquals(oldKey.deviceId, outcome.oldDeviceId)
        assertEquals(newKey.deviceId, outcome.newDeviceId)
        assertEquals("ES256", outcome.alg)
        assertNotNull(outcome.record)
        assertEquals("Pixel Phone", outcome.record?.label)
    }

    @Test
    fun createSignedRequestEs256ToMlDsaPassesDualProofAndDetectsTampering() {
        val oldKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val rng = SecureRandom()
        for ((alg, spkiLen) in listOf(IdentityKeyAlgorithm.ML_DSA_65 to 1952, IdentityKeyAlgorithm.ML_DSA_87 to 2592)) {
            val fakeSpki = ByteArray(spkiLen).also(rng::nextBytes)
            val newPqcKey = FakePqcIdentityKeyProvider(alg, fakeSpki)
            val req = EdgeDeviceRotationCodec.createSignedRequest(
                oldKey = oldKey,
                newKey = newPqcKey,
                timestampMs = 1_767_225_600_000L,
                label = "PQC Upgrade",
                reason = "pqc_migration",
            )
            val verifier = EdgeDeviceRotationPqcVerifier { vAlg, spki, data, sig ->
                vAlg == newPqcKey.wireAlgorithm && spki.contentEquals(fakeSpki) && newPqcKey.verifyData(data, sig)
            }
            assertTrue(EdgeDeviceRotationCodec.verifyDualProof(req, oldKey.exportSubjectPublicKeyInfo(), "ES256", verifier))
            assertFalse(EdgeDeviceRotationCodec.verifyDualProof(req, oldKey.exportSubjectPublicKeyInfo(), "ES256", null))

            val badOld = req.copy(oldPopSignatureB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(64)))
            assertFalse(EdgeDeviceRotationCodec.verifyDualProof(badOld, oldKey.exportSubjectPublicKeyInfo(), "ES256", verifier))

            val badNew = req.copy(newPopSignatureB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(128)))
            assertFalse(EdgeDeviceRotationCodec.verifyDualProof(badNew, oldKey.exportSubjectPublicKeyInfo(), "ES256", verifier))

            val throwingVerifier = EdgeDeviceRotationPqcVerifier { _, _, _, _ -> throw IllegalStateException("boom") }
            assertFalse(EdgeDeviceRotationCodec.verifyDualProof(req, oldKey.exportSubjectPublicKeyInfo(), "ES256", throwingVerifier))
        }
    }

    @Test
    fun rotateDeviceKeyRejectsMissingPopAndSurfacesErrorStatuses() {
        val oldKp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val oldKey = EcdsaP256IdentityKeyProvider(oldKp)
        val oldSpki = oldKey.exportSubjectPublicKeyInfo()
        val newKey = EcdsaP256IdentityKeyProvider.createEphemeral()
        val req = EdgeDeviceRotationCodec.createSignedRequest(oldKey, newKey, 1_767_225_600_000L)

        val noAuthClient = EdgeAccountDirectoryClient(
            transport = EdgeDirectoryHttpTransport { _, _, _, _ -> EdgeDirectoryHttpRawResponse(200, """{"ok":true}""") },
        )
        assertThrows(IllegalArgumentException::class.java) {
            noAuthClient.rotateDeviceKey(baseUrl, req)
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeDeviceRotationCodec.createSignedRequest(oldKey, oldKey, 1_767_225_600_000L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeDeviceRotationCodec.createSignedRequest(oldKey, newKey, 1_767_225_600_000L, label = "bad\nlabel")
        }
        assertThrows(IllegalArgumentException::class.java) {
            EdgeDeviceRotationCodec.validateRequest(req.copy(newDeviceId = "f".repeat(64)))
        }

        val signer: EdgeRequestPopSigner = { m, p, b ->
            EdgeDeviceAuthSigner.signEs256(oldKp.private, oldSpki, m, p, b, 1_767_225_600_000L)
        }
        val rateLimitedClient = EdgeAccountDirectoryClient(
            defaultPopSigner = signer,
            transport = EdgeDirectoryHttpTransport { _, _, _, _ ->
                EdgeDirectoryHttpRawResponse(429, """{"ok":false,"error":"rate_limited","retryAfterSec":42}""", 42)
            },
        )
        val outcome = rateLimitedClient.rotateDeviceKey(baseUrl, req)
        assertFalse(outcome.ok)
        assertEquals(429, outcome.statusCode)
        assertEquals("rate_limited", outcome.error)
        assertEquals(42, outcome.retryAfterSec)

        // Outer PoP deviceId mismatch fails fast before hitting transport.
        val wrongKp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val wrongSpki = EcdsaP256IdentityKeyProvider(wrongKp).exportSubjectPublicKeyInfo()
        var transportHits = 0
        val wrongPopClient = EdgeAccountDirectoryClient(
            defaultPopSigner = { m, p, b -> EdgeDeviceAuthSigner.signEs256(wrongKp.private, wrongSpki, m, p, b, 1_767_225_600_000L) },
            transport = EdgeDirectoryHttpTransport { _, _, _, _ -> transportHits++; EdgeDirectoryHttpRawResponse(200, """{"ok":true}""") },
        )
        assertThrows(IllegalArgumentException::class.java) { wrongPopClient.rotateDeviceKey(baseUrl, req) }
        assertEquals(0, transportHits)

        // Server 200 OK with mismatched newDeviceId fails closed.
        val badEchoClient = EdgeAccountDirectoryClient(
            defaultPopSigner = signer,
            transport = EdgeDirectoryHttpTransport { _, _, _, _ ->
                EdgeDirectoryHttpRawResponse(200, """{"ok":true,"oldDeviceId":"${oldKey.deviceId}","newDeviceId":"${"a".repeat(64)}","alg":"ES256"}""")
            },
        )
        val badEcho = badEchoClient.rotateDeviceKey(baseUrl, req)
        assertFalse(badEcho.ok)
        assertEquals("response_new_device_id_mismatch", badEcho.error)
    }

    private fun locateRepoFile(relativePath: String): File {
        var dir: File? = File(System.getProperty("user.dir")).canonicalFile
        while (dir != null) {
            val candidate = File(dir, relativePath)
            if (candidate.isFile) return candidate
            dir = dir.parentFile
        }
        throw IllegalStateException("Could not locate repo file: $relativePath")
    }
}
