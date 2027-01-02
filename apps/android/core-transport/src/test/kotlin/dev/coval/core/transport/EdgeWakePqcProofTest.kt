package dev.coval.core.transport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class EdgeWakePqcProofTest {
    private val targetDeviceId = "aa".repeat(32)
    private val nonceHex = "bb".repeat(16)

    private class StubPqcIdentityKeyProvider(
        override val algorithm: IdentityKeyAlgorithm,
        private val spki: ByteArray,
        private val sigLen: Int,
    ) : IdentityKeyProvider {
        override val deviceId: String = IdentityKeyAlgorithm.computeDeviceId(spki)
        var lastSignedData: ByteArray? = null

        override fun exportSubjectPublicKeyInfo(): ByteArray = spki.copyOf()

        override fun signData(data: ByteArray): ByteArray {
            lastSignedData = data.copyOf()
            return ByteArray(sigLen) { idx -> ((idx + 17) and 0xff).toByte() }
        }

        override fun verifyData(data: ByteArray, signature: ByteArray): Boolean =
            signature.size == sigLen
    }

    @Test
    fun buildWakeTranscript_legacyOmitsAlg_asymmetricAppendsAlg() {
        val legacy = EdgeDoorbellClient.buildWakeTranscript(targetDeviceId.uppercase(), 1_797_998_400_000L, nonceHex.uppercase())
        assertEquals("coval-wake-v5|$targetDeviceId|1797998400000|$nonceHex", legacy)
        assertEquals(legacy, EdgeDoorbellClient.buildWakeTranscript(targetDeviceId, 1_797_998_400_000L, nonceHex, "HMAC-SHA256"))
        assertEquals("$legacy|ML-DSA-65", EdgeDoorbellClient.buildWakeTranscript(targetDeviceId, 1_797_998_400_000L, nonceHex, "ML-DSA-65"))
    }

    @Test
    fun computeAsymmetricCallerProofHex_withEs256_signsTranscriptAndVerifies() {
        val kpg = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }
        val kp = kpg.generateKeyPair()
        val provider = PrivateKeyEs256IdentityKeyProvider(kp.private, kp.public.encoded)
        val ts = 1_797_998_400_000L
        val proof = EdgeDoorbellClient.computeAsymmetricCallerProofHex(provider, targetDeviceId, ts, nonceHex)

        assertEquals("ES256", proof.alg)
        assertEquals(128, proof.callerProofHex.length)
        val spki = Base64.getDecoder().decode(proof.callerPubKeyB64)
        assertEquals(provider.deviceId, EdgeEnrollmentCodec.computeDeviceIdFromSpki(spki))

        val sigBytes = proof.callerProofHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val transcript = EdgeDoorbellClient.buildWakeTranscript(targetDeviceId, ts, nonceHex, "ES256")
            .toByteArray(Charsets.UTF_8)
        assertTrue(provider.verifyData(transcript, sigBytes))
    }

    @Test
    fun computeAsymmetricCallerProofHex_andBuildWakeRequestJson_supportsMlDsa65And87() {
        val ml65 = StubPqcIdentityKeyProvider(IdentityKeyAlgorithm.ML_DSA_65, ByteArray(1974) { 0x31 }, 3309)
        val ml87 = StubPqcIdentityKeyProvider(IdentityKeyAlgorithm.ML_DSA_87, ByteArray(2614) { 0x42 }, 4627)

        for (provider in listOf(ml65, ml87)) {
            val proof = EdgeDoorbellClient.computeAsymmetricCallerProofHex(
                provider, targetDeviceId, 1_797_998_400_000L, nonceHex,
            )
            val expectedTranscript = EdgeDoorbellClient.buildWakeTranscript(
                targetDeviceId, 1_797_998_400_000L, nonceHex, provider.wireAlgorithm,
            )
            assertEquals(expectedTranscript, provider.lastSignedData?.toString(Charsets.UTF_8))

            val jsonStr = EdgeDoorbellClient.buildWakeRequestJson(
                targetDeviceIdHex = targetDeviceId,
                wakeTicket = "ticket-pqc",
                timestampMs = 1_797_998_400_000L,
                nonceHex = nonceHex,
                callerProofHex = proof.callerProofHex,
                e2eeDoorbellB64 = "AQIDBA==",
                alg = proof.alg,
                callerPubKeyB64 = proof.callerPubKeyB64,
            )
            val obj = Json.parseToJsonElement(jsonStr).jsonObject
            assertEquals(provider.wireAlgorithm, obj["alg"]?.jsonPrimitive?.content)
            assertEquals(proof.callerPubKeyB64, obj["callerPubKeyB64"]?.jsonPrimitive?.content)
            assertEquals(proof.callerProofHex, obj["callerProofHex"]?.jsonPrimitive?.content)
        }
    }

    @Test
    fun buildWakeRequestJson_legacyOmitsAlgAndCallerPubKeyB64() {
        val jsonStr = EdgeDoorbellClient.buildWakeRequestJson(
            targetDeviceIdHex = targetDeviceId,
            wakeTicket = "ticket-legacy",
            timestampMs = 1_797_998_400_000L,
            nonceHex = nonceHex,
            callerProofHex = "00".repeat(32),
            e2eeDoorbellB64 = "AQIDBA==",
        )
        val obj = Json.parseToJsonElement(jsonStr).jsonObject
        assertFalse(obj.containsKey("alg"))
        assertFalse(obj.containsKey("callerPubKeyB64"))
    }
}
