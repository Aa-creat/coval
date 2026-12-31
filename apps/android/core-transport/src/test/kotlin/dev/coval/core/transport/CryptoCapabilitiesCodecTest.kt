package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CryptoCapabilitiesCodecTest {

    @Test
    fun serializeAndParse_roundTripsHybridPqcCapabilities() {
        val json = CryptoCapabilitiesCodec.serialize(CryptoCapabilities.HYBRID_PQC_DEFAULT)
        val parsed = CryptoCapabilitiesCodec.parse(json)

        assertTrue(parsed is CryptoCapabilitiesParseResult.Ok)
        val value = (parsed as CryptoCapabilitiesParseResult.Ok).value
        assertEquals(1, value.protocolVersion)
        assertEquals(listOf("ML-DSA-65", "ES256"), value.identityAlgs)
        assertEquals(listOf("X25519MLKEM768", "X25519", "P256"), value.kemSuites)
    }

    @Test
    fun parse_emptyObjectFallsBackToLegacyDefault() {
        val parsed = CryptoCapabilitiesCodec.parse("{}")
        assertTrue(parsed is CryptoCapabilitiesParseResult.Ok)
        val value = (parsed as CryptoCapabilitiesParseResult.Ok).value
        assertEquals(1, value.protocolVersion)
        assertEquals(listOf("ES256"), value.identityAlgs)
        assertEquals(listOf("X25519", "P256"), value.kemSuites)
    }

    @Test
    fun parse_filtersUnknownFutureAlgorithmsAndDeduplicates() {
        val json = """
            {
              "protocolVersion": 2,
              "identityAlgs": ["SLH-DSA-256", "ML-DSA-87", "ML-DSA-87", "ES256"],
              "kemSuites": ["FUTURE-KEM-1024", "P256MLKEM768", "X25519"]
            }
        """.trimIndent()

        val parsed = CryptoCapabilitiesCodec.parse(json)
        assertTrue(parsed is CryptoCapabilitiesParseResult.Ok)
        val value = (parsed as CryptoCapabilitiesParseResult.Ok).value
        assertEquals(2, value.protocolVersion)
        assertEquals(listOf("ML-DSA-87", "ES256"), value.identityAlgs)
        assertEquals(listOf("P256MLKEM768", "X25519"), value.kemSuites)
    }

    @Test
    fun negotiate_prefersHybridPqcAndDowngradesGracefullyForLegacyPeer() {
        val hybrid = CryptoCapabilitiesCodec.negotiate(
            CryptoCapabilities.HYBRID_PQC_DEFAULT,
            CryptoCapabilities(2, listOf("ES256", "ML-DSA-65"), listOf("P256", "X25519MLKEM768")),
        )
        assertTrue(hybrid is CryptoNegotiationResult.Ok)
        val hybridSuite = (hybrid as CryptoNegotiationResult.Ok).value
        assertEquals(1, hybridSuite.protocolVersion)
        assertEquals("ML-DSA-65", hybridSuite.identityAlg)
        assertEquals("X25519MLKEM768", hybridSuite.kemSuite)
        assertTrue(hybridSuite.isHybridPqc)

        val legacy = CryptoCapabilitiesCodec.negotiate(
            CryptoCapabilities.HYBRID_PQC_DEFAULT,
            CryptoCapabilities.LEGACY_DEFAULT,
        )
        assertTrue(legacy is CryptoNegotiationResult.Ok)
        val legacySuite = (legacy as CryptoNegotiationResult.Ok).value
        assertEquals("ES256", legacySuite.identityAlg)
        assertEquals("X25519", legacySuite.kemSuite)
        assertFalse(legacySuite.isHybridPqc)
    }

    @Test
    fun negotiate_returnsErrorWhenDisjoint() {
        val local = CryptoCapabilities(1, listOf("ML-DSA-87"), listOf("X25519MLKEM768"))
        val res = CryptoCapabilitiesCodec.negotiate(local, CryptoCapabilities.LEGACY_DEFAULT)
        assertEquals(CryptoNegotiationResult.Err("no_common_identity_alg"), res)
    }

    @Test
    fun parse_rejectsOversizedPayloadAndTooManyEntries() {
        val oversized = " ".repeat(CryptoCapabilitiesCodec.MAX_PAYLOAD_BYTES + 1)
        assertEquals(CryptoCapabilitiesParseResult.Err("empty_payload"), CryptoCapabilitiesCodec.parse(oversized))

        val oversizedJson = "{\"pad\":\"" + "a".repeat(CryptoCapabilitiesCodec.MAX_PAYLOAD_BYTES) + "\"}"
        assertEquals(CryptoCapabilitiesParseResult.Err("payload_too_large"), CryptoCapabilitiesCodec.parse(oversizedJson))

        val tooMany = (1..17).joinToString(",") { "\"ES256\"" }
        val json = """{"identityAlgs":[$tooMany],"kemSuites":["X25519"]}"""
        assertEquals(CryptoCapabilitiesParseResult.Err("algorithm_list_out_of_bounds"), CryptoCapabilitiesCodec.parse(json))
    }
}
