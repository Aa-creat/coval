package dev.coval.core.transport

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray

data class CryptoCapabilities(
    val protocolVersion: Int,
    val identityAlgs: List<String>,
    val kemSuites: List<String>,
) {
    companion object {
        val LEGACY_DEFAULT = CryptoCapabilities(
            protocolVersion = CryptoCapabilitiesCodec.CURRENT_PROTOCOL_VERSION,
            identityAlgs = listOf(CryptoCapabilitiesCodec.IDENTITY_ES256),
            kemSuites = listOf(CryptoCapabilitiesCodec.KEM_X25519, CryptoCapabilitiesCodec.KEM_P256),
        )

        val HYBRID_PQC_DEFAULT = CryptoCapabilities(
            protocolVersion = CryptoCapabilitiesCodec.CURRENT_PROTOCOL_VERSION,
            identityAlgs = listOf(
                CryptoCapabilitiesCodec.IDENTITY_ML_DSA_65,
                CryptoCapabilitiesCodec.IDENTITY_ES256,
            ),
            kemSuites = listOf(
                CryptoCapabilitiesCodec.KEM_X25519_MLKEM768,
                CryptoCapabilitiesCodec.KEM_X25519,
                CryptoCapabilitiesCodec.KEM_P256,
            ),
        )
    }
}

data class NegotiatedCryptoSuite(
    val protocolVersion: Int,
    val identityAlg: String,
    val kemSuite: String,
    val isHybridPqc: Boolean,
)

sealed interface CryptoCapabilitiesParseResult {
    data class Ok(val value: CryptoCapabilities) : CryptoCapabilitiesParseResult
    data class Err(val code: String) : CryptoCapabilitiesParseResult
}

sealed interface CryptoNegotiationResult {
    data class Ok(val value: NegotiatedCryptoSuite) : CryptoNegotiationResult
    data class Err(val code: String) : CryptoNegotiationResult
}

object CryptoCapabilitiesCodec {
    const val CURRENT_PROTOCOL_VERSION = 1
    const val MAX_PAYLOAD_BYTES = 4096
    const val MAX_ALGORITHMS_PER_LIST = 16
    const val MAX_ALGORITHM_NAME_LENGTH = 48

    const val IDENTITY_ML_DSA_87 = "ML-DSA-87"
    const val IDENTITY_ML_DSA_65 = "ML-DSA-65"
    const val IDENTITY_ES256 = "ES256"

    const val KEM_X25519_MLKEM768 = "X25519MLKEM768"
    const val KEM_P256_MLKEM768 = "P256MLKEM768"
    const val KEM_X25519 = "X25519"
    const val KEM_P256 = "P256"

    private val identityPreferenceOrder = listOf(
        IDENTITY_ML_DSA_87,
        IDENTITY_ML_DSA_65,
        IDENTITY_ES256,
    )

    private val kemPreferenceOrder = listOf(
        KEM_X25519_MLKEM768,
        KEM_P256_MLKEM768,
        KEM_X25519,
        KEM_P256,
    )

    private val supportedIdentityAlgs = identityPreferenceOrder.toSet()
    private val supportedKemSuites = kemPreferenceOrder.toSet()

    fun serialize(capabilities: CryptoCapabilities): String {
        require(capabilities.protocolVersion >= 1) { "protocolVersion must be >= 1" }
        val idAlgs = validateOutgoingList(capabilities.identityAlgs, supportedIdentityAlgs, "identityAlgs")
        val kemSuites = validateOutgoingList(capabilities.kemSuites, supportedKemSuites, "kemSuites")

        val json = buildJsonObject {
            put("protocolVersion", capabilities.protocolVersion)
            putJsonArray("identityAlgs") { idAlgs.forEach { add(JsonPrimitive(it)) } }
            putJsonArray("kemSuites") { kemSuites.forEach { add(JsonPrimitive(it)) } }
        }.toString()

        require(json.toByteArray(Charsets.UTF_8).size <= MAX_PAYLOAD_BYTES) {
            "Serialized capabilities exceed $MAX_PAYLOAD_BYTES bytes"
        }
        return json
    }

    fun parse(json: String): CryptoCapabilitiesParseResult {
        if (json.isBlank()) return CryptoCapabilitiesParseResult.Err("empty_payload")
        if (json.toByteArray(Charsets.UTF_8).size > MAX_PAYLOAD_BYTES) {
            return CryptoCapabilitiesParseResult.Err("payload_too_large")
        }

        val root = try {
            Json.parseToJsonElement(json)
        } catch (_: Exception) {
            return CryptoCapabilitiesParseResult.Err("invalid_json")
        }

        if (root !is JsonObject) {
            return CryptoCapabilitiesParseResult.Err("root_not_object")
        }

        val protocolVersion = when (val verEl = root["protocolVersion"]) {
            null -> CURRENT_PROTOCOL_VERSION
            is JsonPrimitive -> {
                if (verEl.isString) return CryptoCapabilitiesParseResult.Err("invalid_protocol_version")
                val parsed = verEl.intOrNull ?: return CryptoCapabilitiesParseResult.Err("invalid_protocol_version")
                if (parsed < 1) return CryptoCapabilitiesParseResult.Err("invalid_protocol_version")
                parsed
            }
            else -> return CryptoCapabilitiesParseResult.Err("invalid_protocol_version")
        }

        val identityAlgs = when (val idEl = root["identityAlgs"]) {
            null -> CryptoCapabilities.LEGACY_DEFAULT.identityAlgs
            else -> when (val parsed = parseAlgorithmArray(idEl, supportedIdentityAlgs, "no_supported_identity_alg")) {
                is ArrayParseResult.Ok -> parsed.items
                is ArrayParseResult.Err -> return CryptoCapabilitiesParseResult.Err(parsed.code)
            }
        }

        val kemSuites = when (val kemEl = root["kemSuites"]) {
            null -> CryptoCapabilities.LEGACY_DEFAULT.kemSuites
            else -> when (val parsed = parseAlgorithmArray(kemEl, supportedKemSuites, "no_supported_kem_suite")) {
                is ArrayParseResult.Ok -> parsed.items
                is ArrayParseResult.Err -> return CryptoCapabilitiesParseResult.Err(parsed.code)
            }
        }

        return CryptoCapabilitiesParseResult.Ok(
            CryptoCapabilities(
                protocolVersion = protocolVersion,
                identityAlgs = identityAlgs,
                kemSuites = kemSuites,
            ),
        )
    }

    fun negotiate(local: CryptoCapabilities, remote: CryptoCapabilities): CryptoNegotiationResult {
        if (local.protocolVersion < 1 || remote.protocolVersion < 1) {
            return CryptoNegotiationResult.Err("invalid_protocol_version")
        }

        val localIds = local.identityAlgs.toSet()
        val remoteIds = remote.identityAlgs.toSet()
        val chosenId = identityPreferenceOrder.firstOrNull { it in localIds && it in remoteIds }
            ?: return CryptoNegotiationResult.Err("no_common_identity_alg")

        val localKems = local.kemSuites.toSet()
        val remoteKems = remote.kemSuites.toSet()
        val chosenKem = kemPreferenceOrder.firstOrNull { it in localKems && it in remoteKems }
            ?: return CryptoNegotiationResult.Err("no_common_kem_suite")

        val isHybridPqc = chosenKem == KEM_X25519_MLKEM768 ||
            chosenKem == KEM_P256_MLKEM768 ||
            chosenId == IDENTITY_ML_DSA_65 ||
            chosenId == IDENTITY_ML_DSA_87

        return CryptoNegotiationResult.Ok(
            NegotiatedCryptoSuite(
                protocolVersion = minOf(local.protocolVersion, remote.protocolVersion),
                identityAlg = chosenId,
                kemSuite = chosenKem,
                isHybridPqc = isHybridPqc,
            ),
        )
    }

    private fun validateOutgoingList(
        items: List<String>,
        allowed: Set<String>,
        name: String,
    ): List<String> {
        require(items.isNotEmpty() && items.size <= MAX_ALGORITHMS_PER_LIST) {
            "$name must contain between 1 and $MAX_ALGORITHMS_PER_LIST entries"
        }
        val out = LinkedHashSet<String>(items.size)
        for (item in items) {
            require(item in allowed) { "Unsupported algorithm '$item' in $name" }
            out.add(item)
        }
        return out.toList()
    }

    private sealed interface ArrayParseResult {
        data class Ok(val items: List<String>) : ArrayParseResult
        data class Err(val code: String) : ArrayParseResult
    }

    private fun parseAlgorithmArray(
        element: kotlinx.serialization.json.JsonElement,
        supported: Set<String>,
        emptySupportedError: String,
    ): ArrayParseResult {
        if (element !is JsonArray) return ArrayParseResult.Err("algorithm_list_not_array")
        if (element.isEmpty() || element.size > MAX_ALGORITHMS_PER_LIST) {
            return ArrayParseResult.Err("algorithm_list_out_of_bounds")
        }

        val out = LinkedHashSet<String>(element.size)
        for (entry in element) {
            if (entry !is JsonPrimitive || !entry.isString) {
                return ArrayParseResult.Err("algorithm_entry_not_string")
            }
            val token = entry.content
            if (token.isEmpty() || token.length > MAX_ALGORITHM_NAME_LENGTH || token.any { it.isISOControl() }) {
                return ArrayParseResult.Err("algorithm_entry_invalid")
            }
            if (token in supported) {
                out.add(token)
            }
        }

        if (out.isEmpty()) return ArrayParseResult.Err(emptySupportedError)
        return ArrayParseResult.Ok(out.toList())
    }
}
