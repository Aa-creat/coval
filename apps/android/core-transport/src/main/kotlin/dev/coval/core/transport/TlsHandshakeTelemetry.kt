package dev.coval.core.transport

import javax.net.ssl.SSLSession

/**
 * Classified TLS key-exchange NamedGroup / hybrid post-quantum KEM (#133).
 */
data class TlsKeyExchangeClassification(
    val canonicalName: String,
    val isPqcHybrid: Boolean,
    val isKnown: Boolean,
)

/**
 * Sanitized snapshot of a negotiated TLS session suitable for `BlackBoxLogger` diagnostics
 * without recording tokens, raw IP addresses, or secret key material.
 */
data class TlsHandshakeSnapshot(
    val protocol: String,
    val cipherSuite: String,
    val keyExchangeGroup: String,
    val isTls13: Boolean,
    val isPqcHybrid: Boolean,
    val peerShortFingerprint: String?,
)

/**
 * TLS 1.3 enforcement and PQC hybrid key-exchange (`X25519MLKEM768` / `SecP256r1MLKEM768`)
 * observability helper for Android mTLS and Edge HTTPS/WSS links (#133, #115).
 */
object TlsHandshakeTelemetry {
    const val TLS_1_3 = "TLSv1.3"
    const val UNKNOWN = "unknown"

    // IANA TLS Supported Groups Registry (RFC 8446 + draft-ietf-tls-ecdhe-mlkem)
    const val GROUP_ID_SECP256R1 = 0x0017
    const val GROUP_ID_SECP384R1 = 0x0018
    const val GROUP_ID_X25519 = 0x001D
    const val GROUP_ID_SECP256R1_MLKEM768 = 0x11EB
    const val GROUP_ID_X25519_MLKEM768 = 0x11EC
    const val GROUP_ID_SECP384R1_MLKEM1024 = 0x11ED
    const val GROUP_ID_X25519_KYBER768_DRAFT00 = 0x6399

    private data class ProbedGroup(val name: String? = null, val ianaId: Int? = null)

    fun classifyGroup(rawGroup: String?, ianaGroupId: Int? = null): TlsKeyExchangeClassification {
        val byId = when (ianaGroupId) {
            GROUP_ID_X25519_MLKEM768 -> TlsKeyExchangeClassification("X25519MLKEM768", isPqcHybrid = true, isKnown = true)
            GROUP_ID_SECP256R1_MLKEM768 -> TlsKeyExchangeClassification("SecP256r1MLKEM768", isPqcHybrid = true, isKnown = true)
            GROUP_ID_SECP384R1_MLKEM1024 -> TlsKeyExchangeClassification("SecP384r1MLKEM1024", isPqcHybrid = true, isKnown = true)
            GROUP_ID_X25519_KYBER768_DRAFT00 -> TlsKeyExchangeClassification("X25519Kyber768Draft00", isPqcHybrid = true, isKnown = true)
            GROUP_ID_X25519 -> TlsKeyExchangeClassification("X25519", isPqcHybrid = false, isKnown = true)
            GROUP_ID_SECP256R1 -> TlsKeyExchangeClassification("secp256r1", isPqcHybrid = false, isKnown = true)
            GROUP_ID_SECP384R1 -> TlsKeyExchangeClassification("secp384r1", isPqcHybrid = false, isKnown = true)
            else -> null
        }
        if (byId != null) return byId

        val cleaned = sanitizeToken(rawGroup)
        if (cleaned == UNKNOWN) {
            return TlsKeyExchangeClassification(UNKNOWN, isPqcHybrid = false, isKnown = false)
        }
        val compact = cleaned.lowercase().replace(Regex("[^a-z0-9]"), "")
        return when {
            compact == "x25519mlkem768" || compact == "mlkem768x25519" ->
                TlsKeyExchangeClassification("X25519MLKEM768", isPqcHybrid = true, isKnown = true)
            compact == "secp256r1mlkem768" || compact == "p256mlkem768" ->
                TlsKeyExchangeClassification("SecP256r1MLKEM768", isPqcHybrid = true, isKnown = true)
            compact == "secp384r1mlkem1024" || compact == "p384mlkem1024" ->
                TlsKeyExchangeClassification("SecP384r1MLKEM1024", isPqcHybrid = true, isKnown = true)
            compact == "x25519kyber768draft00" || compact == "x25519kyber768" ->
                TlsKeyExchangeClassification("X25519Kyber768Draft00", isPqcHybrid = true, isKnown = true)
            compact == "x25519" ->
                TlsKeyExchangeClassification("X25519", isPqcHybrid = false, isKnown = true)
            compact == "secp256r1" || compact == "p256" || compact == "prime256v1" ->
                TlsKeyExchangeClassification("secp256r1", isPqcHybrid = false, isKnown = true)
            compact == "secp384r1" || compact == "p384" ->
                TlsKeyExchangeClassification("secp384r1", isPqcHybrid = false, isKnown = true)
            compact.contains("mlkem") || compact.contains("kyber") ->
                TlsKeyExchangeClassification(cleaned, isPqcHybrid = true, isKnown = false)
            else ->
                TlsKeyExchangeClassification(cleaned, isPqcHybrid = false, isKnown = false)
        }
    }

    fun fromNegotiated(
        protocol: String?,
        cipherSuite: String?,
        keyExchangeGroup: String? = null,
        ianaGroupId: Int? = null,
        peerDeviceId: String? = null,
    ): TlsHandshakeSnapshot {
        val normProto = sanitizeToken(protocol)
        val normCipher = sanitizeToken(cipherSuite)
        val group = classifyGroup(keyExchangeGroup, ianaGroupId)
        val isTls13 = normProto.equals(TLS_1_3, ignoreCase = true) || normProto.equals("TLS13", ignoreCase = true)
        return TlsHandshakeSnapshot(
            protocol = if (isTls13) TLS_1_3 else normProto,
            cipherSuite = normCipher,
            keyExchangeGroup = group.canonicalName,
            isTls13 = isTls13,
            isPqcHybrid = isTls13 && group.isPqcHybrid,
            peerShortFingerprint = formatPeerFingerprint(peerDeviceId),
        )
    }

    /**
     * Extracts negotiated TLS 1.3 and key-exchange group details from a standard [SSLSession],
     * reflectively probing Conscrypt / Android 17+ `getNegotiatedGroup()` without breaking `minSdk = 31`.
     */
    fun fromSslSession(session: SSLSession, peerDeviceId: String? = null): TlsHandshakeSnapshot {
        val probed = probeSessionGroup(session)
        return fromNegotiated(
            protocol = session.protocol,
            cipherSuite = session.cipherSuite,
            keyExchangeGroup = probed.name,
            ianaGroupId = probed.ianaId,
            peerDeviceId = peerDeviceId,
        )
    }

    /**
     * Fails closed if a peer or transport downgraded below TLS 1.3 (#133, #115 §4.2).
     */
    fun requireTls13(snapshot: TlsHandshakeSnapshot) {
        if (!snapshot.isTls13) {
            throw IllegalStateException(
                "Refusing non-TLS 1.3 handshake (negotiated protocol=${snapshot.protocol}).",
            )
        }
    }

    fun formatBlackBoxLine(snapshot: TlsHandshakeSnapshot, role: String): String {
        val safeRole = sanitizeToken(role)
        val peer = snapshot.peerShortFingerprint ?: "none"
        return "tls_handshake role=$safeRole tls=${snapshot.protocol} " +
            "cipher=${snapshot.cipherSuite} group=${snapshot.keyExchangeGroup} " +
            "pqc_hybrid=${snapshot.isPqcHybrid} peer=$peer"
    }

    private fun toProbedGroup(raw: Any?): ProbedGroup? {
        if (raw == null) return null
        if (raw is Number) return ProbedGroup(ianaId = raw.toInt())
        val str = raw.toString()
        return if (str.isNotBlank()) ProbedGroup(name = str) else null
    }

    private fun probeSessionGroup(session: SSLSession): ProbedGroup {
        val methodNames = arrayOf("getNegotiatedGroup", "getKeyExchangeGroup")
        for (name in methodNames) {
            try {
                val probed = toProbedGroup(session.javaClass.getMethod(name).invoke(session))
                if (probed != null) return probed
            } catch (_: Exception) {
                // Method unavailable on older API levels / providers.
            }
        }
        val attrKeys = arrayOf("negotiatedGroup", "keyExchangeGroup", "jdk.tls.namedGroup")
        for (key in attrKeys) {
            try {
                val probed = toProbedGroup(session.getValue(key))
                if (probed != null) return probed
            } catch (_: Exception) {
                // Ignore provider-specific attribute access failures.
            }
        }
        return ProbedGroup()
    }

    private fun formatPeerFingerprint(peerDeviceId: String?): String? {
        if (peerDeviceId.isNullOrBlank()) return null
        val compact = peerDeviceId.trim()
            .filter { it in '0'..'9' || it in 'A'..'Z' || it in 'a'..'z' }
            .uppercase()
        if (compact.isEmpty()) return null
        return if (compact.length >= 8) {
            "${compact.substring(0, 4)}-${compact.substring(4, 8)}"
        } else {
            compact
        }
    }

    private fun sanitizeToken(raw: String?): String {
        if (raw.isNullOrBlank()) return UNKNOWN
        val cleaned = buildString(raw.length) {
            for (ch in raw.trim()) {
                if (ch.code in 0x21..0x7E && ch != '=') {
                    append(ch)
                }
            }
        }
        return if (cleaned.isEmpty()) UNKNOWN else cleaned.take(64)
    }
}
