package dev.coval.core.transport

import java.util.Locale

data class QuickPairTrustedPeerRecord(
    val deviceId: String,
    val displayName: String,
    val pairedAtMonoMs: Long,
    val pairSecretHex: String? = null,
)

data class QuickPairTrustRotationResult(
    val rotated: Boolean,
    val errorCode: String? = null,
    val migratedRecord: QuickPairTrustedPeerRecord? = null,
)

/**
 * Deterministic, reflection-free serializer and in-memory trust store for Android same-account
 * Quick Pairing, symmetric with Windows TrustStoreCodec.cs and DeviceIdentity.cs (#173, #116, #133).
 */
object QuickPairTrustStoreCodec {
    fun isLowerHex64(value: String?): Boolean {
        if (value == null || value.length != 64) return false
        for (c in value) {
            val isHex = (c in '0'..'9') || (c in 'a'..'f')
            if (!isHex) return false
        }
        return true
    }

    fun sanitizeDisplayName(displayName: String?): String {
        if (displayName.isNullOrBlank()) return "Unknown Device"
        val out = CharArray(displayName.length) { idx ->
            val c = displayName[idx]
            if (c == '|' || c.code < 0x20 || c.code == 0x7F) ' ' else c
        }
        val cleaned = String(out).trim()
        return if (cleaned.isEmpty()) "Unknown Device" else cleaned
    }

    /**
     * Serializes trusted peers sorted by `deviceId`.
     * Callers must supply canonical 64-character lowercase hex `deviceId` (non-canonical records are
     * skipped) and optional canonical 64-character lowercase hex `pairSecretHex` (non-canonical
     * secrets are omitted).
     */
    fun serializeTrusted(trusted: Iterable<QuickPairTrustedPeerRecord>): String {
        val deduped = linkedMapOf<String, QuickPairTrustedPeerRecord>()
        for (peer in trusted) {
            if (isLowerHex64(peer.deviceId)) {
                deduped[peer.deviceId] = peer
            }
        }
        return deduped.values
            .sortedBy { it.deviceId }
            .joinToString("\n") { peer ->
                val safeName = sanitizeDisplayName(peer.displayName)
                val secret = peer.pairSecretHex?.trim()
                if (isLowerHex64(secret)) {
                    "${peer.deviceId}|$safeName|$secret"
                } else {
                    "${peer.deviceId}|$safeName"
                }
            }
    }

    fun deserializeTrusted(text: String, loadedAtMonoMs: Long): List<QuickPairTrustedPeerRecord> {
        if (text.isBlank()) return emptyList()
        val result = mutableListOf<QuickPairTrustedPeerRecord>()
        for (rawLine in text.split('\n')) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val parts = line.split('|')
            if (parts.size < 2) continue
            val id = parts[0].trim()
            if (!isLowerHex64(id)) continue
            val name = sanitizeDisplayName(parts[1])
            val rawSecret = if (parts.size >= 3) parts[2].trim() else null
            val secret = if (isLowerHex64(rawSecret)) rawSecret else null
            result.add(QuickPairTrustedPeerRecord(id, name, loadedAtMonoMs, secret))
        }
        return result
    }

    fun serializeRevoked(revokedIds: Iterable<String>): String =
        revokedIds
            .filter { isLowerHex64(it) }
            .distinct()
            .sorted()
            .joinToString("\n")

    fun deserializeRevoked(text: String): List<String> {
        if (text.isBlank()) return emptyList()
        val result = mutableListOf<String>()
        for (rawLine in text.split('\n')) {
            val line = rawLine.trim()
            if (isLowerHex64(line)) {
                result.add(line)
            }
        }
        return result
    }
}

/**
 * Thread-safe local trust and revocation store for Android Quick Pairing.
 * Revoked peers fail closed on trust() unless explicitly cleared via clearRevoked().
 */
class QuickPairTrustStore {
    private val gate = Any()
    private val trusted = linkedMapOf<String, QuickPairTrustedPeerRecord>()
    private val revoked = linkedSetOf<String>()

    fun isTrusted(deviceId: String): Boolean {
        val norm = normalizeOrNull(deviceId) ?: return false
        synchronized(gate) {
            return !revoked.contains(norm) && trusted.containsKey(norm)
        }
    }

    fun isRevoked(deviceId: String): Boolean {
        val norm = normalizeOrNull(deviceId) ?: return false
        synchronized(gate) {
            return revoked.contains(norm)
        }
    }

    fun trust(
        deviceId: String,
        displayName: String?,
        monoMs: Long,
        pairSecretHex: String? = null,
    ) {
        val normId = requireHex64(deviceId, "deviceId")
        val normSecret = if (pairSecretHex.isNullOrBlank()) {
            null
        } else {
            requireHex64(pairSecretHex, "pairSecretHex")
        }
        val safeName = QuickPairTrustStoreCodec.sanitizeDisplayName(displayName)
        synchronized(gate) {
            check(!revoked.contains(normId)) { "Peer $normId is revoked and cannot be trusted." }
            val resolvedSecret = normSecret ?: trusted[normId]?.pairSecretHex
            trusted[normId] = QuickPairTrustedPeerRecord(normId, safeName, monoMs, resolvedSecret)
        }
    }

    fun getPairSecretHex(deviceId: String): String? {
        val norm = normalizeOrNull(deviceId) ?: return null
        synchronized(gate) {
            if (revoked.contains(norm)) return null
            val secret = trusted[norm]?.pairSecretHex
            return if (QuickPairTrustStoreCodec.isLowerHex64(secret)) secret else null
        }
    }

    fun revoke(deviceId: String) {
        val norm = requireHex64(deviceId, "deviceId")
        synchronized(gate) {
            trusted.remove(norm)
            revoked.add(norm)
        }
    }

    fun clearRevoked(deviceId: String) {
        val norm = normalizeOrNull(deviceId) ?: return
        synchronized(gate) {
            revoked.remove(norm)
        }
    }

    /**
     * Removes [deviceId] from the local trusted set without lifting any revocation entry.
     * Use [clearRevoked] to explicitly re-allow a previously revoked peer.
     */
    fun unpair(deviceId: String) {
        val norm = normalizeOrNull(deviceId) ?: return
        synchronized(gate) {
            trusted.remove(norm)
        }
    }

    /**
     * Atomically migrates a trusted peer record from [oldDeviceId] to [newDeviceId] under the
     * store's internal lock, preserving `displayName` and `pairSecretHex` while failing closed if
     * either peer is revoked, [oldDeviceId] is untrusted, or [newDeviceId] is already trusted.
     */
    fun rotateTrusted(
        oldDeviceId: String,
        newDeviceId: String,
        monoMs: Long,
    ): QuickPairTrustRotationResult {
        val normOld = normalizeOrNull(oldDeviceId)
            ?: return QuickPairTrustRotationResult(rotated = false, errorCode = "invalid_device_id")
        val normNew = normalizeOrNull(newDeviceId)
            ?: return QuickPairTrustRotationResult(rotated = false, errorCode = "invalid_device_id")
        if (normOld == normNew) {
            return QuickPairTrustRotationResult(rotated = false, errorCode = "same_device_id")
        }
        synchronized(gate) {
            if (revoked.contains(normOld)) {
                return QuickPairTrustRotationResult(rotated = false, errorCode = "old_device_revoked")
            }
            val oldRecord = trusted[normOld]
                ?: return QuickPairTrustRotationResult(rotated = false, errorCode = "old_device_not_trusted")
            if (revoked.contains(normNew)) {
                return QuickPairTrustRotationResult(rotated = false, errorCode = "new_device_revoked")
            }
            if (trusted.containsKey(normNew)) {
                return QuickPairTrustRotationResult(rotated = false, errorCode = "new_device_already_trusted")
            }
            val migrated = QuickPairTrustedPeerRecord(
                deviceId = normNew,
                displayName = oldRecord.displayName,
                pairedAtMonoMs = monoMs,
                pairSecretHex = oldRecord.pairSecretHex,
            )
            trusted[normNew] = migrated
            trusted.remove(normOld)
            return QuickPairTrustRotationResult(
                rotated = true,
                migratedRecord = migrated,
            )
        }
    }

    fun listTrusted(): List<QuickPairTrustedPeerRecord> = synchronized(gate) { trusted.values.toList() }

    fun listRevoked(): List<String> = synchronized(gate) { revoked.toList() }

    fun exportTrustedSerialized(): String = synchronized(gate) {
        QuickPairTrustStoreCodec.serializeTrusted(trusted.values)
    }

    fun exportRevokedSerialized(): String = synchronized(gate) {
        QuickPairTrustStoreCodec.serializeRevoked(revoked)
    }

    fun loadSnapshot(trustedText: String, revokedText: String, loadedAtMonoMs: Long) {
        val loadedRevoked = QuickPairTrustStoreCodec.deserializeRevoked(revokedText)
        val loadedTrusted = QuickPairTrustStoreCodec.deserializeTrusted(trustedText, loadedAtMonoMs)
        synchronized(gate) {
            trusted.clear()
            revoked.clear()
            revoked.addAll(loadedRevoked)
            for (record in loadedTrusted) {
                if (!revoked.contains(record.deviceId)) {
                    trusted[record.deviceId] = record
                }
            }
        }
    }

    private fun normalizeOrNull(value: String): String? {
        val norm = value.trim().lowercase(Locale.ROOT)
        return if (QuickPairTrustStoreCodec.isLowerHex64(norm)) norm else null
    }

    private fun requireHex64(value: String, paramName: String): String {
        return normalizeOrNull(value)
            ?: throw IllegalArgumentException("$paramName must be 64 hex characters.")
    }
}
