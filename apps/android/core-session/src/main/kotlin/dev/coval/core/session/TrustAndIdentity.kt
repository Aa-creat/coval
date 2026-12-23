package dev.coval.core.session

import java.io.File
import java.nio.charset.StandardCharsets

data class TrustedPeerRecord(
    val deviceId: String,
    val displayName: String,
    val pairedAtMonoMs: Long
)

class TrustStore {
    private val trusted = linkedMapOf<String, TrustedPeerRecord>()
    private val revoked = hashSetOf<String>()

    @Synchronized
    fun isTrusted(deviceId: String): Boolean = !revoked.contains(deviceId) && trusted.containsKey(deviceId)

    @Synchronized
    fun isRevoked(deviceId: String): Boolean = revoked.contains(deviceId)

    @Synchronized
    fun trust(deviceId: String, displayName: String, monoMs: Long) {
        require(deviceId.isNotBlank()) { "deviceId must be non-empty." }
        check(!revoked.contains(deviceId)) { "Peer $deviceId is revoked and cannot be trusted." }
        trusted[deviceId] = TrustedPeerRecord(deviceId, displayName, monoMs)
    }

    @Synchronized
    fun revoke(deviceId: String) {
        trusted.remove(deviceId)
        revoked.add(deviceId)
    }

    @Synchronized
    fun listTrusted(): List<TrustedPeerRecord> = trusted.values.toList()
}

enum class WeightedDialDecision {
    DIAL_REMOTE,
    WAIT_FOR_REMOTE
}

object WeightedDialPolicy {
    const val NETWORK_BURST_WINDOW_MS = 20_000L

    fun decide(
        localDeviceId: String,
        localPowerScore: Int,
        remoteDeviceId: String,
        remotePowerScore: Int
    ): WeightedDialDecision {
        if (localPowerScore < remotePowerScore) return WeightedDialDecision.DIAL_REMOTE
        if (localPowerScore > remotePowerScore) return WeightedDialDecision.WAIT_FOR_REMOTE
        return if (localDeviceId < remoteDeviceId) WeightedDialDecision.DIAL_REMOTE else WeightedDialDecision.WAIT_FOR_REMOTE
    }

    fun isWithinBurstWindow(burstStartedMonoMs: Long, nowMonoMs: Long): Boolean =
        burstStartedMonoMs > 0L && (nowMonoMs - burstStartedMonoMs) <= NETWORK_BURST_WINDOW_MS
}

class BlackBoxLogger(directory: File) {
    companion object {
        const val MAX_TOTAL_BYTES = 10L * 1024L * 1024L
        private const val SEGMENT_BYTES = MAX_TOTAL_BYTES / 2L
        private val FORBIDDEN_KEYS = setOf(
            "clipboard", "clipboardtext", "filename", "path", "posixpath",
            "notificationbody", "secret", "token", "fcmtoken", "kqr", "privatekey", "pairkey"
        )
    }

    private val activeFile: File
    private val archiveFile: File
    private var seq = 0L

    init {
        directory.mkdirs()
        activeFile = File(directory, "coval-blackbox.current.jsonl")
        archiveFile = File(directory, "coval-blackbox.prev.jsonl")
    }

    @Synchronized
    fun log(
        monoMs: Long,
        level: String,
        subsystem: String,
        event: String,
        peerDeviceId: String? = null,
        errorCode: String? = null,
        details: Map<String, String> = emptyMap()
    ): String {
        val currentSeq = ++seq
        val prefix = peerDeviceId?.trim()?.lowercase()?.let { if (it.length >= 12) it.substring(0, 12) else it }
        val filtered = details.entries
            .filter { !FORBIDDEN_KEYS.contains(it.key.lowercase()) }
            .joinToString(",") { (k, v) -> "\"${escape(k)}\":\"${escape(v.take(128))}\"" }
        val prefixJson = prefix?.let { "\"$it\"" } ?: "null"
        val errJson = errorCode?.let { "\"${escape(it)}\"" } ?: "null"
        val line = "{\"seq\":$currentSeq,\"monoMs\":$monoMs,\"level\":\"${escape(level)}\"," +
            "\"subsystem\":\"${escape(subsystem)}\",\"event\":\"${escape(event)}\"," +
            "\"peerIdPrefix\":$prefixJson,\"errorCode\":$errJson,\"details\":{$filtered}}\n"

        val bytes = line.toByteArray(StandardCharsets.UTF_8)
        rotateIfNeeded(bytes.size)
        activeFile.appendBytes(bytes)
        return line
    }

    @Synchronized
    fun exportCombinedJsonl(): String {
        val sb = StringBuilder()
        if (archiveFile.exists()) sb.append(archiveFile.readText(StandardCharsets.UTF_8))
        if (activeFile.exists()) sb.append(activeFile.readText(StandardCharsets.UTF_8))
        return sb.toString()
    }

    private fun rotateIfNeeded(incomingBytes: Int) {
        if (!activeFile.exists()) return
        if (activeFile.length() + incomingBytes <= SEGMENT_BYTES) return
        if (archiveFile.exists()) archiveFile.delete()
        activeFile.renameTo(archiveFile)
    }

    private fun escape(raw: String): String =
        raw.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
}
