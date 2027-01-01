package dev.coval.app.security

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class TrustedPeer(
    val deviceId: String,
    val deviceName: String,
    val platform: String,
    val lastHostAddress: String,
    val controlPort: Int,
    val pairSecretHex: String = ""
)

/**
 * Pure in-memory trust & revocation state codec shared by [AndroidTrustStore] and JVM unit tests.
 */
internal object TrustStoreCodec {
    fun parsePeers(raw: String?): List<TrustedPeer> {
        if (raw.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val obj = arr.getJSONObject(i)
                    val id = obj.optString("deviceId", "")
                    if (id.length == 64) {
                        add(
                            TrustedPeer(
                                deviceId = id,
                                deviceName = obj.optString("deviceName", "设备"),
                                platform = obj.optString("platform", "windows"),
                                lastHostAddress = obj.optString("lastHostAddress", ""),
                                controlPort = obj.optInt("controlPort", 47820),
                                pairSecretHex = obj.optString("pairSecretHex", "")
                            )
                        )
                    }
                }
            }
        }.getOrDefault(emptyList())
    }

    fun serializePeers(peers: List<TrustedPeer>): String {
        val arr = JSONArray()
        peers.forEach { p ->
            arr.put(
                JSONObject().apply {
                    put("deviceId", p.deviceId)
                    put("deviceName", p.deviceName)
                    put("platform", p.platform)
                    put("lastHostAddress", p.lastHostAddress)
                    put("controlPort", p.controlPort)
                    if (p.pairSecretHex.length == 64) put("pairSecretHex", p.pairSecretHex)
                }
            )
        }
        return arr.toString()
    }

    fun parseRevoked(raw: String?): Set<String> {
        if (raw.isNullOrBlank()) return emptySet()
        return runCatching {
            val arr = JSONArray(raw)
            buildSet {
                for (i in 0 until arr.length()) {
                    val id = arr.optString(i, "")
                    if (id.length == 64) add(id)
                }
            }
        }.getOrDefault(emptySet())
    }

    fun serializeRevoked(revoked: Set<String>): String {
        val arr = JSONArray()
        revoked.sorted().forEach { arr.put(it) }
        return arr.toString()
    }
}

object AndroidTrustStore {
    private const val PREFS_NAME = "coval_trusted_peers"
    private const val KEY_PEERS = "peers_json"
    private const val KEY_REVOKED = "revoked_ids_json"

    @Volatile
    private var appContext: Context? = null
    @Volatile
    private var cachedPeers: List<TrustedPeer>? = null
    @Volatile
    private var cachedRevoked: Set<String>? = null

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    internal fun appContextOrNull(): Context? = appContext

    @Synchronized
    fun loadAll(context: Context): List<TrustedPeer> {
        cachedPeers?.let { return it }
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return TrustStoreCodec.parsePeers(prefs.getString(KEY_PEERS, null)).also { cachedPeers = it }
    }

    fun cachedSnapshot(): List<TrustedPeer> = cachedPeers ?: appContext?.let { loadAll(it) } ?: emptyList()

    @Synchronized
    fun loadRevoked(context: Context): Set<String> {
        cachedRevoked?.let { return it }
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return TrustStoreCodec.parseRevoked(prefs.getString(KEY_REVOKED, null)).also { cachedRevoked = it }
    }

    @Synchronized
    fun isTrusted(context: Context, deviceId: String): Boolean =
        !isRevoked(context, deviceId) && loadAll(context).any { it.deviceId == deviceId }

    fun isTrusted(deviceId: String): Boolean =
        appContext?.let { isTrusted(it, deviceId) } == true

    @Synchronized
    fun isRevoked(context: Context, deviceId: String): Boolean =
        loadRevoked(context).contains(deviceId)

    fun isRevoked(deviceId: String): Boolean =
        appContext?.let { isRevoked(it, deviceId) } ?: true

    @Synchronized
    fun getPairSecret(context: Context, deviceId: String): ByteArray? {
        if (isRevoked(context, deviceId)) return null
        val hex = loadAll(context).firstOrNull { it.deviceId == deviceId }?.pairSecretHex.orEmpty()
        if (hex.length != 64) return null
        return runCatching { hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray() }.getOrNull()
    }

    @Synchronized
    fun saveOrUpdate(context: Context, peer: TrustedPeer) {
        check(!isRevoked(context, peer.deviceId)) { "Peer ${peer.deviceId} is revoked." }
        val existing = loadAll(context)
        val prevSecret = existing.firstOrNull { it.deviceId == peer.deviceId }?.pairSecretHex.orEmpty()
        val merged = if (peer.pairSecretHex.length == 64) peer else peer.copy(pairSecretHex = prevSecret)
        val current = existing.filterNot { it.deviceId == peer.deviceId } + merged
        persistPeers(context, current)
    }

    @Synchronized
    fun remove(context: Context, deviceId: String) {
        val updated = loadAll(context).filterNot { it.deviceId == deviceId }
        persistPeers(context, updated)
    }

    @Synchronized
    fun revoke(context: Context, deviceId: String) {
        val updatedPeers = loadAll(context).filterNot { it.deviceId == deviceId }
        val updatedRevoked = loadRevoked(context) + deviceId
        cachedPeers = updatedPeers
        cachedRevoked = updatedRevoked
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PEERS, TrustStoreCodec.serializePeers(updatedPeers))
            .putString(KEY_REVOKED, TrustStoreCodec.serializeRevoked(updatedRevoked))
            .apply()
    }

    @Synchronized
    fun clearRevoked(context: Context, deviceId: String) {
        val updated = loadRevoked(context) - deviceId
        persistRevoked(context, updated)
    }

    /**
     * Atomically migrates a trusted peer's [oldDeviceId] to [newDeviceId] after cryptographic
     * identity-rotation verification (#133), preserving [TrustedPeer.pairSecretHex] and metadata.
     */
    @Synchronized
    fun rotateDeviceId(
        context: Context,
        oldDeviceId: String,
        newDeviceId: String,
        displayName: String? = null,
    ): Boolean {
        val normOld = oldDeviceId.trim().lowercase(java.util.Locale.ROOT)
        val normNew = newDeviceId.trim().lowercase(java.util.Locale.ROOT)
        if (normOld.length != 64 || normNew.length != 64 || normOld == normNew) return false
        if (isRevoked(context, normOld) || isRevoked(context, normNew)) return false
        val existing = loadAll(context)
        if (existing.any { it.deviceId.equals(normNew, ignoreCase = true) }) return false
        val oldPeer = existing.firstOrNull { it.deviceId.equals(normOld, ignoreCase = true) } ?: return false
        val rotated = oldPeer.copy(
            deviceId = normNew,
            deviceName = displayName?.takeIf { it.isNotBlank() } ?: oldPeer.deviceName,
        )
        val updated = existing.filterNot { it.deviceId.equals(normOld, ignoreCase = true) } + rotated
        persistPeers(context, updated)
        return true
    }

    private fun persistPeers(context: Context, peers: List<TrustedPeer>) {
        cachedPeers = peers
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PEERS, TrustStoreCodec.serializePeers(peers))
            .apply()
    }

    private fun persistRevoked(context: Context, revoked: Set<String>) {
        cachedRevoked = revoked
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_REVOKED, TrustStoreCodec.serializeRevoked(revoked))
            .apply()
    }
}
