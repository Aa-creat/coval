package dev.coval.app.security

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class TrustedPeer(
    val deviceId: String,
    val deviceName: String,
    val platform: String,
    val lastHostAddress: String,
    val controlPort: Int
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
                                controlPort = obj.optInt("controlPort", 47820)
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

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    fun loadAll(context: Context): List<TrustedPeer> {
        cachedPeers?.let { return it }
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return TrustStoreCodec.parsePeers(prefs.getString(KEY_PEERS, null)).also { cachedPeers = it }
    }

    fun cachedSnapshot(): List<TrustedPeer> = cachedPeers ?: appContext?.let { loadAll(it) } ?: emptyList()

    fun loadRevoked(context: Context): Set<String> {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return TrustStoreCodec.parseRevoked(prefs.getString(KEY_REVOKED, null))
    }

    fun isTrusted(context: Context, deviceId: String): Boolean =
        !isRevoked(context, deviceId) && loadAll(context).any { it.deviceId == deviceId }

    fun isTrusted(deviceId: String): Boolean =
        appContext?.let { isTrusted(it, deviceId) } == true

    fun isRevoked(context: Context, deviceId: String): Boolean =
        loadRevoked(context).contains(deviceId)

    fun isRevoked(deviceId: String): Boolean =
        appContext?.let { isRevoked(it, deviceId) } ?: true

    fun saveOrUpdate(context: Context, peer: TrustedPeer) {
        check(!isRevoked(context, peer.deviceId)) { "Peer ${peer.deviceId} is revoked." }
        val current = loadAll(context).filterNot { it.deviceId == peer.deviceId } + peer
        persistPeers(context, current)
    }

    fun remove(context: Context, deviceId: String) {
        val updated = loadAll(context).filterNot { it.deviceId == deviceId }
        persistPeers(context, updated)
    }

    fun revoke(context: Context, deviceId: String) {
        val updatedPeers = loadAll(context).filterNot { it.deviceId == deviceId }
        val updatedRevoked = loadRevoked(context) + deviceId
        cachedPeers = updatedPeers
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PEERS, TrustStoreCodec.serializePeers(updatedPeers))
            .putString(KEY_REVOKED, TrustStoreCodec.serializeRevoked(updatedRevoked))
            .apply()
    }

    fun clearRevoked(context: Context, deviceId: String) {
        val updated = loadRevoked(context) - deviceId
        persistRevoked(context, updated)
    }

    private fun persistPeers(context: Context, peers: List<TrustedPeer>) {
        cachedPeers = peers
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PEERS, TrustStoreCodec.serializePeers(peers))
            .apply()
    }

    private fun persistRevoked(context: Context, revoked: Set<String>) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_REVOKED, TrustStoreCodec.serializeRevoked(revoked))
            .apply()
    }
}
