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

object AndroidTrustStore {
    private const val PREFS_NAME = "coval_trusted_peers"
    private const val KEY_PEERS = "peers_json"

    fun loadAll(context: Context): List<TrustedPeer> {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val raw = prefs.getString(KEY_PEERS, null) ?: return emptyList()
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

    fun isTrusted(context: Context, deviceId: String): Boolean =
        loadAll(context).any { it.deviceId == deviceId }

    fun saveOrUpdate(context: Context, peer: TrustedPeer) {
        val current = loadAll(context).filterNot { it.deviceId == peer.deviceId } + peer
        persist(context, current)
    }

    fun remove(context: Context, deviceId: String) {
        val updated = loadAll(context).filterNot { it.deviceId == deviceId }
        persist(context, updated)
    }

    private fun persist(context: Context, peers: List<TrustedPeer>) {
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
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PEERS, arr.toString())
            .apply()
    }
}
