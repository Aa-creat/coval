package dev.coval.app.service

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject

data class RemoteNotificationItem(
    val peerId: String,
    val peerName: String,
    val key: String,
    val appName: String,
    val title: String,
    val text: String,
    val postTimeMs: Long,
    val canReply: Boolean
)

/**
 * Stores live notifications mirrored from paired peers so phones and tablets
 * can view, reply inline, and dismiss notifications from other devices.
 */
object AndroidNotificationStore {
    private const val MAX_ITEMS = 30
    private val items = ArrayList<RemoteNotificationItem>()
    private val _notifications = MutableStateFlow<List<RemoteNotificationItem>>(emptyList())
    val notifications: StateFlow<List<RemoteNotificationItem>> = _notifications.asStateFlow()

    fun handleIncoming(peerId: String, peerName: String, payload: JSONObject) {
        val key = payload.optString("key", "").trim()
        if (key.isEmpty()) return
        val action = payload.optString("action", "posted")
        synchronized(items) {
            items.removeAll { it.peerId == peerId && it.key == key }
            if (action != "removed") {
                val appName = payload.optString("appName", "").ifBlank { payload.optString("packageName", "通知") }
                val title = payload.optString("title", "")
                val text = payload.optString("text", "")
                val postTimeMs = payload.optLong("postTimeMs", System.currentTimeMillis())
                val canReply = payload.optBoolean("canReply", false)
                items.add(0, RemoteNotificationItem(peerId, peerName, key, appName, title, text, postTimeMs, canReply))
                if (items.size > MAX_ITEMS) items.subList(MAX_ITEMS, items.size).clear()
            }
            _notifications.value = items.toList()
        }
    }

    fun removeLocal(peerId: String, key: String) {
        synchronized(items) {
            if (items.removeAll { it.peerId == peerId && it.key == key }) {
                _notifications.value = items.toList()
            }
        }
    }
}
