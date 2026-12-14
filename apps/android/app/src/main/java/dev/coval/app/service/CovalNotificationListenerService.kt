package dev.coval.app.service

import android.app.Notification
import android.app.RemoteInput
import android.content.Intent
import android.os.Bundle
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.lang.ref.WeakReference

data class SyncedNotificationItem(
    val key: String,
    val packageName: String,
    val title: String,
    val body: String,
    val postedAtMs: Long,
    val supportsInlineReply: Boolean,
)

class CovalNotificationListenerService : NotificationListenerService() {
    private val replyActions = HashMap<String, Notification.Action>()

    override fun onListenerConnected() {
        super.onListenerConnected()
        instanceRef = WeakReference(this)
        _connected.value = true
        runCatching {
            activeNotifications?.forEach { recordPosted(it) }
        }
    }

    override fun onListenerDisconnected() {
        _connected.value = false
        instanceRef = null
        super.onListenerDisconnected()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn != null) {
            recordPosted(sbn)
        }
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification?) {
        if (sbn == null) return
        replyActions.remove(sbn.key)
        _recentNotifications.value = _recentNotifications.value.filterNot { it.key == sbn.key }
    }

    fun sendInlineReply(key: String, replyText: String): Boolean {
        val action = replyActions[key] ?: return false
        val remoteInput = action.remoteInputs?.firstOrNull() ?: return false
        val intent = Intent()
        val bundle = Bundle().apply {
            putCharSequence(remoteInput.resultKey, replyText)
        }
        RemoteInput.addResultsToIntent(arrayOf(remoteInput), intent, bundle)
        return runCatching {
            action.actionIntent.send(this, 0, intent)
            true
        }.getOrDefault(false)
    }

    fun dismissRemote(key: String) {
        runCatching { cancelNotification(key) }
    }

    private fun recordPosted(sbn: StatusBarNotification) {
        if (sbn.packageName == packageName) return
        val extras = sbn.notification.extras
        val title = extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val body = extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        if (title.isBlank() && body.isBlank()) return

        val inlineAction = sbn.notification.actions?.firstOrNull { action ->
            action.remoteInputs?.isNotEmpty() == true
        }
        if (inlineAction != null) {
            replyActions[sbn.key] = inlineAction
        }

        val item = SyncedNotificationItem(
            key = sbn.key,
            packageName = sbn.packageName,
            title = title,
            body = body,
            postedAtMs = sbn.postTime,
            supportsInlineReply = inlineAction != null,
        )
        val filtered = _recentNotifications.value.filterNot { it.key == item.key }
        _recentNotifications.value = (listOf(item) + filtered).take(30)
    }

    companion object {
        private var instanceRef: WeakReference<CovalNotificationListenerService>? = null

        private val _connected = MutableStateFlow(false)
        val connected: StateFlow<Boolean> = _connected.asStateFlow()

        private val _recentNotifications = MutableStateFlow<List<SyncedNotificationItem>>(emptyList())
        val recentNotifications: StateFlow<List<SyncedNotificationItem>> =
            _recentNotifications.asStateFlow()

        fun replyFromDesktop(key: String, text: String): Boolean {
            return instanceRef?.get()?.sendInlineReply(key, text) ?: false
        }

        fun dismissFromDesktop(key: String) {
            instanceRef?.get()?.dismissRemote(key)
        }
    }
}
