package dev.coval.app.service

import android.app.Notification
import android.app.PendingIntent
import android.app.RemoteInput
import android.content.Intent
import android.os.Bundle
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import org.json.JSONObject
import java.lang.ref.WeakReference

/**
 * Mirrors Android notifications to paired desktop/tablet peers and executes
 * remote inline replies (RemoteInput) and dismissals.
 */
class CovalNotificationListenerService : NotificationListenerService() {
    companion object {
        private data class ReplyTarget(val intent: PendingIntent, val remoteInput: RemoteInput)

        @Volatile
        private var activeInstance: WeakReference<CovalNotificationListenerService>? = null
        private const val MAX_REPLY_TARGETS = 128
        private val replyTargetsLock = Any()
        private val replyTargets = object : LinkedHashMap<String, ReplyTarget>(MAX_REPLY_TARGETS + 1, 0.75f, false) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, ReplyTarget>?): Boolean =
                size > MAX_REPLY_TARGETS
        }

        fun syncActiveNotificationsSnapshot() {
            val svc = activeInstance?.get() ?: return
            runCatching { svc.activeNotifications?.take(30)?.forEach { svc.onNotificationPosted(it) } }
        }

        fun performRemoteAction(key: String, action: String, replyText: String?) {
            val svc = activeInstance?.get() ?: return
            when (action) {
                "dismiss" -> {
                    synchronized(replyTargetsLock) { replyTargets.remove(key) }
                    runCatching { svc.cancelNotification(key) }
                }
                "reply" -> {
                    val target = synchronized(replyTargetsLock) { replyTargets[key] } ?: return
                    val text = replyText?.trim().orEmpty()
                    if (text.isEmpty()) return
                    runCatching {
                        val fillIn = Intent()
                        val bundle = Bundle().apply { putCharSequence(target.remoteInput.resultKey, text) }
                        RemoteInput.addResultsToIntent(arrayOf(target.remoteInput), fillIn, bundle)
                        target.intent.send(svc.applicationContext, 0, fillIn)
                    }
                }
            }
        }
    }

    override fun onListenerConnected() {
        super.onListenerConnected()
        activeInstance = WeakReference(this)
        AndroidSynergyHub.init(applicationContext)
        syncActiveNotificationsSnapshot()
    }

    override fun onListenerDisconnected() {
        activeInstance = null
        synchronized(replyTargetsLock) { replyTargets.clear() }
        super.onListenerDisconnected()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val item = sbn ?: return
        if (item.packageName == packageName || item.isOngoing) return
        val n = item.notification ?: return
        if (n.visibility == Notification.VISIBILITY_SECRET) return
        val extras = n.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()?.trim().orEmpty()
        val text = (extras.getCharSequence(Notification.EXTRA_BIG_TEXT)
            ?: extras.getCharSequence(Notification.EXTRA_TEXT))?.toString()?.trim().orEmpty()
        if (title.isEmpty() && text.isEmpty()) return

        val replyAction = findReplyTarget(n)
        synchronized(replyTargetsLock) {
            if (replyAction != null) {
                // Re-insert so updated notification key refreshes FIFO insertion order
                replyTargets.remove(item.key)
                replyTargets[item.key] = replyAction
            } else {
                replyTargets.remove(item.key)
            }
        }

        val appName = runCatching {
            val ai = packageManager.getApplicationInfo(item.packageName, 0)
            packageManager.getApplicationLabel(ai).toString()
        }.getOrDefault(item.packageName)

        val isPinned = (n.flags and Notification.FLAG_NO_CLEAR) != 0
        val importance = runCatching {
            val rank = Ranking()
            if (currentRanking?.getRanking(item.key, rank) == true) rank.importance else 3
        }.getOrDefault(3)
        val isSilent = importance <= 2
        val priorityRank = when {
            importance >= 4 -> 3
            isPinned -> 2
            isSilent -> 0
            else -> 1
        }
        val payload = JSONObject().apply {
            put("key", item.key)
            put("action", "posted")
            put("packageName", item.packageName)
            put("appName", appName)
            put("title", title.take(120))
            put("text", text.take(400))
            put("postTimeMs", item.postTime)
            put("canReply", replyAction != null)
            put("priorityRank", priorityRank)
            put("isPinned", isPinned)
            put("isSilent", isSilent)
        }
        AndroidSynergyHub.broadcastNotificationEvent(payload)
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification?) {
        val item = sbn ?: return
        if (item.packageName == packageName) return
        synchronized(replyTargetsLock) { replyTargets.remove(item.key) }
        val payload = JSONObject().apply {
            put("key", item.key)
            put("action", "removed")
            put("packageName", item.packageName)
            put("appName", "")
            put("title", "")
            put("text", "")
            put("postTimeMs", System.currentTimeMillis())
            put("canReply", false)
        }
        AndroidSynergyHub.broadcastNotificationEvent(payload)
    }

    private fun findReplyTarget(notification: Notification): ReplyTarget? {
        val actions = notification.actions ?: return null
        for (act in actions) {
            val pi = act.actionIntent ?: continue
            val ri = act.remoteInputs?.firstOrNull { it.allowFreeFormInput } ?: continue
            return ReplyTarget(pi, ri)
        }
        return null
    }
}
