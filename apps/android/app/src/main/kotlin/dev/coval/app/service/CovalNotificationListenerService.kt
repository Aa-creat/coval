package dev.coval.app.service

import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

/**
 * Registers Coval in Android system Notification Access ("通知使用权") settings
 * for cross-device notification mirroring and inline replies.
 */
class CovalNotificationListenerService : NotificationListenerService() {
    override fun onListenerConnected() {
        super.onListenerConnected()
        AndroidSynergyHub.init(applicationContext)
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        // Phase 2 notification forwarding hook (only active after user explicitly enables Notification Access).
    }
}
