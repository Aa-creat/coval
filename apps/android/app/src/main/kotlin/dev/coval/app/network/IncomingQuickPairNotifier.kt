package dev.coval.app.network

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import dev.coval.app.MainActivity
import dev.coval.core.transport.QuickPairIncomingPrompt

/**
 * Posts high-priority heads-up notifications for incoming same-account Quick Pair requests
 * when MainActivity is backgrounded, waking the app into the single-step consent dialog (#173).
 */
object IncomingQuickPairNotifier {
    private const val TAG = "CovalQuickPairNotify"
    private const val REQ_CODE_OPEN_QUICK_PAIR = 4201
    private const val SAS_NOTIFICATION_ID = 4202

    private val notifyLock = Any()
    private var lastNotifiedRequestId: String? = null

    fun notifySasIfBackground(context: Context, peerName: String, sasCode: String) {
        val appCtx = context.applicationContext
        if (LivePeerRegistry.appForegroundActive || !hasNotificationPermission(appCtx)) return
        val formatted = if (sasCode.length == 6) "${sasCode.substring(0, 3)} ${sasCode.substring(3)}" else sasCode
        postNotice(
            appCtx,
            IncomingQuickPairNotice(
                notificationId = SAS_NOTIFICATION_ID,
                title = "配对请求 · $peerName",
                body = "6 位安全码：$formatted，点击确认配对",
                requestId = "sas-$sasCode",
            ),
        )
    }

    fun cancelSas(context: Context) {
        runCatching { NotificationManagerCompat.from(context.applicationContext).cancel(SAS_NOTIFICATION_ID) }
    }

    fun notifyIfBackground(context: Context, prompt: QuickPairIncomingPrompt) {
        val appCtx = context.applicationContext
        val hasPerm = hasNotificationPermission(appCtx)
        synchronized(notifyLock) {
            if (!IncomingQuickPairPolicy.shouldPostNotification(
                    isAppForeground = LivePeerRegistry.appForegroundActive,
                    hasNotificationPermission = hasPerm,
                    requestId = prompt.requestId,
                    lastNotifiedRequestId = lastNotifiedRequestId,
                )
            ) {
                return
            }
            val notice = IncomingQuickPairPolicy.buildNotice(prompt)
            if (postNotice(appCtx, notice)) {
                lastNotifiedRequestId = prompt.requestId.trim()
            }
        }
    }

    fun cancel(context: Context) {
        synchronized(notifyLock) {
            lastNotifiedRequestId = null
        }
        runCatching {
            NotificationManagerCompat.from(context.applicationContext)
                .cancel(IncomingQuickPairPolicy.NOTIFICATION_ID)
        }.onFailure { Log.w(TAG, "cancel failed: ${it.message}") }
    }

    private fun hasNotificationPermission(context: Context): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        }
        return NotificationManagerCompat.from(context).areNotificationsEnabled()
    }

    private fun ensureChannel(context: Context) {
        val mgr = context.getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            IncomingQuickPairPolicy.CHANNEL_ID,
            IncomingQuickPairPolicy.CHANNEL_NAME,
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "当应用处于后台时提醒来自同账号设备的跨网快捷配对请求"
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            enableVibration(true)
        }
        mgr.createNotificationChannel(channel)
    }

    @SuppressLint("MissingPermission")
    private fun postNotice(context: Context, notice: IncomingQuickPairNotice): Boolean = runCatching {
        ensureChannel(context)
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_SINGLE_TOP or
                Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPendingIntent = PendingIntent.getActivity(
            context,
            REQ_CODE_OPEN_QUICK_PAIR,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = NotificationCompat.Builder(context, IncomingQuickPairPolicy.CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle(notice.title)
            .setContentText(notice.body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(notice.body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_SOCIAL)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .setContentIntent(openPendingIntent)
            .build()
        NotificationManagerCompat.from(context).notify(notice.notificationId, notification)
        true
    }.onFailure { ex ->
        Log.w(TAG, "postNotice failed: ${ex.message}")
    }.getOrDefault(false)
}
