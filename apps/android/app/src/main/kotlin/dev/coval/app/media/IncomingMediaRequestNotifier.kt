package dev.coval.app.media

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
import dev.coval.app.security.AndroidTrustStore

/**
 * Posts high-priority heads-up notifications for incoming screen-cast and virtual-camera
 * consent requests when MainActivity is backgrounded or screen-locked (#115 §4.4).
 */
object IncomingMediaRequestNotifier {
    private const val TAG = "CovalMediaNotify"
    private const val REQ_CODE_OPEN_CAST = 4101
    private const val REQ_CODE_REJECT_CAST = 4102
    private const val REQ_CODE_OPEN_VCAM = 4103
    private const val REQ_CODE_REJECT_VCAM = 4104

    @Volatile
    var isMainActivityForeground: Boolean = false
        private set

    fun onMainActivityForegroundChanged(context: Context, isForeground: Boolean) {
        isMainActivityForeground = isForeground
        if (isForeground) {
            cancelAll(context)
        }
    }

    fun notifyScreenCastRequest(context: Context, peerId: String, sessionId: String = "") {
        val appCtx = context.applicationContext
        val hasPerm = hasNotificationPermission(appCtx)
        if (!IncomingMediaRequestPolicy.shouldPostNotification(isMainActivityForeground, hasPerm)) return
        val trustedName = runCatching {
            AndroidTrustStore.loadAll(appCtx).firstOrNull { it.deviceId == peerId }?.deviceName
        }.getOrNull()
        val notice = IncomingMediaRequestPolicy.buildScreenCastNotice(peerId, sessionId, trustedName)
        postNotice(appCtx, notice, REQ_CODE_OPEN_CAST, REQ_CODE_REJECT_CAST)
    }

    fun notifyVirtualCamRequest(context: Context, request: PendingVcamRequest) {
        val appCtx = context.applicationContext
        val hasPerm = hasNotificationPermission(appCtx)
        if (!IncomingMediaRequestPolicy.shouldPostNotification(isMainActivityForeground, hasPerm)) return
        val trustedName = runCatching {
            AndroidTrustStore.loadAll(appCtx).firstOrNull { it.deviceId == request.peerId }?.deviceName
        }.getOrNull()
        val notice = IncomingMediaRequestPolicy.buildVirtualCamNotice(
            peerId = request.peerId,
            sessionId = request.sessionId,
            useFront = request.useFront,
            trustedName = trustedName,
        )
        postNotice(appCtx, notice, REQ_CODE_OPEN_VCAM, REQ_CODE_REJECT_VCAM)
    }

    fun cancelScreenCastNotification(context: Context) {
        runCatching {
            NotificationManagerCompat.from(context.applicationContext)
                .cancel(IncomingMediaRequestPolicy.NOTIF_ID_CAST_REQUEST)
        }.onFailure { Log.w(TAG, "cancelScreenCastNotification failed: ${it.message}") }
    }

    fun cancelVirtualCamNotification(context: Context) {
        runCatching {
            NotificationManagerCompat.from(context.applicationContext)
                .cancel(IncomingMediaRequestPolicy.NOTIF_ID_VCAM_REQUEST)
        }.onFailure { Log.w(TAG, "cancelVirtualCamNotification failed: ${it.message}") }
    }

    fun cancelAll(context: Context) {
        cancelScreenCastNotification(context)
        cancelVirtualCamNotification(context)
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
            IncomingMediaRequestPolicy.CHANNEL_ID,
            IncomingMediaRequestPolicy.CHANNEL_NAME,
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "当手机处于后台时提示来自已配对设备的屏幕共享与虚拟摄像头授权请求"
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            enableVibration(true)
        }
        mgr.createNotificationChannel(channel)
    }

    @SuppressLint("MissingPermission")
    private fun postNotice(
        context: Context,
        notice: IncomingMediaRequestNotice,
        openReqCode: Int,
        rejectReqCode: Int,
    ) {
        runCatching {
            ensureChannel(context)
            val openIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra(IncomingMediaRequestActionReceiver.EXTRA_REQUEST_KIND, notice.kind.wireValue)
                putExtra(IncomingMediaRequestActionReceiver.EXTRA_PEER_ID, notice.peerId)
            }
            val openPendingIntent = PendingIntent.getActivity(
                context,
                openReqCode,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

            val rejectIntent = Intent(context, IncomingMediaRequestActionReceiver::class.java).apply {
                action = IncomingMediaRequestActionReceiver.ACTION_REJECT_MEDIA_REQUEST
                setPackage(context.packageName)
                putExtra(IncomingMediaRequestActionReceiver.EXTRA_REQUEST_KIND, notice.kind.wireValue)
                putExtra(IncomingMediaRequestActionReceiver.EXTRA_PEER_ID, notice.peerId)
                putExtra(IncomingMediaRequestActionReceiver.EXTRA_SESSION_ID, notice.sessionId)
            }
            val rejectPendingIntent = PendingIntent.getBroadcast(
                context,
                rejectReqCode,
                rejectIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

            val notification = NotificationCompat.Builder(context, IncomingMediaRequestPolicy.CHANNEL_ID)
                .setSmallIcon(android.R.drawable.presence_video_online)
                .setContentTitle(notice.title)
                .setContentText(notice.body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(notice.body))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_CALL)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setAutoCancel(true)
                .setContentIntent(openPendingIntent)
                .addAction(0, notice.openLabel, openPendingIntent)
                .addAction(0, notice.rejectLabel, rejectPendingIntent)
                .build()

            NotificationManagerCompat.from(context).notify(notice.notificationId, notification)
        }.onFailure { ex ->
            Log.w(TAG, "postNotice(${notice.kind.wireValue}) failed: ${ex.message}")
        }
    }
}
