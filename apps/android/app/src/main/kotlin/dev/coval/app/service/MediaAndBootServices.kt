package dev.coval.app.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import dev.coval.app.security.AndroidTrustStore

object MediaFgsTypePolicy {
    fun computeDynamicTypeMask(
        hasActiveMediaProjectionToken: Boolean,
        isCameraStreamingAndGranted: Boolean,
        isMicStreamingAndGranted: Boolean
    ): Int {
        var mask = 0
        if (hasActiveMediaProjectionToken) {
            mask = mask or ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
        }
        if (isCameraStreamingAndGranted) {
            mask = mask or ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA
        }
        if (isMicStreamingAndGranted) {
            mask = mask or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
        }
        require(mask != 0) { "MediaCastForegroundService cannot start without at least one active authorized capability" }
        return mask
    }
}

class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        if (AndroidTrustStore.loadAll(context).isNotEmpty()) {
            LinkForegroundService.startSafely(context)
        }
    }
}

class MediaCastForegroundService : Service() {
    companion object {
        private const val CHANNEL_ID = "coval_media_channel"
        private const val NOTIFICATION_ID = 1002
        const val EXTRA_HAS_PROJECTION = "has_projection"
        const val EXTRA_HAS_CAMERA = "has_camera"
        const val EXTRA_HAS_MIC = "has_mic"
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val hasProjection = intent?.getBooleanExtra(EXTRA_HAS_PROJECTION, false) ?: false
        val hasCamera = intent?.getBooleanExtra(EXTRA_HAS_CAMERA, false) ?: false
        val hasMic = intent?.getBooleanExtra(EXTRA_HAS_MIC, false) ?: false

        val mask = runCatching {
            MediaFgsTypePolicy.computeDynamicTypeMask(hasProjection, hasCamera, hasMic)
        }.getOrElse {
            stopSelf()
            return START_NOT_STICKY
        }

        val mgr = getSystemService(NotificationManager::class.java)
        mgr.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "屏幕与影音协同", NotificationManager.IMPORTANCE_LOW)
        )
        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Coval 屏幕与影音共享")
            .setContentText("正在进行设备画面或音频协同")
            .setSmallIcon(android.R.drawable.presence_video_online)
            .setOngoing(true)
            .build()

        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, mask)
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
