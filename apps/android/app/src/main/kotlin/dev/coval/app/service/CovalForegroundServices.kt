package dev.coval.app.service

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder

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

class LinkForegroundService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null
}

class MediaCastForegroundService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null
}
