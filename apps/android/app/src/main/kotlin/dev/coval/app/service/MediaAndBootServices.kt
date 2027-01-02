package dev.coval.app.service

import android.app.Activity
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.content.res.Configuration
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import dev.coval.app.media.AndroidMediaSessionHub
import dev.coval.app.media.AndroidScreenCastEngine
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

    fun computeAuthorizedTypeMask(
        hasActiveMediaProjectionToken: Boolean,
        wantsCamera: Boolean,
        hasCameraPermission: Boolean,
        wantsMic: Boolean,
        hasRecordAudioPermission: Boolean
    ): Int = computeDynamicTypeMask(
        hasActiveMediaProjectionToken = hasActiveMediaProjectionToken,
        isCameraStreamingAndGranted = wantsCamera && hasCameraPermission,
        isMicStreamingAndGranted = wantsMic && hasRecordAudioPermission && hasActiveMediaProjectionToken
    )

    fun shouldStartAudioCapture(
        hasRecordAudioPermission: Boolean,
        hasMicExtra: Boolean,
        hasProjection: Boolean
    ): Boolean = hasRecordAudioPermission && hasMicExtra && hasProjection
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
        @Volatile var isRunning: Boolean = false
            private set
        private const val CHANNEL_ID = "coval_media_channel"
        private const val NOTIFICATION_ID = 1002
        const val ACTION_STOP = "dev.coval.app.action.STOP_MEDIA_CAST"
        const val ACTION_SWITCH_VCAM_FACING = "dev.coval.app.action.SWITCH_VCAM_FACING"
        const val EXTRA_STOP_TARGET = "stop_target"
        const val STOP_TARGET_ALL = "all"
        const val STOP_TARGET_CAST = "screen_cast"
        const val STOP_TARGET_VCAM = "virtual_cam"
        const val EXTRA_HAS_PROJECTION = "has_projection"
        const val EXTRA_HAS_CAMERA = "has_camera"
        const val EXTRA_HAS_MIC = "has_mic"
        const val EXTRA_USE_FRONT_CAMERA = "use_front_camera"
        const val EXTRA_RESULT_CODE = "result_code"
        const val EXTRA_RESULT_DATA = "result_data"
        const val EXTRA_PEER_ID = "peer_id"
        const val EXTRA_SESSION_ID = "session_id"
        const val EXTRA_CODEC_MIME = "codec_mime"
        const val EXTRA_BITRATE_BPS = "bitrate_bps"
        const val EXTRA_MAX_EDGE = "max_edge"
    }

    private var castEngine: AndroidScreenCastEngine? = null
    @Volatile private var virtualCamStreamer: dev.coval.app.media.AndroidVirtualCamStreamer? = null
    private var vcamPeerId: String? = null
    private var vcamSessionId: String? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_SWITCH_VCAM_FACING) {
            val peerId = vcamPeerId
            if (virtualCamStreamer != null && !peerId.isNullOrBlank()) {
                val useFront = intent.getBooleanExtra(EXTRA_USE_FRONT_CAMERA, false)
                launchVirtualCam(peerId, vcamSessionId.orEmpty(), useFront)
            }
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_STOP) {
            val target = intent.getStringExtra(EXTRA_STOP_TARGET) ?: STOP_TARGET_ALL
            if (target == STOP_TARGET_VCAM || target == STOP_TARGET_ALL) {
                virtualCamStreamer?.stop()
                virtualCamStreamer = null
                vcamPeerId = null
                vcamSessionId = null
                AndroidMediaSessionHub.setVirtualCamActive(false)
            }
            if (target == STOP_TARGET_CAST || target == STOP_TARGET_ALL) {
                castEngine?.stop()
                castEngine = null
                AndroidMediaSessionHub.stopActiveCast()
                dev.coval.app.media.CvmdMediaTransport.stopOutbound(dev.coval.app.media.CvmdMediaTransport.OWNER_SCREEN_CAST)
            }
            if (castEngine == null && virtualCamStreamer == null) {
                stopSelf()
            }
            return START_NOT_STICKY
        }

        val hasProjection = intent?.getBooleanExtra(EXTRA_HAS_PROJECTION, false) ?: false
        val hasCamera = intent?.getBooleanExtra(EXTRA_HAS_CAMERA, false) ?: false
        val hasMic = intent?.getBooleanExtra(EXTRA_HAS_MIC, false) ?: false
        val hasCameraPerm = androidx.core.content.ContextCompat.checkSelfPermission(
            this,
            android.Manifest.permission.CAMERA
        ) == android.content.pm.PackageManager.PERMISSION_GRANTED
        val hasRecordPerm = androidx.core.content.ContextCompat.checkSelfPermission(
            this,
            android.Manifest.permission.RECORD_AUDIO
        ) == android.content.pm.PackageManager.PERMISSION_GRANTED

        val mask = runCatching {
            MediaFgsTypePolicy.computeAuthorizedTypeMask(
                hasActiveMediaProjectionToken = hasProjection || castEngine != null,
                wantsCamera = hasCamera || virtualCamStreamer != null,
                hasCameraPermission = hasCameraPerm,
                wantsMic = hasMic,
                hasRecordAudioPermission = hasRecordPerm
            )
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

        try {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, mask)
            isRunning = true
        } catch (ex: RuntimeException) {
            val isFgsDenied = ex is SecurityException ||
                (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && ex is android.app.ForegroundServiceStartNotAllowedException)
            if (!isFgsDenied) throw ex
            if (hasCamera) {
                val peerId = intent?.getStringExtra(EXTRA_PEER_ID)
                if (!peerId.isNullOrBlank()) AndroidMediaSessionHub.setPendingVcamRequest(peerId)
            }
            stopSelf()
            return START_NOT_STICKY
        }

        if (hasProjection) {
            startScreenProjectionIfProvided(intent)
        }
        if (hasCamera) {
            startVirtualCameraIfProvided(intent)
        }
        return START_NOT_STICKY
    }

    private fun startVirtualCameraIfProvided(intent: Intent?) {
        val peerId = intent?.getStringExtra(EXTRA_PEER_ID).orEmpty()
        if (peerId.isBlank()) {
            if (castEngine == null) stopSelf()
            return
        }
        val sessionId = intent?.getStringExtra(EXTRA_SESSION_ID).orEmpty()
        val useFront = intent?.getBooleanExtra(EXTRA_USE_FRONT_CAMERA, false) ?: false
        launchVirtualCam(peerId, sessionId, useFront)
    }

    private fun launchVirtualCam(peerId: String, sessionId: String, useFront: Boolean) {
        virtualCamStreamer?.stop()
        vcamPeerId = peerId
        vcamSessionId = sessionId
        val errorReported = java.util.concurrent.atomic.AtomicBoolean(false)
        lateinit var streamer: dev.coval.app.media.AndroidVirtualCamStreamer
        streamer = dev.coval.app.media.AndroidVirtualCamStreamer(
            context = this,
            peerId = peerId,
            useFrontCamera = useFront,
            onError = { err ->
                android.util.Log.e("CovalVCam", "Virtual cam error: $err (peer=$peerId front=$useFront)")
                if (virtualCamStreamer === streamer && errorReported.compareAndSet(false, true)) {
                    AndroidMediaSessionHub.sendVcamResponse(peerId, sessionId, accepted = false, error = err)
                }
            },
            onStopped = {
                if (virtualCamStreamer === streamer) {
                    virtualCamStreamer = null
                    vcamPeerId = null
                    vcamSessionId = null
                    AndroidMediaSessionHub.setVirtualCamActive(false)
                    if (castEngine == null) stopSelf()
                }
            }
        )
        virtualCamStreamer = streamer
        val ok = streamer.start()
        AndroidMediaSessionHub.setVirtualCamActive(ok)
        if (!ok) {
            if (errorReported.compareAndSet(false, true)) {
                AndroidMediaSessionHub.sendVcamResponse(peerId, sessionId, accepted = false, error = "camera_start_failed")
            }
            virtualCamStreamer = null
            vcamPeerId = null
            vcamSessionId = null
            if (castEngine == null) stopSelf()
        }
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        // On API 34+, MediaProjection.Callback.onCapturedContentResize is the authoritative resize source;
        // calling resize() here as well fights with it and causes portrait/landscape flip-flop stutter.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val (rw, rh) = AndroidScreenCastEngine.getRealDisplaySize(this)
            castEngine?.resize(rw, rh)
        }
    }

    override fun onDestroy() {
        isRunning = false
        virtualCamStreamer?.stop()
        virtualCamStreamer = null
        vcamPeerId = null
        vcamSessionId = null
        AndroidMediaSessionHub.setVirtualCamActive(false)
        dev.coval.app.media.CvmdMediaTransport.stopOutbound()
        castEngine?.stop()
        castEngine = null
        AndroidMediaSessionHub.stopActiveCast()
        super.onDestroy()
    }

    private fun startScreenProjectionIfProvided(intent: Intent?) {
        val resultCode = intent?.getIntExtra(EXTRA_RESULT_CODE, Activity.RESULT_CANCELED) ?: Activity.RESULT_CANCELED
        val resultData: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent?.getParcelableExtra(EXTRA_RESULT_DATA, Intent::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent?.getParcelableExtra(EXTRA_RESULT_DATA)
        }
        if (resultCode != Activity.RESULT_OK || resultData == null) {
            if (castEngine == null && virtualCamStreamer == null) stopSelf()
            return
        }

        val peerId = intent?.getStringExtra(EXTRA_PEER_ID).orEmpty()
        val sessionId = intent?.getStringExtra(EXTRA_SESSION_ID).orEmpty().ifBlank { "cast-${System.nanoTime()}" }
        val projMgr = getSystemService(MediaProjectionManager::class.java)
        if (projMgr == null) {
            if (castEngine == null && virtualCamStreamer == null) stopSelf()
            return
        }
        val projection = projMgr.getMediaProjection(resultCode, resultData)
        if (projection == null) {
            if (castEngine == null && virtualCamStreamer == null) stopSelf()
            return
        }
        val dm = resources.displayMetrics
        val (realW, realH) = AndroidScreenCastEngine.getRealDisplaySize(this)
        val codecMime = intent?.getStringExtra(EXTRA_CODEC_MIME)?.takeIf { it.isNotBlank() }
            ?: AndroidScreenCastEngine.pickDefaultHardwareMime()
        val maxEdge = intent?.getIntExtra(EXTRA_MAX_EDGE, 0) ?: 0
        val defaultBps = (AndroidScreenCastEngine.recommendedBitrateMbps(realW, realH, maxEdge, codecMime) * 1_000_000f).toInt()
        val initBitrate = intent?.getIntExtra(EXTRA_BITRATE_BPS, defaultBps) ?: defaultBps
        val (scaledW, scaledH) = AndroidScreenCastEngine.computeScaledSize(realW, realH, maxEdge)
        // Stop any previous cast cleanly BEFORE opening the new outbound CVMD transport!
        castEngine = null
        AndroidMediaSessionHub.stopActiveCast()
        dev.coval.app.media.CvmdMediaTransport.startOutbound(
            this,
            peerId,
            dev.coval.app.media.CvmdMediaTransport.OWNER_SCREEN_CAST
        )
        lateinit var engine: AndroidScreenCastEngine
        engine = AndroidScreenCastEngine(
            projection = projection,
            initialWidth = scaledW,
            initialHeight = scaledH,
            densityDpi = dm.densityDpi,
            mimeType = codecMime,
            abr = dev.coval.core.media.MediaAbrController(initBitrate),
            getBufferedBytes = { AndroidMediaSessionHub.getVideoBufferedBytes(peerId) },
            onFragmentReady = { frag -> AndroidMediaSessionHub.sendVideoFragment(peerId, frag) },
            onEncodedAccessUnit = { f, w, h, ts, bytes ->
                dev.coval.app.media.CvmdMediaTransport.enqueueFrame(peerId, f, w, h, ts, bytes)
            },
            onStopped = {
                if (castEngine === engine) {
                    castEngine = null
                    dev.coval.app.media.CvmdMediaTransport.stopOutbound(dev.coval.app.media.CvmdMediaTransport.OWNER_SCREEN_CAST)
                    if (virtualCamStreamer == null) stopSelf()
                }
            }
        )
        val hasRecordPerm = androidx.core.content.ContextCompat.checkSelfPermission(
            this,
            android.Manifest.permission.RECORD_AUDIO
        ) == android.content.pm.PackageManager.PERMISSION_GRANTED
        val hasMic = intent?.getBooleanExtra(EXTRA_HAS_MIC, false) ?: false
        val audioEngine = if (MediaFgsTypePolicy.shouldStartAudioCapture(hasRecordPerm, hasMic, hasProjection = true)) {
            dev.coval.app.media.AndroidAudioCaptureEngine(
                projection = projection,
                onPacketReady = { pkt -> AndroidMediaSessionHub.sendAudioFragment(peerId, pkt) },
                onOpusFrame = { sr, ch, ts, opus ->
                    dev.coval.app.media.CvmdMediaTransport.enqueueFrame(
                        peerId,
                        dev.coval.app.media.CvmdMediaTransport.FLAG_AUDIO_OPUS,
                        sr,
                        ch,
                        ts,
                        opus
                    )
                },
                onRawPcm16 = { sr, ch, ts, raw ->
                    dev.coval.app.media.CvmdMediaTransport.enqueueFrame(
                        peerId,
                        dev.coval.app.media.CvmdMediaTransport.FLAG_AUDIO_PCM,
                        sr,
                        ch,
                        ts,
                        raw
                    )
                }
            )
        } else {
            null
        }
        castEngine = engine
        AndroidMediaSessionHub.attachCastEngine(peerId, sessionId, engine, audioEngine)
        engine.start()
        audioEngine?.start()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
